package websocket

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/gofiber/contrib/websocket"
	"github.com/google/uuid"

	"leaflock/database"
)

const (
	// maxMessageBytes caps one incoming frame. Edits carry encrypted note
	// text, so this leaves room for a large note.
	maxMessageBytes = 1 << 20
	// sendBufferSize is how many messages may wait for a slow client before
	// the hub drops the connection.
	sendBufferSize = 256
	// defaultWriteTimeout ends the writer when a client doesn't read.
	defaultWriteTimeout = 10 * time.Second
	// recheckTimeout limits each half of a check: the access to the note and the
	// session.
	recheckTimeout = 5 * time.Second
	// maxFailedRechecks is how many checks in a row may fail on a Redis or
	// database error before the connection is closed. One failure doesn't close
	// it, so a short outage doesn't disconnect everyone.
	maxFailedRechecks = 3
)

// RecheckInterval is how often an open connection checks its session and the
// user's access to the note again. NewHub reads it; only tests change it.
var RecheckInterval = 30 * time.Second

// SessionCheck reports whether the session a connection was opened with is
// still valid. An error means that could not be checked.
type SessionCheck func(ctx context.Context) (bool, error)

// HandleWebSocket serves GET /ws after routes.go has authenticated the
// upgrade: it checks access to the note and relays messages until either side
// closes, the session ends or the user loses access to the note.
func HandleWebSocket(c *websocket.Conn, hub *Hub, db database.Database, sessionActive SessionCheck) {
	defer func() {
		_ = c.Close() // Best effort cleanup
	}()

	// The session token is validated during the HTTP upgrade (see routes.go),
	// which stores the authenticated user ID in the connection locals.
	userID, ok := c.Locals("user_id").(uuid.UUID)
	if !ok || userID == uuid.Nil {
		log.Printf("WebSocket connection rejected: unauthenticated")
		return
	}

	noteID, err := uuid.Parse(c.Query("note_id"))
	if err != nil {
		log.Printf("WebSocket connection rejected: note_id is not a UUID")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	access, canEdit, err := noteAccess(ctx, db, noteID, userID)
	if err != nil || !access {
		log.Printf("WebSocket connection rejected: no access to the note")
		return
	}

	// One frame may not exceed maxMessageBytes; a bigger one ends the connection
	c.SetReadLimit(maxMessageBytes)

	conn := &Connection{
		ID:     uuid.Must(uuid.NewV7()).String(),
		UserID: userID,
		NoteID: noteID,
		Conn:   c,
		Send:   make(chan []byte, sendBufferSize),
	}
	conn.CanEdit.Store(canEdit)

	if !hub.RegisterConnection(conn) {
		return
	}

	// Writer: ends when the hub closes Send (disconnect, or a client too slow
	// to keep up) or on a write error. The read deadline then stops the reader;
	// c.Close can't, because fasthttp only closes the socket once this function
	// has returned.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer func() {
			hub.UnregisterConnection(conn)
			_ = c.SetReadDeadline(time.Now())
		}()
		for message := range conn.Send {
			// The connection is ending: don't send what is still queued
			if ctx.Err() != nil {
				return
			}
			_ = c.SetWriteDeadline(time.Now().Add(hub.writeTimeout))
			if err := c.WriteMessage(websocket.TextMessage, message); err != nil {
				return
			}
		}
		_ = c.SetWriteDeadline(time.Now().Add(hub.writeTimeout))
		_ = c.WriteMessage(websocket.CloseMessage, []byte{})
	}()

	recheckDone := make(chan struct{})
	go func() {
		defer close(recheckDone)
		conn.recheck(ctx, hub.recheckInterval, db, sessionActive)
	}()

	for {
		var msg WSMessage
		if err := c.ReadJSON(&msg); err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				log.Printf("WebSocket read ended: %v", err)
			}
			break
		}
		hub.relay(conn, msg)
	}

	// Unregistering closes Send (once), which ends the writer, and cancel ends
	// the rechecks. Wait for both: gofiber/contrib/websocket reuses c as soon as
	// this function returns.
	cancel()
	hub.UnregisterConnection(conn)
	<-writerDone
	<-recheckDone
}

// noteAccess reports whether the user may open the note and may edit it. Owners
// and write collaborators may edit; read collaborators only see edits, cursors
// and presence (#891).
func noteAccess(ctx context.Context, db database.Database, noteID, userID uuid.UUID) (access, canEdit bool, err error) {
	var isOwner bool
	var permission *string
	if err := db.QueryRow(ctx, `
		SELECT
			EXISTS(
				SELECT 1 FROM notes n
				JOIN workspaces w ON n.workspace_id = w.id
				WHERE n.id = $1 AND w.owner_id = $2 AND n.deleted_at IS NULL
			),
			(SELECT c.permission FROM collaborations c WHERE c.note_id = $1 AND c.user_id = $2)`,
		noteID, userID).Scan(&isOwner, &permission); err != nil {
		return false, false, err
	}
	return isOwner || permission != nil, isOwner || (permission != nil && *permission == "write"), nil
}

// recheck checks the connection at every interval until ctx ends. It ends the
// connection when the session has ended, the user has lost the note, or
// maxFailedRechecks checks in a row failed (#1069).
func (conn *Connection) recheck(ctx context.Context, interval time.Duration, db database.Database, sessionActive SessionCheck) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		allowed, err := conn.stillAllowed(ctx, db, sessionActive)
		if ctx.Err() != nil {
			return
		}
		closeCode, reason := websocket.ClosePolicyViolation, "session or access to the note ended"
		if allowed {
			if err == nil {
				failed = 0
				continue
			}
			if failed++; failed < maxFailedRechecks {
				continue
			}
			log.Printf("WebSocket closed: %d checks in a row failed: %v", failed, err)
			closeCode, reason = websocket.CloseTryAgainLater, "session could not be checked"
		}
		// WriteControl is safe next to the writer. The read deadline stops the
		// reader even if the client ignores the close message.
		_ = conn.Conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(closeCode, reason), time.Now().Add(time.Second))
		_ = conn.Conn.SetReadDeadline(time.Now())
		return
	}
}

// stillAllowed is false only when the session has ended or the user has lost
// the note. An error means that part of the check failed. It also updates
// CanEdit.
func (conn *Connection) stillAllowed(ctx context.Context, db database.Database, sessionActive SessionCheck) (bool, error) {
	// Each half has its own time limit, so a Redis that hangs can't hide that
	// the user lost the note
	accessCtx, cancelAccess := context.WithTimeout(ctx, recheckTimeout)
	defer cancelAccess()
	access, canEdit, accessErr := noteAccess(accessCtx, db, conn.NoteID, conn.UserID)
	if accessErr == nil {
		if !access {
			return false, nil
		}
		conn.CanEdit.Store(canEdit)
	}

	sessionCtx, cancelSession := context.WithTimeout(ctx, recheckTimeout)
	defer cancelSession()
	active, sessionErr := sessionActive(sessionCtx)
	if sessionErr == nil && !active {
		return false, nil
	}
	return true, errors.Join(sessionErr, accessErr)
}
