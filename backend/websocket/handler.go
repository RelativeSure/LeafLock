package websocket

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/gofiber/contrib/websocket"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"leaflock/database"
)

const (
	// maxMessageBytes caps one incoming frame. Someone who opens a note gets
	// the whole document in one, so this leaves room for a large note.
	maxMessageBytes = 2 << 20
	// A connection that sends more than maxMessages in messageWindow is closed.
	// The web app sends about ten a second while someone types.
	maxMessages   = 300
	messageWindow = 10 * time.Second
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
	// closeReconnect tells the client to load the note again and reconnect: the
	// note has a new key, or the user another permission.
	closeReconnect = 4001
)

// RecheckInterval is how often an open connection checks its session and the
// user's access to the note again, and sends a ping. NewHub reads it; only tests change it.
var RecheckInterval = 30 * time.Second

// SessionCheck reports whether the session a connection was opened with is
// still valid. An error means that could not be checked.
type SessionCheck func(ctx context.Context) (bool, error)

// HandleWebSocket serves GET /ws after routes.go has redeemed the ticket: it
// checks access to the note and relays messages until either side closes, the
// session ends or the user loses access to the note.
func HandleWebSocket(c *websocket.Conn, hub *Hub, db database.Database, sessionActive SessionCheck) {
	defer func() {
		_ = c.Close() // Best effort cleanup
	}()

	userID, _ := c.Locals("user_id").(uuid.UUID)
	noteID, _ := c.Locals("note_id").(uuid.UUID)
	if userID == uuid.Nil || noteID == uuid.Nil {
		log.Printf("WebSocket connection rejected: no user or note")
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	access, err := getNoteAccess(ctx, db, noteID, userID)
	if err != nil || !access.allowed {
		log.Printf("WebSocket connection rejected: no access to the note")
		return
	}

	// One frame may not exceed maxMessageBytes; a bigger one ends the connection
	c.SetReadLimit(maxMessageBytes)

	conn := &Connection{
		ID:         uuid.Must(uuid.NewV7()).String(),
		UserID:     userID,
		NoteID:     noteID,
		CanEdit:    access.canEdit,
		IsOwner:    access.isOwner,
		KeyEpoch:   access.keyEpoch,
		Conn:       c,
		Send:       make(chan []byte, sendBufferSize),
		recheckNow: make(chan struct{}, 1),
	}

	// Registered before join, so that no message is missed in between
	if !hub.RegisterConnection(conn) {
		conn.sendClose(websocket.CloseTryAgainLater, "live editing is not available")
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
		conn.recheck(ctx, hub, db, sessionActive)
	}()

	// Access may have changed before the connection was in the hub
	conn.recheckNow <- struct{}{}
	if err := conn.start(ctx, hub); err != nil {
		log.Printf("WebSocket closed: %v", err)
		conn.sendClose(websocket.CloseTryAgainLater, "live editing is not available")
	} else {
		conn.read(hub)
	}

	// Unregistering closes Send (once), which ends the writer, and cancel ends
	// the rechecks. Wait for both: gofiber/contrib/websocket reuses c as soon as
	// this function returns.
	cancel()
	hub.UnregisterConnection(conn)
	<-writerDone
	<-recheckDone
	hub.leave(conn)
	if err := hub.broadcastPresence(conn, "offline"); err != nil {
		log.Printf("Live editing: failed to announce a closed connection: %v", err)
	}
}

// start tells the client who else is editing, and the others that it is here.
func (conn *Connection) start(ctx context.Context, hub *Hub) error {
	editors, err := hub.join(ctx, conn)
	if err != nil {
		return err
	}
	welcome, err := json.Marshal(WSMessage{
		Type:         "welcome",
		NoteID:       conn.NoteID.String(),
		ConnectionID: conn.ID,
		Content:      WelcomeMessage{Editors: editors, CanEdit: conn.CanEdit, KeyEpoch: conn.KeyEpoch},
	})
	if err != nil {
		return err
	}
	// Through the hub: it may have closed Send already
	hub.deliver(envelope{NoteID: conn.NoteID, To: conn.ID, Message: welcome})
	return hub.broadcastPresence(conn, "online")
}

// read relays messages until the connection ends or sends too many.
func (conn *Connection) read(hub *Hub) {
	windowStart, count := time.Now(), 0
	for {
		var msg WSMessage
		if err := conn.Conn.ReadJSON(&msg); err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway,
				websocket.CloseNoStatusReceived, websocket.CloseAbnormalClosure) {
				log.Printf("WebSocket read ended: %v", err)
			}
			return
		}
		if time.Since(windowStart) > messageWindow {
			windowStart, count = time.Now(), 0
		}
		if count++; count > maxMessages {
			conn.sendClose(websocket.CloseTryAgainLater, "too many messages")
			return
		}
		if err := hub.relay(conn, msg); err != nil {
			log.Printf("WebSocket closed: a message could not be passed on: %v", err)
			conn.sendClose(websocket.CloseTryAgainLater, "live editing is not available")
			return
		}
	}
}

// sendClose is safe next to the writer.
func (conn *Connection) sendClose(code int, reason string) {
	_ = conn.Conn.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
}

type noteAccess struct {
	allowed  bool
	canEdit  bool
	isOwner  bool
	keyEpoch int
}

// getNoteAccess looks up what the user may do with the note. Owners and write
// collaborators may edit; read collaborators only see changes (#891). Nobody has
// access to a note in the trash.
func getNoteAccess(ctx context.Context, db database.Database, noteID, userID uuid.UUID) (noteAccess, error) {
	var isOwner bool
	var permission *string
	var keyEpoch int
	err := db.QueryRow(ctx, `
		SELECT w.owner_id = $2, c.permission, n.key_epoch
		FROM notes n
		JOIN workspaces w ON n.workspace_id = w.id
		LEFT JOIN collaborations c ON c.note_id = n.id AND c.user_id = $2
		WHERE n.id = $1 AND n.deleted_at IS NULL`,
		noteID, userID).Scan(&isOwner, &permission, &keyEpoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return noteAccess{}, nil
	}
	if err != nil {
		return noteAccess{}, err
	}
	return noteAccess{
		allowed:  isOwner || permission != nil,
		canEdit:  isOwner || (permission != nil && *permission == "write"),
		isOwner:  isOwner,
		keyEpoch: keyEpoch,
	}, nil
}

// recheck checks the connection at every interval, and when the note changed,
// until ctx ends. It ends the connection when the session has ended, the user has
// lost the note, the note or permission changed so that the client must load it
// again, or maxFailedRechecks checks in a row failed (#1069).
func (conn *Connection) recheck(ctx context.Context, hub *Hub, db database.Database, sessionActive SessionCheck) {
	ticker := time.NewTicker(hub.recheckInterval)
	defer ticker.Stop()
	failed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-conn.recheckNow:
		case <-ticker.C:
			// Keeps proxies from closing an idle connection
			_ = conn.Conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second))
			if err := hub.touch(ctx, conn, nil); err != nil && ctx.Err() == nil {
				log.Printf("Live editing: %v", err)
			}
		}

		closeCode, reason, err := conn.check(ctx, db, sessionActive)
		if ctx.Err() != nil {
			return
		}
		if closeCode == 0 {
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
		// The close message goes first, because leaving the hub makes the writer send
		// one without a code. The read deadline stops the reader even if the client
		// ignores the close message.
		conn.sendClose(closeCode, reason)
		hub.UnregisterConnection(conn)
		_ = conn.Conn.SetReadDeadline(time.Now())
		return
	}
}

// check returns a close code when the connection must end, else 0. An error means
// that part of the check failed.
func (conn *Connection) check(ctx context.Context, db database.Database, sessionActive SessionCheck) (int, string, error) {
	// Each half has its own time limit, so a Redis that hangs can't hide that
	// the user lost the note
	accessCtx, cancelAccess := context.WithTimeout(ctx, recheckTimeout)
	defer cancelAccess()
	access, accessErr := getNoteAccess(accessCtx, db, conn.NoteID, conn.UserID)
	const ended = "session or access to the note ended"
	if accessErr == nil && !access.allowed {
		return websocket.ClosePolicyViolation, ended, nil
	}

	sessionCtx, cancelSession := context.WithTimeout(ctx, recheckTimeout)
	defer cancelSession()
	active, sessionErr := sessionActive(sessionCtx)
	if sessionErr == nil && !active {
		return websocket.ClosePolicyViolation, ended, nil
	}
	if accessErr == nil && (access.canEdit != conn.CanEdit || access.keyEpoch != conn.KeyEpoch) {
		return closeReconnect, "the note has a new key or permission", nil
	}
	return 0, "", errors.Join(sessionErr, accessErr)
}
