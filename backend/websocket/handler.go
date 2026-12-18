package websocket

import (
	"context"
	"log"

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
)

// HandleWebSocket serves GET /ws after routes.go has authenticated the
// upgrade: it checks access to the note and relays messages until either
// side closes.
func HandleWebSocket(c *websocket.Conn, hub *Hub, db database.Database) {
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

	// Owners and write/admin collaborators may edit; read collaborators only
	// see edits, cursors and presence (#891)
	ctx := context.Background()
	var isOwner bool
	var permission *string
	err = db.QueryRow(ctx, `
		SELECT
			EXISTS(
				SELECT 1 FROM notes n
				JOIN workspaces w ON n.workspace_id = w.id
				WHERE n.id = $1 AND w.owner_id = $2 AND n.deleted_at IS NULL
			),
			(SELECT c.permission FROM collaborations c WHERE c.note_id = $1 AND c.user_id = $2)`,
		noteID, userID).Scan(&isOwner, &permission)
	if err != nil || (!isOwner && permission == nil) {
		log.Printf("WebSocket connection rejected: no access to the note")
		return
	}
	canEdit := isOwner || (*permission == "write" || *permission == "admin")

	// One frame may not exceed maxMessageBytes; a bigger one ends the connection
	c.SetReadLimit(maxMessageBytes)

	conn := &Connection{
		ID:      uuid.Must(uuid.NewV7()).String(),
		UserID:  userID,
		NoteID:  noteID,
		CanEdit: canEdit,
		Conn:    c,
		Send:    make(chan []byte, sendBufferSize),
	}

	if !hub.RegisterConnection(conn) {
		return
	}

	// Writer: ends when the hub closes Send (disconnect, or a client too slow
	// to keep up) or on a write error. Closing the socket also stops the reader.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer func() {
			hub.UnregisterConnection(conn)
			_ = c.Close()
		}()
		for message := range conn.Send {
			if err := c.WriteMessage(websocket.TextMessage, message); err != nil {
				return
			}
		}
		_ = c.WriteMessage(websocket.CloseMessage, []byte{})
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

	// Unregistering closes Send (once), which ends the writer. Wait for it:
	// gofiber/contrib/websocket reuses c as soon as this function returns.
	hub.UnregisterConnection(conn)
	<-writerDone
}
