package main

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

func TestWebSocketHub(t *testing.T) {
	t.Run("HubBasicOperations", func(t *testing.T) {
		hub := NewHub()

		// Start hub in goroutine
		go hub.Run()
		defer hub.Close()

		// Create test connection
		noteID := uuid.New()
		userID := uuid.New()
		conn := &Connection{
			ID:     uuid.New().String(),
			UserID: userID,
			NoteID: noteID,
			Send:   make(chan []byte, 256),
		}

		// Register connection
		hub.RegisterConnection(conn)

		// Allow some time for processing
		time.Sleep(10 * time.Millisecond)

		// Check connected users
		users := hub.GetConnectedUsers(noteID)
		assert.Len(t, users, 1)
		assert.Equal(t, userID.String(), users[0])

		// Unregister connection
		hub.UnregisterConnection(conn)

		// Allow some time for processing
		time.Sleep(10 * time.Millisecond)

		// Check connected users after unregister
		users = hub.GetConnectedUsers(noteID)
		assert.Len(t, users, 0)
	})
}
