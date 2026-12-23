package websocket

import (
	"encoding/json"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gofiber/contrib/websocket"
	"github.com/google/uuid"

	"leaflock/metrics"
)

// Connection is one open socket: a user can have several on the same note,
// one per tab.
type Connection struct {
	ID     string
	UserID uuid.UUID
	NoteID uuid.UUID
	// CanEdit is false for read-only collaborators; their "edit" messages are
	// dropped (#891). recheck updates it while the hub reads it.
	CanEdit atomic.Bool
	Conn    *websocket.Conn
	Send    chan []byte
}

// Hub tracks open connections and relays messages between those on the same
// note. Send channels are closed only by remove, under mu, once (#891).
type Hub struct {
	connections map[string]*Connection
	noteUsers   map[uuid.UUID]map[string]*Connection // noteID -> connection ID -> connection
	register    chan *Connection
	unregister  chan *Connection
	broadcast   chan []byte
	mu          sync.RWMutex
	done        chan struct{}
	// recheckInterval is RecheckInterval when the hub was made
	recheckInterval time.Duration
	writeTimeout    time.Duration
}

// NewHub creates a new Hub instance for managing WebSocket connections
func NewHub() *Hub {
	return &Hub{
		connections: make(map[string]*Connection),
		noteUsers:   make(map[uuid.UUID]map[string]*Connection),
		register:    make(chan *Connection),
		unregister:  make(chan *Connection),
		broadcast:   make(chan []byte),
		done:        make(chan struct{}),

		recheckInterval: RecheckInterval,
		writeTimeout:    defaultWriteTimeout,
	}
}

// Close stops Run. It leaves the channels open: connection handlers may still
// be unregistering, and a send on a closed channel would panic.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.done:
	default:
		close(h.done)
	}
}

// RegisterConnection hands conn to Run. It reports false once the hub has
// stopped.
func (h *Hub) RegisterConnection(conn *Connection) bool {
	select {
	case h.register <- conn:
		return true
	case <-h.done:
		return false
	}
}

// UnregisterConnection hands conn to Run, or removes it directly once the hub
// has stopped, so its Send channel is still closed and its writer ends.
func (h *Hub) UnregisterConnection(conn *Connection) {
	select {
	case h.unregister <- conn:
	case <-h.done:
		h.remove(conn)
	}
}

// Run starts the Hub's main event loop for managing connections and broadcasts
func (h *Hub) Run() {
	for {
		select {
		case <-h.done:
			return
		case conn, ok := <-h.register:
			if !ok {
				return
			}
			h.mu.Lock()
			h.connections[conn.ID] = conn
			if h.noteUsers[conn.NoteID] == nil {
				h.noteUsers[conn.NoteID] = make(map[string]*Connection)
			}
			h.noteUsers[conn.NoteID][conn.ID] = conn
			metrics.UpdateWebSocketConnections(len(h.connections))
			h.mu.Unlock()

			h.broadcastPresence(conn, "online")

		case conn, ok := <-h.unregister:
			if !ok {
				return
			}
			// Both the reader and the writer unregister on exit, and a slow
			// connection may already be gone: announce only the first removal.
			if h.remove(conn) {
				h.broadcastPresence(conn, "offline")
			}
		}
	}
}

// remove takes conn out of the hub and closes its Send channel. It returns
// false if conn was already removed, so the channel is closed exactly once.
func (h *Hub) remove(conn *Connection) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.connections[conn.ID]; !exists {
		return false
	}
	delete(h.connections, conn.ID)
	if noteConns, exists := h.noteUsers[conn.NoteID]; exists {
		delete(noteConns, conn.ID)
		if len(noteConns) == 0 {
			delete(h.noteUsers, conn.NoteID)
		}
	}
	close(conn.Send)
	metrics.UpdateWebSocketConnections(len(h.connections))
	return true
}

func (h *Hub) broadcastPresence(conn *Connection, status string) {
	h.broadcastToNote(conn.NoteID, WSMessage{
		Type:   "presence",
		NoteID: conn.NoteID.String(),
		Content: PresenceMessage{
			UserID: conn.UserID.String(),
			Status: status,
		},
	}, conn.ID)
}

// broadcastToNote sends message to every connection on the note except the
// one with excludeConnID. A connection whose buffer is full is too slow to
// keep: it is removed, which closes its channel and ends its writer.
func (h *Hub) broadcastToNote(noteID uuid.UUID, message WSMessage, excludeConnID string) {
	data, err := json.Marshal(message)
	if err != nil {
		return
	}

	var slow []*Connection
	h.mu.RLock()
	for id, conn := range h.noteUsers[noteID] {
		if id == excludeConnID {
			continue
		}
		select {
		case conn.Send <- data:
		default:
			slow = append(slow, conn)
		}
	}
	h.mu.RUnlock()

	for _, conn := range slow {
		h.remove(conn)
	}
}

// relay forwards a message read from conn to the note's other connections.
// The server never stores or reads Content.
func (h *Hub) relay(conn *Connection, msg WSMessage) {
	switch msg.Type {
	case "edit":
		if !conn.CanEdit.Load() {
			return
		}
	case "cursor", "presence":
	default:
		return
	}
	h.broadcastToNote(conn.NoteID, WSMessage{
		Type:    msg.Type,
		NoteID:  conn.NoteID.String(),
		UserID:  conn.UserID.String(),
		Content: msg.Content,
	}, conn.ID)
}

// Stop gracefully shuts down the Hub
func (h *Hub) Stop() {
	close(h.done)
}

// GetConnectedUsers returns a list of user IDs currently connected to a specific note
func (h *Hub) GetConnectedUsers(noteID uuid.UUID) []string {
	h.mu.RLock()
	defer h.mu.RUnlock()

	noteConns := h.noteUsers[noteID]
	if noteConns == nil {
		return []string{}
	}

	seen := make(map[uuid.UUID]bool, len(noteConns))
	users := make([]string, 0, len(noteConns))
	for _, conn := range noteConns {
		if !seen[conn.UserID] {
			seen[conn.UserID] = true
			users = append(users, conn.UserID.String())
		}
	}
	return users
}

// BroadcastToUser sends a message to all connections for a specific user
func (h *Hub) BroadcastToUser(userID uuid.UUID, message WSMessage) error {
	h.mu.RLock()
	defer h.mu.RUnlock()

	data, err := json.Marshal(message)
	if err != nil {
		return err
	}

	sent := false
	// Send to all connections belonging to this user
	for _, conn := range h.connections {
		if conn.UserID == userID {
			select {
			case conn.Send <- data:
				sent = true
			default:
				// Connection blocked, skip
			}
		}
	}

	if !sent {
		// User not connected, not an error
		return nil
	}

	return nil
}
