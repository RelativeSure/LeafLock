package websocket

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/contrib/websocket"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"leaflock/metrics"
)

const (
	// redisChannel carries the messages of all notes between replicas
	redisChannel = "leaflock:live"
	// memberPrefix plus a note ID is a Redis hash of its open connections:
	// connection ID -> "<may edit: 1 or 0>:<Unix time it was last seen>"
	memberPrefix = "live_note:"
	redisTimeout = 5 * time.Second
	// subscriptionTimeout is how long the subscription may be silent before it
	// is tested with a ping
	subscriptionTimeout = 30 * time.Second
)

// Connection is one open socket: a user can have several on the same note,
// one per tab.
type Connection struct {
	ID     string
	UserID uuid.UUID
	NoteID uuid.UUID
	// CanEdit is false for read-only collaborators; their changes are dropped
	// (#891). It and KeyEpoch don't change: recheck ends the connection instead.
	CanEdit  bool
	IsOwner  bool
	KeyEpoch int
	Conn     *websocket.Conn
	Send     chan []byte
	// recheckNow asks for a check before the next interval
	recheckNow chan struct{}
}

// Hub tracks open connections and relays messages between those on the same
// note. With Redis it does so across all replicas. Send channels are closed only
// by remove, under mu, once (#891).
type Hub struct {
	connections map[string]*Connection
	noteUsers   map[uuid.UUID]map[string]*Connection // noteID -> connection ID -> connection
	mu          sync.RWMutex
	done        chan struct{}
	rdb         *redis.Client // nil: only this process
	// listening is false while messages from Redis could be missed
	listening bool
	// recheckInterval is RecheckInterval when the hub was made
	recheckInterval time.Duration
	writeTimeout    time.Duration
}

// envelope is what replicas send each other.
type envelope struct {
	NoteID uuid.UUID `json:"note_id"`
	// Recheck asks for a check of the note's connections; there is no message
	Recheck bool            `json:"recheck,omitempty"`
	From    string          `json:"from,omitempty"` // this connection doesn't get the message
	To      string          `json:"to,omitempty"`   // only this connection gets it
	Message json.RawMessage `json:"message,omitempty"`
}

// NewHub creates a hub for a single process.
func NewHub() *Hub { return NewSharedHub(nil) }

// NewSharedHub creates a hub that reaches the hubs of other replicas through Redis.
func NewSharedHub(rdb *redis.Client) *Hub {
	return &Hub{
		connections: make(map[string]*Connection),
		noteUsers:   make(map[uuid.UUID]map[string]*Connection),
		done:        make(chan struct{}),
		rdb:         rdb,
		listening:   rdb == nil,

		recheckInterval: RecheckInterval,
		writeTimeout:    defaultWriteTimeout,
	}
}

// Close stops Run. Connections stay until their handlers end.
func (h *Hub) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.done:
	default:
		close(h.done)
	}
}

// Run receives messages from Redis until the hub is closed. When the
// subscription breaks, messages may have been missed, so it ends all
// connections: clients reconnect and bring each other up to date.
func (h *Hub) Run() {
	if h.rdb == nil {
		<-h.done
		return
	}
	for {
		err := h.receive()
		h.setListening(false)
		h.dropAll()
		select {
		case <-h.done:
			return
		case <-time.After(time.Second):
			log.Printf("Live editing: subscribing to Redis again after: %v", err)
		}
	}
}

func (h *Hub) receive() error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sub := h.rdb.Subscribe(ctx, redisChannel)
	defer func() { _ = sub.Close() }()
	go func() {
		select {
		case <-h.done:
			_ = sub.Close()
		case <-ctx.Done():
		}
	}()

	pinged := false
	for {
		received, err := sub.ReceiveTimeout(ctx, subscriptionTimeout)
		if err != nil {
			var timeout net.Error
			if !errors.As(err, &timeout) || !timeout.Timeout() || pinged {
				return err
			}
			pinged = true
			if err := sub.Ping(ctx); err != nil {
				return err
			}
			continue
		}
		pinged = false
		switch received := received.(type) {
		case *redis.Subscription:
			h.setListening(true)
		case *redis.Message:
			var env envelope
			if err := json.Unmarshal([]byte(received.Payload), &env); err != nil {
				log.Printf("Live editing: message from Redis is not valid JSON: %v", err)
				continue
			}
			h.dispatch(env)
		}
	}
}

func (h *Hub) setListening(listening bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.listening = listening
}

func (h *Hub) dropAll() {
	h.mu.RLock()
	all := make([]*Connection, 0, len(h.connections))
	for _, conn := range h.connections {
		all = append(all, conn)
	}
	h.mu.RUnlock()
	for _, conn := range all {
		h.remove(conn)
	}
}

// RegisterConnection adds conn. It reports false when the hub is closed or
// can't receive messages.
func (h *Hub) RegisterConnection(conn *Connection) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	select {
	case <-h.done:
		return false
	default:
	}
	if !h.listening {
		return false
	}
	h.connections[conn.ID] = conn
	if h.noteUsers[conn.NoteID] == nil {
		h.noteUsers[conn.NoteID] = make(map[string]*Connection)
	}
	h.noteUsers[conn.NoteID][conn.ID] = conn
	metrics.UpdateWebSocketConnections(len(h.connections))
	return true
}

// UnregisterConnection removes conn, which ends its writer.
func (h *Hub) UnregisterConnection(conn *Connection) { h.remove(conn) }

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

// join records conn as open on its note and returns the connections that were
// there before and may edit. Redis runs joins one after the other, so of several
// editors that open a note together exactly one gets an empty list.
func (h *Hub) join(ctx context.Context, conn *Connection) ([]string, error) {
	editors := []string{}
	if h.rdb == nil {
		h.mu.RLock()
		defer h.mu.RUnlock()
		for id, other := range h.noteUsers[conn.NoteID] {
			// IDs are UUIDv7, so a lower one is older
			if id < conn.ID && other.CanEdit {
				editors = append(editors, id)
			}
		}
		return editors, nil
	}

	key := memberPrefix + conn.NoteID.String()
	var members *redis.MapStringStringCmd
	if err := h.touch(ctx, conn, func(pipe redis.Pipeliner) { members = pipe.HGetAll(ctx, key) }); err != nil {
		return nil, err
	}
	for id, state := range members.Val() {
		canEdit, seen, _ := strings.Cut(state, ":")
		unix, err := strconv.ParseInt(seen, 10, 64)
		if err != nil || time.Since(time.Unix(unix, 0)) > h.staleAfter() {
			// Left behind by a replica that crashed
			_ = h.rdb.HDel(ctx, key, id).Err()
			continue
		}
		if canEdit == "1" {
			editors = append(editors, id)
		}
	}
	return editors, nil
}

func (h *Hub) staleAfter() time.Duration { return 3*h.recheckInterval + time.Minute }

// touch records that conn is still open. before runs first, in the same transaction.
func (h *Hub) touch(ctx context.Context, conn *Connection, before func(redis.Pipeliner)) error {
	if h.rdb == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, redisTimeout)
	defer cancel()
	key := memberPrefix + conn.NoteID.String()
	state := "0:"
	if conn.CanEdit {
		state = "1:"
	}
	_, err := h.rdb.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		if before != nil {
			before(pipe)
		}
		pipe.HSet(ctx, key, conn.ID, state+strconv.FormatInt(time.Now().Unix(), 10))
		pipe.Expire(ctx, key, h.staleAfter())
		return nil
	})
	if err != nil {
		return fmt.Errorf("failed to record the connection: %w", err)
	}
	return nil
}

// leave is the opposite of join. If Redis fails, the entry goes stale.
func (h *Hub) leave(conn *Connection) {
	if h.rdb == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), redisTimeout)
	defer cancel()
	if err := h.rdb.HDel(ctx, memberPrefix+conn.NoteID.String(), conn.ID).Err(); err != nil {
		log.Printf("Live editing: failed to remove a closed connection from Redis: %v", err)
	}
}

// publish hands an envelope to every replica, this one included.
func (h *Hub) publish(env envelope) error {
	if h.rdb == nil {
		h.dispatch(env)
		return nil
	}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), redisTimeout)
	defer cancel()
	return h.rdb.Publish(ctx, redisChannel, data).Err()
}

// dispatch hands an envelope to the connections of this process.
func (h *Hub) dispatch(env envelope) {
	if !env.Recheck {
		h.deliver(env)
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, conn := range h.noteUsers[env.NoteID] {
		select {
		case conn.recheckNow <- struct{}{}:
		default: // one is already waiting
		}
	}
}

// deliver sends a message to the note's connections. One whose buffer is full is
// too slow to keep: it is removed, which closes its channel and ends its writer.
func (h *Hub) deliver(env envelope) {
	var slow []*Connection
	h.mu.RLock()
	for id, conn := range h.noteUsers[env.NoteID] {
		if id == env.From || (env.To != "" && id != env.To) {
			continue
		}
		select {
		case conn.Send <- env.Message:
		default:
			slow = append(slow, conn)
		}
	}
	h.mu.RUnlock()

	for _, conn := range slow {
		h.remove(conn)
	}
}

// NoteChanged checks all open connections of a note now: call it after someone
// lost access or got another permission, or the note got a new key or was
// deleted.
func (h *Hub) NoteChanged(noteID uuid.UUID) {
	if err := h.publish(envelope{NoteID: noteID, Recheck: true}); err != nil {
		log.Printf("Live editing: connections are checked later, publishing failed: %v", err)
	}
}

// broadcastToNote sends message to every connection on the note except the
// one with excludeConnID, or only to message.To.
func (h *Hub) broadcastToNote(noteID uuid.UUID, message WSMessage, excludeConnID string) error {
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	return h.publish(envelope{NoteID: noteID, From: excludeConnID, To: message.To, Message: data})
}

func (h *Hub) broadcastPresence(conn *Connection, status string) error {
	return h.broadcastToNote(conn.NoteID, WSMessage{
		Type:         "presence",
		NoteID:       conn.NoteID.String(),
		ConnectionID: conn.ID,
		Content: PresenceMessage{
			UserID:  conn.UserID.String(),
			Status:  status,
			CanEdit: conn.CanEdit,
		},
	}, conn.ID)
}

// relay forwards a message read from conn to the note's other connections.
// The server never stores or reads Content.
func (h *Hub) relay(conn *Connection, msg WSMessage) error {
	switch msg.Type {
	case "edit", "state", "saved":
		if !conn.CanEdit {
			return nil
		}
	case "hello", "cursor":
	default:
		return nil
	}
	return h.broadcastToNote(conn.NoteID, WSMessage{
		Type:         msg.Type,
		NoteID:       conn.NoteID.String(),
		UserID:       conn.UserID.String(),
		ConnectionID: conn.ID,
		FromOwner:    conn.IsOwner,
		To:           msg.To,
		Content:      msg.Content,
	}, conn.ID)
}

// GetConnectedUsers returns the IDs of the users who have the note open on this
// replica.
func (h *Hub) GetConnectedUsers(noteID uuid.UUID) []string {
	h.mu.RLock()
	defer h.mu.RUnlock()

	noteConns := h.noteUsers[noteID]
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
