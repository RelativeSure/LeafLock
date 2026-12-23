package websocket

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	fastws "github.com/fasthttp/websocket"
	fiberws "github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

// #891: a full send buffer used to close the channel in broadcastToNote, and
// unregister closed it again: "close of closed channel" inside Run, which
// took the backend down.
func TestSlowClientIsDroppedOnceAndHubKeepsRunning(t *testing.T) {
	hub := NewHub()
	go hub.Run()
	t.Cleanup(hub.Close)

	noteID := uuid.New()
	slow := &Connection{ID: "slow", UserID: uuid.New(), NoteID: noteID, Send: make(chan []byte, 1)}
	hub.RegisterConnection(slow)
	waitFor(t, func() bool { return len(hub.GetConnectedUsers(noteID)) == 1 })

	slow.Send <- []byte("fill") // buffer full
	_ = hub.broadcastToNote(noteID, WSMessage{Type: "edit"}, "")
	waitFor(t, func() bool { return len(hub.GetConnectedUsers(noteID)) == 0 })

	hub.UnregisterConnection(slow) // the writer and reader both do this as they exit
	hub.UnregisterConnection(slow)

	// Run is still alive and serving
	next := &Connection{ID: "next", UserID: uuid.New(), NoteID: noteID, Send: make(chan []byte, 8)}
	hub.RegisterConnection(next)
	waitFor(t, func() bool { return len(hub.GetConnectedUsers(noteID)) == 1 })
}

func TestTwoTabsOfOneUserBothReceiveAndOutliveEachOther(t *testing.T) {
	hub := NewHub()
	noteID, userID := uuid.New(), uuid.New()
	tab1 := &Connection{ID: "tab1", UserID: userID, NoteID: noteID, Send: make(chan []byte, 8)}
	tab2 := &Connection{ID: "tab2", UserID: userID, NoteID: noteID, Send: make(chan []byte, 8)}
	other := &Connection{ID: "other", UserID: uuid.New(), NoteID: noteID, Send: make(chan []byte, 8)}
	other.CanEdit = true
	addForTest(hub, tab1, tab2, other)

	require.Len(t, hub.GetConnectedUsers(noteID), 2, "one entry per user, not per tab")

	_ = hub.relay(other, WSMessage{Type: "edit", Content: "x"})
	require.Len(t, tab1.Send, 1)
	require.Len(t, tab2.Send, 1)

	require.True(t, hub.remove(tab2))
	require.False(t, hub.remove(tab2), "a second removal is a no-op")
	_ = hub.relay(other, WSMessage{Type: "edit", Content: "y"})
	require.Len(t, tab1.Send, 2, "closing one tab leaves the other connected")
}

func TestReadOnlyCollaboratorCannotRelayEdits(t *testing.T) {
	hub := NewHub()
	noteID := uuid.New()
	reader := &Connection{ID: "reader", UserID: uuid.New(), NoteID: noteID, Send: make(chan []byte, 8)}
	owner := &Connection{ID: "owner", UserID: uuid.New(), NoteID: noteID, Send: make(chan []byte, 8)}
	owner.CanEdit = true
	addForTest(hub, reader, owner)

	_ = hub.relay(reader, WSMessage{Type: "edit", Content: "x"})
	_ = hub.relay(reader, WSMessage{Type: "unknown"})
	require.Len(t, owner.Send, 0, "edits and unknown types from a reader are dropped")

	_ = hub.relay(reader, WSMessage{Type: "cursor", Content: 3})
	require.Len(t, owner.Send, 1, "cursor still goes through")
	_ = hub.relay(owner, WSMessage{Type: "edit", Content: "y"})
	require.Len(t, reader.Send, 1)
}

// accessDB answers HandleWebSocket's access query: owner, or the collaborator
// permission given for the user.
type accessDB struct {
	owner       uuid.UUID
	permissions map[uuid.UUID]string
}

type accessRow struct {
	isOwner    bool
	permission *string
	keyEpoch   int
}

func (r accessRow) Scan(dest ...interface{}) error {
	*dest[0].(*bool) = r.isOwner
	*dest[1].(**string) = r.permission
	*dest[2].(*int) = r.keyEpoch
	return nil
}

func (db accessDB) QueryRow(_ context.Context, _ string, args ...interface{}) pgx.Row {
	user := args[1].(uuid.UUID)
	row := accessRow{isOwner: user == db.owner}
	if p, ok := db.permissions[user]; ok {
		row.permission = &p
	}
	return row
}
func (accessDB) Query(context.Context, string, ...interface{}) (pgx.Rows, error) {
	return nil, fmt.Errorf("not used")
}
func (accessDB) Exec(context.Context, string, ...interface{}) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, fmt.Errorf("not used")
}
func (accessDB) Begin(context.Context) (pgx.Tx, error) { return nil, fmt.Errorf("not used") }

// A real server and real clients, through HandleWebSocket.
func TestWebSocketEndToEnd(t *testing.T) {
	owner, reader, stranger := uuid.New(), uuid.New(), uuid.New()
	noteID := uuid.New()
	db := accessDB{owner: owner, permissions: map[uuid.UUID]string{reader: "read"}}

	hub := NewHub()
	go hub.Run()
	t.Cleanup(hub.Close)

	app := fiber.New()
	app.Use("/ws", func(c *fiber.Ctx) error {
		// Stands in for the session check in routes.go
		id, err := uuid.Parse(c.Query("user"))
		if err != nil {
			return fiber.ErrUnauthorized
		}
		c.Locals("note_id", uuid.MustParse(c.Query("note_id")))
		c.Locals("user_id", id)
		return c.Next()
	})
	app.Get("/ws", fiberws.New(func(c *fiberws.Conn) { HandleWebSocket(c, hub, db, alwaysActive) }))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })

	// Close every client and wait until the server has removed them all.
	// Otherwise a handler still unregistering after the test returns sets the
	// process-wide connections gauge and breaks the next test (it made
	// TestHubReportsOpenConnectionsToMetrics flaky in CI). Registered last, so
	// it runs before the server and hub stop.
	var clients []*fastws.Conn
	t.Cleanup(func() {
		for _, c := range clients {
			_ = c.Close()
		}
		waitFor(t, func() bool {
			hub.mu.RLock()
			defer hub.mu.RUnlock()
			return len(hub.connections) == 0
		})
	})

	dial := func(user uuid.UUID) *fastws.Conn {
		t.Helper()
		url := fmt.Sprintf("ws://%s/ws?note_id=%s&user=%s", ln.Addr(), noteID, user)
		c, _, err := fastws.DefaultDialer.Dial(url, nil)
		require.NoError(t, err)
		clients = append(clients, c)
		return c
	}
	send := func(c *fastws.Conn, msgType string, content interface{}) {
		t.Helper()
		require.NoError(t, c.WriteJSON(WSMessage{Type: msgType, Content: content}))
	}

	tab1, tab2, ro := dial(owner), dial(owner), dial(reader)
	// Wait for all three connections. GetConnectedUsers counts the owner once,
	// so it can report 2 before tab2 has registered.
	waitFor(t, func() bool {
		hub.mu.RLock()
		defer hub.mu.RUnlock()
		return len(hub.noteUsers[noteID]) == 3
	})

	// A read-only collaborator's edit is dropped; their cursor reaches both owner tabs
	send(ro, "edit", "should not arrive")
	send(ro, "cursor", 7)
	require.Equal(t, "cursor", nextNonPresence(t, tab1).Type)
	require.Equal(t, "cursor", nextNonPresence(t, tab2).Type)

	// The owner's edit reaches the reader
	send(tab1, "edit", "hello")
	got := nextNonPresence(t, ro)
	require.Equal(t, "edit", got.Type)
	require.Equal(t, "hello", got.Content)

	// Closing one owner tab leaves the other receiving
	require.NoError(t, tab2.Close())
	send(ro, "cursor", 8)
	require.Equal(t, "cursor", nextNonPresence(t, tab1).Type)

	// A frame over maxMessageBytes ends that connection, not the server
	big := strings.Repeat("a", maxMessageBytes+1)
	_ = ro.WriteJSON(WSMessage{Type: "cursor", Content: big})
	require.NoError(t, ro.SetReadDeadline(time.Now().Add(3*time.Second)))
	for {
		if _, _, err := ro.ReadMessage(); err != nil {
			break // closed by the server
		}
	}
	send(tab1, "edit", "still up")
	waitFor(t, func() bool { return len(hub.GetConnectedUsers(noteID)) == 1 })

	// No access: the server closes right after the upgrade
	s := dial(stranger)
	require.NoError(t, s.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, _, err = s.ReadMessage()
	require.Error(t, err)
}

func nextNonPresence(t *testing.T, c *fastws.Conn) WSMessage {
	t.Helper()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
	for {
		_, data, err := c.ReadMessage()
		require.NoError(t, err)
		var msg WSMessage
		require.NoError(t, json.Unmarshal(data, &msg))
		if msg.Type != "presence" && msg.Type != "welcome" {
			return msg
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 3s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
