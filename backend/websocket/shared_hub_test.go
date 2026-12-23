package websocket

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

// replica returns the hub of one of several backend processes that share mr.
func replica(t *testing.T, mr *miniredis.Miniredis) *Hub {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	hub := NewSharedHub(rdb)
	go hub.Run()
	t.Cleanup(hub.Close)
	waitForListening(t, hub, true)
	return hub
}

func waitForListening(t *testing.T, hub *Hub, want bool) {
	t.Helper()
	waitFor(t, func() bool {
		hub.mu.RLock()
		defer hub.mu.RUnlock()
		return hub.listening == want
	})
}

func openConnection(t *testing.T, hub *Hub, note uuid.UUID, canEdit bool) *Connection {
	t.Helper()
	conn := &Connection{
		ID: uuid.Must(uuid.NewV7()).String(), UserID: uuid.New(), NoteID: note, CanEdit: canEdit,
		Send: make(chan []byte, 8), recheckNow: make(chan struct{}, 1),
	}
	require.True(t, hub.RegisterConnection(conn))
	return conn
}

func next(t *testing.T, conn *Connection) WSMessage {
	t.Helper()
	select {
	case data, open := <-conn.Send:
		require.True(t, open, "the connection was dropped")
		var msg WSMessage
		require.NoError(t, json.Unmarshal(data, &msg))
		return msg
	case <-time.After(3 * time.Second):
		t.Fatal("no message")
		return WSMessage{}
	}
}

func TestReplicasPassMessagesOn(t *testing.T) {
	mr := miniredis.RunT(t)
	here, there := replica(t, mr), replica(t, mr)
	note := uuid.New()
	sender, same := openConnection(t, here, note, true), openConnection(t, here, note, false)
	remote, otherNote := openConnection(t, there, note, true), openConnection(t, there, uuid.New(), true)

	sender.IsOwner = true
	require.NoError(t, here.relay(sender, WSMessage{Type: "edit", Content: "to all"}))
	require.NoError(t, here.relay(sender, WSMessage{Type: "state", To: remote.ID, Content: "to one"}))
	// Nobody can pass as someone else: the server fills these in
	require.NoError(t, there.relay(remote, WSMessage{
		Type: "edit", Content: "last", UserID: sender.UserID.String(), ConnectionID: sender.ID, FromOwner: true,
	}))

	require.Equal(t, "to all", next(t, same).Content)
	last := next(t, same)
	require.Equal(t, "last", last.Content, "a message for someone else doesn't arrive")
	require.Equal(t, []any{remote.UserID.String(), remote.ID, false}, []any{last.UserID, last.ConnectionID, last.FromOwner})
	got := next(t, remote)
	require.Equal(t, "to all", got.Content)
	require.Equal(t, sender.ID, got.ConnectionID)
	require.True(t, got.FromOwner)
	require.Equal(t, "to one", next(t, remote).Content)
	require.Equal(t, "last", next(t, sender).Content)
	require.Empty(t, otherNote.Send)

	here.NoteChanged(note)
	for _, conn := range []*Connection{sender, same, remote} {
		waitFor(t, func() bool { return len(conn.recheckNow) == 1 })
	}
	require.Empty(t, otherNote.recheckNow)
}

func TestExactlyOneOfSeveralEditorsIsFirst(t *testing.T) {
	mr := miniredis.RunT(t)
	hubs := []*Hub{replica(t, mr), replica(t, mr)}
	note, ctx := uuid.New(), context.Background()
	reader := openConnection(t, hubs[0], note, false)
	_, err := hubs[0].join(ctx, reader)
	require.NoError(t, err)

	var wg sync.WaitGroup
	first := make(chan *Connection, 10)
	for i := range 10 {
		conn := openConnection(t, hubs[i%2], note, true)
		wg.Go(func() {
			editors, err := hubs[i%2].join(ctx, conn)
			if err == nil && len(editors) == 0 {
				first <- conn
			}
		})
	}
	wg.Wait()
	require.Len(t, first, 1, "a reader doesn't count")

	// Entries of a crashed replica go stale
	stale := (<-first).ID
	mr.HSet(memberPrefix+note.String(), stale, "1:1000")
	editors, err := hubs[0].join(ctx, openConnection(t, hubs[0], note, true))
	require.NoError(t, err)
	require.Len(t, editors, 9)
	require.NotContains(t, editors, stale)
	require.Positive(t, mr.TTL(memberPrefix+note.String()))
}

func TestConnectionsEndWhenMessagesCouldBeMissed(t *testing.T) {
	mr := miniredis.RunT(t)
	hub := replica(t, mr)
	conn := openConnection(t, hub, uuid.New(), true)
	mr.Close()
	select {
	case _, open := <-conn.Send:
		require.False(t, open)
	case <-time.After(3 * time.Second):
		t.Fatal("the connection is still open")
	}
	require.False(t, hub.RegisterConnection(&Connection{ID: "x", Send: make(chan []byte, 1)}))
	require.NoError(t, mr.Restart())
	waitForListening(t, hub, true)
}
