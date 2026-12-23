package websocket

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	fastws "github.com/fasthttp/websocket"
	fiberws "github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
)

const testRecheckInterval = 20 * time.Millisecond

// recheckFixture is a server whose session and permissions a test can change
// while connections are open.
type recheckFixture struct {
	accessDB // its permissions are replaced by permission below
	hub      *Hub
	url      string
	returned chan struct{} // one value for each HandleWebSocket that returned

	mu         sync.Mutex
	permission *string // of everyone but the owner
	keyEpoch   int
	active     bool
	sessionErr error
	accessErr  error
	checks     int
}

type failingRow struct{ err error }

func (r failingRow) Scan(...any) error { return r.err }

func (f *recheckFixture) QueryRow(_ context.Context, _ string, args ...any) pgx.Row {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.accessErr != nil {
		return failingRow{f.accessErr}
	}
	return accessRow{isOwner: args[1].(uuid.UUID) == f.owner, permission: f.permission, keyEpoch: f.keyEpoch}
}

func (f *recheckFixture) sessionActive(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checks++
	return f.active, f.sessionErr
}

func (f *recheckFixture) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// waitForChecks waits until n more checks have started.
func (f *recheckFixture) waitForChecks(t *testing.T, n int) {
	t.Helper()
	count := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.checks
	}
	want := count() + n
	waitFor(t, func() bool { return count() >= want })
}

func newRecheckFixture(t *testing.T) *recheckFixture {
	t.Helper()
	write := "write"
	f := &recheckFixture{
		accessDB: accessDB{owner: uuid.New()}, hub: NewHub(), active: true, permission: &write,
		returned: make(chan struct{}, 10),
	}
	f.hub.recheckInterval = testRecheckInterval
	go f.hub.Run()
	t.Cleanup(f.hub.Close)

	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	app.Use("/ws", func(c *fiber.Ctx) error {
		c.Locals("note_id", uuid.MustParse(c.Query("note_id")))
		c.Locals("user_id", uuid.MustParse(c.Query("user")))
		return c.Next()
	})
	app.Get("/ws", fiberws.New(func(c *fiberws.Conn) {
		HandleWebSocket(c, f.hub, f, f.sessionActive)
		f.returned <- struct{}{}
	}))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })
	f.url = "ws://" + ln.Addr().String() + "/ws"
	return f
}

func (f *recheckFixture) dial(t *testing.T, user, note uuid.UUID) *fastws.Conn {
	t.Helper()
	open := func() int {
		f.hub.mu.RLock()
		defer f.hub.mu.RUnlock()
		return len(f.hub.connections)
	}
	before := open()
	c, _, err := fastws.DefaultDialer.Dial(fmt.Sprintf("%s?note_id=%s&user=%s", f.url, note, user), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	waitFor(t, func() bool { return open() == before+1 })
	return c
}

func (f *recheckFixture) requireReturned(t *testing.T) {
	t.Helper()
	select {
	case <-f.returned:
	case <-time.After(3 * time.Second):
		t.Fatal("HandleWebSocket is still running")
	}
}

func requireClosedWith(t *testing.T, c *fastws.Conn, code int) {
	t.Helper()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
	for {
		if _, _, err := c.ReadMessage(); err != nil {
			require.True(t, fastws.IsCloseError(err, code), "%v", err)
			return
		}
	}
}

func TestRecheckClosesAConnectionWhenItsAccessChanges(t *testing.T) {
	read := "read"
	for name, test := range map[string]struct {
		change func(f *recheckFixture)
		code   int
	}{
		"lost the note":      {func(f *recheckFixture) { f.permission = nil }, fastws.ClosePolicyViolation},
		"may only read now":  {func(f *recheckFixture) { f.permission = &read }, closeReconnect},
		"note has a new key": {func(f *recheckFixture) { f.keyEpoch = 2 }, closeReconnect},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRecheckFixture(t)
			note := uuid.New()
			other := f.dial(t, uuid.New(), note)
			f.waitForChecks(t, 2) // stays open until then
			f.set(func() { test.change(f) })
			requireClosedWith(t, other, test.code)
			f.requireReturned(t)
			require.Empty(t, f.hub.GetConnectedUsers(note))
		})
	}
}

func TestNoteChangedChecksWithoutWaitingForTheInterval(t *testing.T) {
	f := newRecheckFixture(t)
	f.hub.recheckInterval = time.Hour
	note := uuid.New()
	changed, unchanged := f.dial(t, uuid.New(), note), f.dial(t, f.owner, note)
	f.set(func() { f.permission = nil })
	f.hub.NoteChanged(note)
	requireClosedWith(t, changed, fastws.ClosePolicyViolation)
	// The client gets the close message just before the hub lets go of it
	f.requireReturned(t)
	require.Equal(t, []string{f.owner.String()}, f.hub.GetConnectedUsers(note))
	require.NoError(t, unchanged.WriteJSON(WSMessage{Type: "cursor"}))
}

func TestAClientThatFloodsIsDisconnected(t *testing.T) {
	f := newRecheckFixture(t)
	c := f.dial(t, f.owner, uuid.New())
	for range maxMessages + 1 {
		require.NoError(t, c.WriteJSON(WSMessage{Type: "cursor"}))
	}
	requireClosedWith(t, c, fastws.CloseTryAgainLater)
}

// The client neither reads nor answers the close message, and keeps sending.
func TestRecheckEndsAConnectionWhoseClientIgnoresTheCloseMessage(t *testing.T) {
	f := newRecheckFixture(t)
	c := f.dial(t, f.owner, uuid.New())
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				_ = c.WriteJSON(WSMessage{Type: "cursor"})
			}
		}
	}()

	f.set(func() { f.active = false })
	f.requireReturned(t)
}

// The hub does this when its Redis subscription breaks. A connection left open
// would look live to its client but get no messages.
func TestADroppedConnectionEndsEvenIfItsClientDoesNothing(t *testing.T) {
	f := newRecheckFixture(t)
	f.dial(t, f.owner, uuid.New())
	f.waitForChecks(t, 1)
	f.hub.dropAll()
	f.requireReturned(t)
}

// queueEdits lets the owner send n large edits to a client on the same note.
func (f *recheckFixture) queueEdits(t *testing.T, n int) (client *fastws.Conn) {
	t.Helper()
	note := uuid.New()
	owner, client := f.dial(t, f.owner, note), f.dial(t, uuid.New(), note)
	content := strings.Repeat("x", 1<<19)
	for range n {
		require.NoError(t, owner.WriteJSON(WSMessage{Type: "edit", Content: content}))
	}
	return client
}

func TestAClientThatNeverReadsIsDisconnected(t *testing.T) {
	f := newRecheckFixture(t)
	f.hub.writeTimeout = 100 * time.Millisecond
	f.queueEdits(t, 60)
	f.requireReturned(t)
}

// The client first reads nothing for longer than recheck waits to send its close
// message (1 second). Reading everything queued would then take over 8 seconds.
func TestQueuedEditsAreNotSentAfterTheSessionEnded(t *testing.T) {
	f := newRecheckFixture(t)
	client := f.queueEdits(t, 60)
	go func() {
		time.Sleep(1500 * time.Millisecond)
		for {
			if _, _, err := client.ReadMessage(); err != nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	f.set(func() { f.active = false })
	f.requireReturned(t) // the owner and the client, in any order
	f.requireReturned(t)
}

func TestRecheckErrors(t *testing.T) {
	down := errors.New("connection refused")

	for name, fail := range map[string]func(f *recheckFixture, err error){
		"session":  func(f *recheckFixture, err error) { f.sessionErr = err },
		"database": func(f *recheckFixture, err error) { f.accessErr = err },
	} {
		t.Run(name+" error in every check closes the connection", func(t *testing.T) {
			f := newRecheckFixture(t)
			c := f.dial(t, f.owner, uuid.New())
			f.set(func() { fail(f, down) })
			requireClosedWith(t, c, fastws.CloseTryAgainLater)
			f.requireReturned(t)
		})
	}

	t.Run("a check that succeeds starts the count again", func(t *testing.T) {
		f := newRecheckFixture(t)
		conn := &Connection{UserID: f.owner, NoteID: uuid.New(), CanEdit: true, recheckNow: make(chan struct{}, 12)}
		for range 12 {
			conn.recheckNow <- struct{}{}
		}
		calls := 0
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		// Fails twice, succeeds once, and so on. Reaching the limit would use
		// conn.Conn, which is nil here, and panic.
		conn.recheck(ctx, NewHub(), f, func(context.Context) (bool, error) {
			calls++
			if calls == 12 {
				cancel()
			}
			if calls%maxFailedRechecks == 0 {
				return true, nil
			}
			return false, down
		})
		require.Equal(t, 12, calls)
	})

	t.Run("lost access counts also when the session can't be checked", func(t *testing.T) {
		f := newRecheckFixture(t)
		f.sessionErr, f.permission = down, nil
		code, _, _ := (&Connection{UserID: uuid.New()}).check(context.Background(), f, f.sessionActive)
		require.Equal(t, fastws.ClosePolicyViolation, code)
	})

	t.Run("a session check that hangs leaves time for the access check", func(t *testing.T) {
		f := newRecheckFixture(t)
		f.permission = nil
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		code, _, _ := (&Connection{UserID: uuid.New()}).check(ctx, f, func(ctx context.Context) (bool, error) {
			<-ctx.Done()
			f.set(func() { f.accessErr = ctx.Err() }) // too late for the database as well
			return false, ctx.Err()
		})
		require.Equal(t, fastws.ClosePolicyViolation, code)
	})
}

// Everything HandleWebSocket started ends with the connection.
func TestRecheckStopsWhenTheClientLeaves(t *testing.T) {
	f := newRecheckFixture(t)
	c := f.dial(t, f.owner, uuid.New())
	f.waitForChecks(t, 2)
	require.NoError(t, c.Close())
	f.requireReturned(t)

	f.mu.Lock()
	after := f.checks
	f.mu.Unlock()
	time.Sleep(5 * testRecheckInterval)
	f.mu.Lock()
	defer f.mu.Unlock()
	require.Equal(t, after, f.checks)
}
