package websocket

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	fastws "github.com/fasthttp/websocket"
	fiberws "github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"leaflock/database"
)

// startWSServer serves HandleWebSocket at /ws. The stand-in for the session
// check in routes.go sets user_id and note_id only when ?user= and ?note_id= are
// UUIDs, so a request without them reaches the handler as it is.
func startWSServer(t *testing.T, db database.Database) (*Hub, string) {
	t.Helper()
	hub := NewHub()
	go hub.Run()
	t.Cleanup(hub.Close)

	app := fiber.New()
	app.Use("/ws", func(c *fiber.Ctx) error {
		if id, err := uuid.Parse(c.Query("user")); err == nil {
			c.Locals("user_id", id)
		}
		if id, err := uuid.Parse(c.Query("note_id")); err == nil {
			c.Locals("note_id", id)
		}
		return c.Next()
	})
	app.Get("/ws", fiberws.New(func(c *fiberws.Conn) { HandleWebSocket(c, hub, db, alwaysActive) }))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = app.Listener(ln) }()
	t.Cleanup(func() { _ = app.Shutdown() })
	return hub, "ws://" + ln.Addr().String() + "/ws"
}

// alwaysActive is the session check of a session that never ends.
func alwaysActive(context.Context) (bool, error) { return true, nil }

// requireRejected dials url and expects the server to close the connection
// without registering it with the hub.
func requireRejected(t *testing.T, hub *Hub, url string) {
	t.Helper()
	c, _, err := fastws.DefaultDialer.Dial(url, nil)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
	_, _, err = c.ReadMessage()
	require.Error(t, err)
	var netErr net.Error
	if errors.As(err, &netErr) {
		require.False(t, netErr.Timeout(), "the server should close the connection, not leave it open")
	}
	hub.mu.RLock()
	defer hub.mu.RUnlock()
	require.Empty(t, hub.connections)
}

// requireRegistered dials url and waits until the hub holds the connection,
// then returns whether it may edit.
func requireRegistered(t *testing.T, hub *Hub, url string) bool {
	t.Helper()
	c, _, err := fastws.DefaultDialer.Dial(url, nil)
	require.NoError(t, err)
	var canEdit bool
	waitFor(t, func() bool {
		hub.mu.RLock()
		defer hub.mu.RUnlock()
		for _, conn := range hub.connections {
			canEdit = conn.CanEdit
			return true
		}
		return false
	})
	require.NoError(t, c.Close())
	waitFor(t, func() bool {
		hub.mu.RLock()
		defer hub.mu.RUnlock()
		return len(hub.connections) == 0
	})
	return canEdit
}

func TestHandleWebSocketRejectsMissingUserAndBadNoteID(t *testing.T) {
	owner, noteID := uuid.New(), uuid.New()
	hub, url := startWSServer(t, accessDB{owner: owner})

	t.Run("no user", func(t *testing.T) {
		requireRejected(t, hub, fmt.Sprintf("%s?note_id=%s", url, noteID))
	})
	t.Run("no note", func(t *testing.T) {
		requireRejected(t, hub, fmt.Sprintf("%s?note_id=nope&user=%s", url, owner))
	})
}

// The access query runs against the real schema: owners and collaborators
// get in, with edit rights by permission; strangers and trashed notes don't.
func TestHandleWebSocketAccessAgainstDatabase(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the test database (make test-db-up)")
	}
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = "postgres://test:test@localhost:5433/leaflock_test?sslmode=disable" // secretlint-disable-line
	}
	pool, err := database.SetupDatabase(url)
	if err != nil {
		t.Skipf("needs the test database (make test-db-up): %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	owner, reader, writer, stranger := newUser(t, pool), newUser(t, pool), newUser(t, pool), newUser(t, pool)
	var workspace, note, trashed uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO workspaces (owner_id)
		VALUES ($1) RETURNING id`, owner).Scan(&workspace))
	for _, dest := range []*uuid.UUID{&note, &trashed} {
		require.NoError(t, pool.QueryRow(ctx, `
			INSERT INTO notes (workspace_id, title_encrypted, content_encrypted, content_hash, created_by)
			VALUES ($1, 't', 'c', 'h', $2) RETURNING id`, workspace, owner).Scan(dest))
	}
	_, err = pool.Exec(ctx, `UPDATE notes SET deleted_at = NOW() WHERE id = $1`, trashed)
	require.NoError(t, err)
	for user, permission := range map[uuid.UUID]string{reader: "read", writer: "write"} {
		// With a note key: the schema removes collaborators that have none, and
		// another package may be running it right now
		_, err = pool.Exec(ctx, `
			WITH note_key AS (
				INSERT INTO note_keys (note_id, user_id, key_encrypted) VALUES ($1, $2, 'k')
			)
			INSERT INTO collaborations (note_id, user_id, permission)
			VALUES ($1, $2, $3)`, note, user, permission)
		require.NoError(t, err)
	}

	hub, wsURL := startWSServer(t, pool)
	at := func(user, n uuid.UUID) string { return fmt.Sprintf("%s?note_id=%s&user=%s", wsURL, n, user) }

	require.True(t, requireRegistered(t, hub, at(owner, note)), "the owner may edit")
	require.True(t, requireRegistered(t, hub, at(writer, note)), "a write collaborator may edit")
	require.False(t, requireRegistered(t, hub, at(reader, note)), "a read collaborator may not edit")
	requireRejected(t, hub, at(stranger, note))
	requireRejected(t, hub, at(owner, trashed))
}

func newUser(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("ws-%s@example.com", uuid.NewString())
	var id uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO users (email_plaintext, email_hash, password_hash, salt)
		VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt') RETURNING id`, email).Scan(&id))
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id) })
	return id
}
