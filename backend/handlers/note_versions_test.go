package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"leaflock/crypto"
	appdb "leaflock/database"
)

func TestContentDigestIsSHA256(t *testing.T) {
	want := sha256.Sum256([]byte("ciphertext"))
	require.Equal(t, want[:], contentDigest([]byte("ciphertext")))
}

// versionsTestNote creates a user, workspace and note in the test database
// and returns the pool, note and user IDs. Skips when no test database runs.
func versionsTestNote(t *testing.T) (*pgxpool.Pool, uuid.UUID, uuid.UUID) {
	t.Helper()
	if testing.Short() {
		t.Skip("needs the test database (make test-db-up)")
	}
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = "postgres://test:test@localhost:5433/leaflock_test?sslmode=disable" // secretlint-disable-line
	}
	pool, err := appdb.SetupDatabase(url)
	if err != nil {
		t.Skipf("needs the test database (make test-db-up): %v", err)
	}
	t.Cleanup(pool.Close)

	ctx := context.Background()
	email := fmt.Sprintf("versions-%s@example.com", uuid.NewString())
	var userID, workspaceID, noteID uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO users (email_plaintext, email_hash, password_hash, salt, master_key_encrypted)
		VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt', 'key') RETURNING id`, email).Scan(&userID))
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID) })
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO workspaces (name_encrypted, owner_id, encryption_key_encrypted)
		VALUES ('ws', $1, 'key') RETURNING id`, userID).Scan(&workspaceID))
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO notes (workspace_id, title_encrypted, content_encrypted, content_hash, created_by)
		VALUES ($1, 't', 'c', 'h', $2) RETURNING id`, workspaceID, userID).Scan(&noteID))
	return pool, noteID, userID
}

func versionNumbers(t *testing.T, pool *pgxpool.Pool, noteID uuid.UUID) []int {
	t.Helper()
	rows, err := pool.Query(context.Background(),
		`SELECT version_number FROM note_versions WHERE note_id = $1 ORDER BY version_number`, noteID)
	require.NoError(t, err)
	defer rows.Close()
	var out []int
	for rows.Next() {
		var n int
		require.NoError(t, rows.Scan(&n))
		out = append(out, n)
	}
	return out
}

// Autosave sends a save every few seconds; only the first in a burst of
// editing becomes a version, and a forced snapshot (restore) always does.
func TestSnapshotNoteVersionKeepsOnePerInterval(t *testing.T) {
	pool, noteID, userID := versionsTestNote(t)
	ctx := context.Background()
	snap := func(version int, force bool) {
		require.NoError(t, snapshotNoteVersion(ctx, pool, noteID, userID, version, []byte("t"), []byte("c"), []byte("h"), force))
	}

	snap(1, false)
	snap(2, false)
	snap(3, false)
	require.Equal(t, []int{1}, versionNumbers(t, pool, noteID), "saves within the interval add no versions")

	snap(4, true)
	require.Equal(t, []int{1, 4}, versionNumbers(t, pool, noteID), "a forced snapshot is always kept")

	// Age the newest version past the interval: the next save snapshots again
	_, err := pool.Exec(ctx, `UPDATE note_versions SET created_at = $2 WHERE note_id = $1`,
		noteID, time.Now().Add(-versionSnapshotInterval-time.Second))
	require.NoError(t, err)
	snap(5, false)
	require.Equal(t, []int{1, 4, 5}, versionNumbers(t, pool, noteID))
}

func TestSnapshotNoteVersionPrunesToRetention(t *testing.T) {
	pool, noteID, userID := versionsTestNote(t)
	ctx := context.Background()
	_, err := pool.Exec(ctx, `UPDATE notes SET retention_policy = 10 WHERE id = $1`, noteID)
	require.NoError(t, err)

	for v := 1; v <= 13; v++ {
		require.NoError(t, snapshotNoteVersion(ctx, pool, noteID, userID, v, []byte("t"), []byte("c"), []byte("h"), true))
	}

	got := versionNumbers(t, pool, noteID)
	require.Len(t, got, 10)
	require.Equal(t, 4, got[0], "the oldest versions go first")
	require.Equal(t, 13, got[len(got)-1])
}

func TestSnapshotNoteVersionIgnoresDuplicateVersionNumbers(t *testing.T) {
	pool, noteID, userID := versionsTestNote(t)
	ctx := context.Background()
	require.NoError(t, snapshotNoteVersion(ctx, pool, noteID, userID, 7, []byte("t"), []byte("first"), []byte("h"), true))
	require.NoError(t, snapshotNoteVersion(ctx, pool, noteID, userID, 7, []byte("t"), []byte("second"), []byte("h"), true))

	var content []byte
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT content_encrypted FROM note_versions WHERE note_id = $1 AND version_number = 7`, noteID).Scan(&content))
	require.True(t, bytes.Equal([]byte("first"), content))
}

func TestGetNoteVersion(t *testing.T) {
	pool, noteID, userID := versionsTestNote(t)
	ctx := context.Background()
	require.NoError(t, snapshotNoteVersion(ctx, pool, noteID, userID, 3, []byte("title-3"), []byte("content-3"), []byte("h"), true))

	handler := NewNotesHandler(pool, crypto.NewCryptoService(make([]byte, 32)))
	get := func(asUser uuid.UUID, version string) (int, map[string]interface{}) {
		app := fiber.New()
		app.Get("/notes/:id/versions/:version", func(c *fiber.Ctx) error {
			c.Locals("user_id", asUser)
			return handler.GetNoteVersion(c)
		})
		resp, err := app.Test(httptest.NewRequest("GET", "/notes/"+noteID.String()+"/versions/"+version, nil))
		require.NoError(t, err)
		var body map[string]interface{}
		_ = json.NewDecoder(resp.Body).Decode(&body)
		return resp.StatusCode, body
	}

	status, body := get(userID, "3")
	require.Equal(t, 200, status)
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte("content-3")), body["content_encrypted"])
	require.Equal(t, base64.StdEncoding.EncodeToString([]byte("title-3")), body["title_encrypted"])

	status, _ = get(userID, "99")
	require.Equal(t, 404, status, "missing version")

	status, _ = get(uuid.New(), "3")
	require.Equal(t, 404, status, "someone else's note")

	status, _ = get(userID, "abc")
	require.Equal(t, 400, status)
}
