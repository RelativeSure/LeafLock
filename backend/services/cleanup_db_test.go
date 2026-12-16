package services

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"leaflock/database"
)

// Runs against the test database (make test-db-up). Other tests share it, so
// this checks its own notes rather than totals.
func TestRunCleanupTasksDeletesOnlyNotesTrashedOver30DaysAgo(t *testing.T) {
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

	email := fmt.Sprintf("cleanup-%s@example.com", uuid.NewString())
	var userID, workspaceID uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO users (email_plaintext, email_hash, password_hash, salt, master_key_encrypted)
		VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt', 'key') RETURNING id`, email).Scan(&userID))
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO workspaces (name_encrypted, owner_id, encryption_key_encrypted)
		VALUES ('ws', $1, 'key') RETURNING id`, userID).Scan(&workspaceID))
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM workspaces WHERE id = $1`, workspaceID)
		_, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})

	trashed := func(daysAgo int) uuid.UUID {
		var id uuid.UUID
		require.NoError(t, pool.QueryRow(ctx, `
			INSERT INTO notes (workspace_id, title_encrypted, content_encrypted, content_hash, created_by, deleted_at)
			VALUES ($1, 't', 'c', 'h', $2, NOW() - make_interval(days => $3)) RETURNING id`,
			workspaceID, userID, daysAgo).Scan(&id))
		return id
	}
	old, recent := trashed(31), trashed(5)

	res := RunCleanupTasks(ctx, pool)

	require.Empty(t, res.FailedSteps)
	require.GreaterOrEqual(t, res.DeletedNotes, int64(1), "the count comes from the DELETE")
	var oldLeft, recentLeft int
	require.NoError(t, pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM notes WHERE id = $1),
		(SELECT count(*) FROM notes WHERE id = $2)`, old, recent).Scan(&oldLeft, &recentLeft))
	require.Equal(t, 0, oldLeft, "trashed 31 days ago: deleted")
	require.Equal(t, 1, recentLeft, "trashed 5 days ago: kept")
}
