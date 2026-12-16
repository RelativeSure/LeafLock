package database

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// Existing databases hold sign-up audit entries with the email in plain text.
// Applying the schema strips it and leaves the rest of the metadata.
func TestSchemaStripsEmailFromSignupAuditEntries(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the test database (make test-db-up)")
	}
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = "postgres://test:test@localhost:5433/leaflock_test?sslmode=disable" // secretlint-disable-line
	}
	pool, err := SetupDatabase(url)
	if err != nil {
		t.Skipf("needs the test database (make test-db-up): %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()

	var id string
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO audit_log (action, resource_type, metadata)
		VALUES ('user_registered', 'auth', '{"email": "old@example.com", "workspace_id": "w-1"}')
		RETURNING id`).Scan(&id))
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM audit_log WHERE id = $1`, id) })

	_, err = pool.Exec(ctx, DatabaseSchema)
	require.NoError(t, err)

	var metadata string
	require.NoError(t, pool.QueryRow(ctx, `SELECT metadata::text FROM audit_log WHERE id = $1`, id).Scan(&metadata))
	require.NotContains(t, metadata, "old@example.com")
	require.Contains(t, metadata, `"workspace_id": "w-1"`)
}
