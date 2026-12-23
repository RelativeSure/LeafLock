package database

import (
	"context"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// An existing database still has uuid-ossp, pgcrypto, pg_trgm and v4
// defaults. Applying the schema moves every id column to uuidv7() and drops
// the old uuid_generate_v7() and the three extensions (#862). It runs in a transaction that is rolled back, so
// other packages using the test database are not affected.
func TestSchemaMovesRowIDsToUUIDv7(t *testing.T) {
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

	tx, err := pool.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()

	// The state before #862
	_, err = tx.Exec(ctx, `
		CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
		CREATE EXTENSION IF NOT EXISTS "pgcrypto";
		CREATE EXTENSION IF NOT EXISTS "pg_trgm";
		ALTER TABLE tags ALTER COLUMN id SET DEFAULT uuid_generate_v4();
		CREATE OR REPLACE FUNCTION uuid_generate_v7() RETURNS UUID AS 'SELECT gen_random_uuid()' LANGUAGE sql;
		ALTER TABLE notes ALTER COLUMN id SET DEFAULT uuid_generate_v7();`)
	require.NoError(t, err)

	_, err = tx.Exec(ctx, DatabaseSchema)
	require.NoError(t, err)

	rows, err := tx.Query(ctx, `
		SELECT table_name, column_default FROM information_schema.columns
		WHERE table_schema = 'public' AND column_name = 'id' AND data_type = 'uuid'`)
	require.NoError(t, err)
	defaults := map[string]string{}
	for rows.Next() {
		var table, def string
		require.NoError(t, rows.Scan(&table, &def))
		defaults[table] = def
	}
	require.NoError(t, rows.Err())
	require.Len(t, defaults, 17)
	for table, def := range defaults {
		require.Equal(t, "uuidv7()", def, "default of %s.id", table)
	}

	var exts []string
	require.NoError(t, tx.QueryRow(ctx, `
		SELECT COALESCE(array_agg(extname::text), '{}') FROM pg_extension
		WHERE extname IN ('uuid-ossp', 'pgcrypto', 'pg_trgm')`).Scan(&exts))
	require.Empty(t, exts, "unused extensions should be dropped")
	var fn bool
	require.NoError(t, tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_proc WHERE proname = 'uuid_generate_v7')`).Scan(&fn))
	require.False(t, fn, "uuid_generate_v7() should be dropped")

	var id uuid.UUID
	require.NoError(t, tx.QueryRow(ctx, `
		WITH owner AS (
			INSERT INTO users (email_plaintext, email_hash, password_hash, salt)
			VALUES ('uuidv7@example.com', 'uuidv7', 'x', 'salt') RETURNING id
		)
		INSERT INTO tags (user_id, name_encrypted)
		SELECT id, 'x' FROM owner
		RETURNING id`).Scan(&id))
	require.Equal(t, uuid.Version(7), id.Version())
}

func TestServerVersionError(t *testing.T) {
	require.NoError(t, serverVersionError(180000))
	require.NoError(t, serverVersionError(190000))
	err := serverVersionError(170012)
	require.EqualError(t, err, "PostgreSQL 17.12 is too old: LeafLock needs PostgreSQL 18 or newer for uuidv7()")
}

func TestCheckServerVersionAcceptsTestDatabase(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the test database (make test-db-up)")
	}
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = "postgres://test:test@localhost:5433/leaflock_test?sslmode=disable" // secretlint-disable-line
	}
	pool, err := SetupDatabaseFast(url)
	if err != nil {
		t.Skipf("needs the test database (make test-db-up): %v", err)
	}
	t.Cleanup(pool.Close)
	require.NoError(t, checkServerVersion(context.Background(), pool))
}
