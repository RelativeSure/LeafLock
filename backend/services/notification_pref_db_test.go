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

func TestCheckUserEmailPreferenceRejectsUnknownType(t *testing.T) {
	_, err := (&NotificationService{}).CheckUserEmailPreference(context.Background(), uuid.NewString(), "digest")
	require.EqualError(t, err, `unknown email preference "digest"`)
}

// Each preference reads its own column; a user who turned one off still gets
// the others (all default to true).
func TestCheckUserEmailPreferenceReadsEachColumn(t *testing.T) {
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

	email := fmt.Sprintf("emailpref-%s@example.com", uuid.NewString())
	var userID uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO users (email_plaintext, email_hash, password_hash, salt, master_key_encrypted, email_on_mention)
		VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt', 'key', false) RETURNING id`, email).Scan(&userID))
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID) })

	svc := NewNotificationService(pool, nil)
	for pref, want := range map[string]bool{"note_shared": true, "collaboration": true, "mention": false} {
		got, err := svc.CheckUserEmailPreference(ctx, userID.String(), pref)
		require.NoError(t, err, pref)
		require.Equal(t, want, got, pref)
	}
}
