package auth

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// The sign-up audit entry is plain JSON: it must not carry the email.
// Runs against the test database and Redis (make test-db-up).
func TestRegisterAuditEntryHasNoEmail(t *testing.T) {
	pool, cleanup := setupAuthTestDB(t)
	defer cleanup()
	rdb := setupAuthTestRedis(t)
	if rdb == nil {
		return
	}
	defer func() { _ = rdb.Close() }()

	ctx := context.Background()
	email := fmt.Sprintf("audit-%s@example.com", uuid.NewString())
	resp, err := NewService(pool, rdb, "test-system-secret").Register(ctx, email, "Register-Audit-Passw0rd!")
	require.NoError(t, err)
	userID := uuid.MustParse(resp.UserID)
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM audit_log WHERE user_id = $1`, userID)
		_, _ = pool.Exec(ctx, `DELETE FROM workspaces WHERE owner_id = $1`, userID)
		_, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, userID)
	})

	var metadata string
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT metadata::text FROM audit_log WHERE user_id = $1 AND action = 'user_registered'`,
		userID).Scan(&metadata))
	require.NotContains(t, metadata, email)
	require.NotContains(t, metadata, `"email"`)
	require.Contains(t, metadata, "workspace_id")
}
