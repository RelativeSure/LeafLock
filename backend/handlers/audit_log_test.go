package handlers

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"leaflock/crypto"
)

// These run against the test database (make test-db-up). The helpers used to
// write to columns audit_log doesn't have, and mocked tests didn't notice
// (#877): reading the row back is the point.

func auditTestUser(t *testing.T) (*pgxpool.Pool, uuid.UUID, uuid.UUID) {
	t.Helper()
	pool, noteID, userID := versionsTestNote(t)
	// Runs before versionsTestNote's user cleanup: audit_log.user_id references users
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(),
			`DELETE FROM audit_log WHERE user_id = $1 OR resource_id = $1`, userID)
	})
	return pool, noteID, userID
}

// runInRequest gives fn a real *fiber.Ctx with a known client and user agent.
func runInRequest(t *testing.T, fn func(c *fiber.Ctx)) {
	t.Helper()
	app := fiber.New()
	app.Get("/", func(c *fiber.Ctx) error {
		fn(c)
		return c.SendStatus(204)
	})
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("User-Agent", "audit-test")
	resp, err := app.Test(req, -1)
	require.NoError(t, err)
	require.Equal(t, 204, resp.StatusCode)
}

func TestAccountAuditLogIsWritten(t *testing.T) {
	pool, _, userID := auditTestUser(t)
	h := &AccountHandler{db: pool}
	ctx := context.Background()

	runInRequest(t, func(c *fiber.Ctx) {
		h.logAudit(ctx, &userID, "account.exported", "user", userID, c)
		h.logAudit(ctx, &userID, "account.delete_failed", "user", userID, c)
	})

	var n int
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT count(*) FROM audit_log
		WHERE user_id = $1 AND action IN ('account.exported', 'account.delete_failed')
		  AND resource_id = $1 AND length(ip_address_hash) = 32 AND length(user_agent_hash) = 32`,
		userID).Scan(&n))
	require.Equal(t, 2, n, "both entries stored, with hashed IP and user agent")
}

func TestAccountDeletedAuditEntrySurvivesWithoutTheUser(t *testing.T) {
	pool, _, userID := auditTestUser(t)
	h := &AccountHandler{db: pool}
	ctx := context.Background()

	// After DeleteAccount the user row is gone; nil keeps the FK satisfied
	runInRequest(t, func(c *fiber.Ctx) {
		h.logAudit(ctx, nil, "account.deleted", "user", userID, c)
	})

	var actor *uuid.UUID
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT user_id FROM audit_log WHERE action = 'account.deleted' AND resource_id = $1`,
		userID).Scan(&actor))
	require.Nil(t, actor)
}

func TestCollaborationAuditLogIsWritten(t *testing.T) {
	pool, noteID, userID := auditTestUser(t)
	h := &CollaborationHandler{db: pool}
	ctx := context.Background()

	h.auditLog(userID, "share_note", fiber.Map{"note_id": noteID, "permission": "read"})

	var gotNote, permission string
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT metadata->>'note_id', metadata->>'permission' FROM audit_log
		WHERE user_id = $1 AND action = 'share_note' AND resource_type = 'collaboration'`,
		userID).Scan(&gotNote, &permission))
	require.Equal(t, noteID.String(), gotNote)
	require.Equal(t, "read", permission)
}

// DeleteAccount against the real schema: every cleanup statement must name a
// table that exists, or Postgres aborts the transaction and nobody can delete
// their account (#877).
func TestDeleteAccountRemovesTheUserAndRecordsIt(t *testing.T) {
	pool, noteID, userID := auditTestUser(t)
	ctx := context.Background()

	salt := make([]byte, 32)
	_, err := rand.Read(salt)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE users SET password_hash = $2 WHERE id = $1`,
		userID, crypto.HashPassword("Delete-Me-Passw0rd!", salt))
	require.NoError(t, err)

	// Redis is down: that must not fail a deletion that is already committed
	sessions := &stubSessions{err: errors.New("redis is down")}
	h := &AccountHandler{db: pool, sessions: sessions}
	app := fiber.New()
	app.Delete("/account", func(c *fiber.Ctx) error {
		c.Locals("user_id", userID)
		return h.DeleteAccount(c)
	})
	del := func(password string) int {
		req := httptest.NewRequest("DELETE", "/account", strings.NewReader(`{"password":"`+password+`"}`))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req, -1)
		require.NoError(t, err)
		return resp.StatusCode
	}

	require.Equal(t, 403, del("wrong-password"), "403, so the web app keeps the session")
	var failed int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE user_id = $1 AND action = 'account.delete_failed'`, userID).Scan(&failed))
	require.Equal(t, 1, failed, "a wrong password is recorded")
	require.Empty(t, sessions.deletedFor, "a wrong password ends no sessions")

	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	status := del("Delete-Me-Passw0rd!")
	log.SetOutput(previous)
	require.Equal(t, 200, status)
	require.Equal(t, []uuid.UUID{userID}, sessions.deletedFor)
	require.Contains(t, logged.String(), "redis is down")
	require.NotContains(t, logged.String(), userID.String())
	var users, notes, ownRows int
	require.NoError(t, pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM users WHERE id = $1),
		(SELECT count(*) FROM notes WHERE id = $2),
		(SELECT count(*) FROM audit_log WHERE user_id = $1)`, userID, noteID).Scan(&users, &notes, &ownRows))
	require.Equal(t, []int{0, 0, 0}, []int{users, notes, ownRows}, "user, notes and their audit rows are gone")

	var deleted int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit_log
		WHERE action = 'account.deleted' AND user_id IS NULL AND resource_id = $1`, userID).Scan(&deleted))
	require.Equal(t, 1, deleted, "the deletion itself is recorded without a user link")
}

// resource_type is TEXT ("auth", "user"). It was scanned into a UUID, which
// failed, and the row was skipped, so the list left out every sign-in.
func TestUserAuditLogsIncludeRowsWithAResourceType(t *testing.T) {
	pool, _, userID := auditTestUser(t)
	ctx := context.Background()
	_, err := pool.Exec(ctx, `
		INSERT INTO audit_log (user_id, action, resource_type, metadata)
		VALUES ($1, 'login_success', 'auth', '{}'), ($1, 'account.exported', 'user', NULL)`, userID)
	require.NoError(t, err)

	h := NewAuditLogHandler(pool)
	app := fiber.New()
	app.Get("/audit-logs", func(c *fiber.Ctx) error {
		c.Locals("user_id", userID)
		return h.GetUserAuditLogs(c)
	})
	resp, err := app.Test(httptest.NewRequest("GET", "/audit-logs", nil), -1)
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)

	var page GetAuditLogsResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&page))
	require.Equal(t, 2, page.Total)
	require.Len(t, page.Logs, 2, "every row is returned, not only those without a resource type")
	types := map[string]string{}
	for _, l := range page.Logs {
		require.NotNil(t, l.ResourceType)
		types[l.Action] = *l.ResourceType
	}
	require.Equal(t, map[string]string{"login_success": "auth", "account.exported": "user"}, types)
}
