package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	fastws "github.com/fasthttp/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"leaflock/auth"
	appconfig "leaflock/config"
	appdb "leaflock/database"
	appserver "leaflock/server"
	websocketpkg "leaflock/websocket"
)

// These tests send requests through setupRoutes, with the real middleware, the
// test database (make test-db-up) and an in-memory Redis. Route order and the
// admin check live in routes.go, so handler-level tests can't see them (#824).

type apiFixture struct {
	app  *fiber.App
	pool *pgxpool.Pool
	auth *auth.Service
	mr   *miniredis.Miniredis
}

type apiUser struct {
	id    uuid.UUID
	token string
	creds string // login body
}

// newAPIFixture allows 10 times the normal requests: the MFA test needs more
// than the normal limits allow.
func newAPIFixture(t *testing.T) apiFixture {
	t.Helper()
	return newAPIFixtureWithLimits(t, appconfig.RateLimitModeRelaxed)
}

func newAPIFixtureWithLimits(t *testing.T, rateLimitMode string) apiFixture {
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

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	cfg := &appconfig.Config{
		AllowedOrigins: []string{"*"},
		AuthSecret:     strings.Repeat("r", 32),
		Environment:    "development",
		RateLimitMode:  rateLimitMode,
	}
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	setupRoutes(app, pool, rdb, cfg, time.Now(), appserver.NewReadyState(nil, cfg, rdb))
	return apiFixture{app: app, pool: pool, auth: auth.NewService(pool, rdb, cfg.AuthSecret), mr: mr}
}

// do sends a request and decodes a JSON response body into out, if given.
func (f apiFixture) do(t *testing.T, method, path, token, body string, out any) int {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "/api/v1"+path, r)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := f.app.Test(req, -1)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	if out != nil {
		require.NoError(t, json.NewDecoder(resp.Body).Decode(out), "%s %s", method, path)
	}
	return resp.StatusCode
}

// user creates an account and signs it in through the API. It registers
// through the service, because POST /auth/register depends on
// ENABLE_REGISTRATION and a shared app_settings row.
func (f apiFixture) user(t *testing.T, isAdmin bool) apiUser {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("api-%s@example.com", uuid.NewString())
	const password = "Api-Test-Passw0rd!"
	creds := fmt.Sprintf(`{"email":%q,"password":%q}`, email, password)

	reg, err := f.auth.Register(ctx, email, password)
	require.NoError(t, err)
	id := uuid.MustParse(reg.UserID)
	t.Cleanup(func() {
		_, _ = f.pool.Exec(ctx, `DELETE FROM audit_log WHERE user_id = $1`, id)
		_, _ = f.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	})
	if isAdmin {
		_, err = f.pool.Exec(ctx, `UPDATE users SET is_admin = true WHERE id = $1`, id)
		require.NoError(t, err)
	}

	return apiUser{id: id, token: f.login(t, creds), creds: creds}
}

func (f apiFixture) login(t *testing.T, creds string) string {
	t.Helper()
	var login struct {
		Token string `json:"token"`
	}
	require.Equal(t, 200, f.do(t, "POST", "/auth/login", "", creds, &login))
	require.NotEmpty(t, login.Token)
	return login.Token
}

func (f apiFixture) notification(t *testing.T, userID uuid.UUID, title string) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	require.NoError(t, f.pool.QueryRow(context.Background(), `
		INSERT INTO notifications (user_id, type, title, message, metadata)
		VALUES ($1, 'system', $2, 'message', '{"k":"v"}') RETURNING id`, userID, title).Scan(&id))
	return id
}

// All requests come from one address, like people in one office (#853).
func TestRateLimitsAPI(t *testing.T) {
	const wrong = `{"email":"nobody@example.com","password":"Wrong-Passw0rd!"}`

	t.Run("a user who reaches a limit doesn't stop the others", func(t *testing.T) {
		f := newAPIFixtureWithLimits(t, appconfig.RateLimitModeStandard)
		busy, other := f.user(t, false), f.user(t, false)
		for range 100 {
			require.Equal(t, 200, f.do(t, "GET", "/tags", busy.token, "", nil))
		}
		require.Equal(t, 429, f.do(t, "GET", "/tags", busy.token, "", nil))
		require.Equal(t, 200, f.do(t, "GET", "/tags", other.token, "", nil))
	})

	t.Run("signed-in requests are counted per user, not per address", func(t *testing.T) {
		f := newAPIFixtureWithLimits(t, appconfig.RateLimitModeStandard)
		u := f.user(t, false)
		f.mr.FlushAll()
		u.token = f.login(t, u.creds)
		for _, path := range []string{"/tags", "/settings", "/collaborations", "/account/export"} {
			require.Equal(t, 200, f.do(t, "GET", path, u.token, "", nil), path)
		}
		require.Equal(t, 400, f.do(t, "POST", "/auth/mfa/disable", u.token, `{"code":"000000"}`, nil))
		f.do(t, "POST", "/notes/"+uuid.NewString()+"/share-links", u.token, "{}", nil)
		for _, tier := range []string{"standardCRUD", "lightweight", "collaboration", "importExport", "auth", "shareLinkCreate"} {
			require.True(t, f.mr.Exists("rl:"+tier+":user:"+u.id.String()), tier)
		}
	})

	t.Run("20 people can sign in at the same time of day", func(t *testing.T) {
		f := newAPIFixtureWithLimits(t, appconfig.RateLimitModeStandard)
		u := f.user(t, false)
		for range 20 {
			f.login(t, u.creds)
		}
	})

	t.Run("10 failed logins stop the address", func(t *testing.T) {
		f := newAPIFixtureWithLimits(t, appconfig.RateLimitModeStandard)
		u := f.user(t, false)
		for range 10 {
			require.Equal(t, 401, f.do(t, "POST", "/auth/login", "", wrong, nil))
		}
		require.Equal(t, 429, f.do(t, "POST", "/auth/login", "", wrong, nil))
		require.Equal(t, 429, f.do(t, "POST", "/auth/login", "", u.creds, nil))
	})

	t.Run("successful logins have a limit too", func(t *testing.T) {
		f := newAPIFixtureWithLimits(t, appconfig.RateLimitModeStandard)
		u := f.user(t, false) // signs in once
		for range 59 {
			f.login(t, u.creds)
		}
		require.Equal(t, 429, f.do(t, "POST", "/auth/login", "", u.creds, nil))
	})

	t.Run("10 wrong MFA codes stop the address", func(t *testing.T) {
		f := newAPIFixtureWithLimits(t, appconfig.RateLimitModeStandard)
		const code = `{"session_token":"none","code":"000000"}`
		for range 10 {
			require.Equal(t, 401, f.do(t, "POST", "/auth/mfa/verify", "", code, nil))
		}
		require.Equal(t, 429, f.do(t, "POST", "/auth/mfa/verify", "", code, nil))
	})

	t.Run("20 links that don't exist stop the address", func(t *testing.T) {
		f := newAPIFixtureWithLimits(t, appconfig.RateLimitModeStandard)
		for range 20 {
			require.Equal(t, 404, f.do(t, "GET", "/share/"+uuid.NewString(), "", "", nil))
		}
		require.Equal(t, 429, f.do(t, "GET", "/share/"+uuid.NewString(), "", "", nil))
	})
}

func TestProfileAPI(t *testing.T) {
	f := newAPIFixture(t)
	u := f.user(t, false)

	var p struct {
		ID          string  `json:"id"`
		Email       string  `json:"email"`
		GravatarURL string  `json:"gravatar_url"`
		CreatedAt   string  `json:"created_at"`
		LastLogin   *string `json:"last_login"`
	}
	require.Equal(t, 200, f.do(t, "GET", "/profile", u.token, "", &p))
	require.Equal(t, u.id.String(), p.ID)
	require.True(t, strings.HasPrefix(p.Email, "api-"))
	require.True(t, strings.HasPrefix(p.GravatarURL, "https://www.gravatar.com/avatar/"))
	_, err := time.Parse(time.RFC3339, p.CreatedAt)
	require.NoError(t, err, "created_at is RFC 3339")
	require.NotNil(t, p.LastLogin, "login sets last_login")

	require.Equal(t, 401, f.do(t, "GET", "/profile", "", "", nil))
}

func TestNotificationsAPI(t *testing.T) {
	f := newAPIFixture(t)
	alice := f.user(t, false)
	bob := f.user(t, false)

	first := f.notification(t, alice.id, "first")
	second := f.notification(t, alice.id, "second")
	bobs := f.notification(t, bob.id, "bob's")

	type list struct {
		Notifications []struct {
			ID       string         `json:"id"`
			Title    string         `json:"title"`
			IsRead   bool           `json:"is_read"`
			Metadata map[string]any `json:"metadata"`
		} `json:"notifications"`
		UnreadCount int `json:"unread_count"`
	}
	titles := func(l list) []string {
		var out []string
		for _, n := range l.Notifications {
			out = append(out, n.Title)
		}
		return out
	}
	unread := func() int {
		var c struct {
			UnreadCount int `json:"unread_count"`
		}
		require.Equal(t, 200, f.do(t, "GET", "/notifications/unread-count", alice.token, "", &c))
		return c.UnreadCount
	}

	var l list
	require.Equal(t, 200, f.do(t, "GET", "/notifications", alice.token, "", &l))
	require.ElementsMatch(t, []string{"first", "second"}, titles(l), "only the caller's notifications")
	require.Equal(t, 2, l.UnreadCount)
	require.Equal(t, map[string]any{"k": "v"}, l.Notifications[0].Metadata)
	require.Equal(t, 2, unread())

	t.Run("read one", func(t *testing.T) {
		require.Equal(t, 200, f.do(t, "POST", "/notifications/"+first.String()+"/read", alice.token, "", nil))
		require.Equal(t, 1, unread())
		var l list
		require.Equal(t, 200, f.do(t, "GET", "/notifications?unread_only=true", alice.token, "", &l))
		require.Equal(t, []string{"second"}, titles(l))
	})

	t.Run("another user's notification is not found", func(t *testing.T) {
		require.Equal(t, 404, f.do(t, "POST", "/notifications/"+bobs.String()+"/read", alice.token, "", nil))
		require.Equal(t, 404, f.do(t, "DELETE", "/notifications/"+bobs.String(), alice.token, "", nil))
		var read bool
		require.NoError(t, f.pool.QueryRow(context.Background(),
			`SELECT is_read FROM notifications WHERE id = $1`, bobs).Scan(&read))
		require.False(t, read)
	})

	t.Run("a malformed ID is not found", func(t *testing.T) {
		require.Equal(t, 404, f.do(t, "POST", "/notifications/not-a-uuid/read", alice.token, "", nil))
		require.Equal(t, 404, f.do(t, "DELETE", "/notifications/not-a-uuid", alice.token, "", nil))
	})

	t.Run("read-all reaches its own route", func(t *testing.T) {
		// Registered before /notifications/:user_id, which is admin-only
		require.Equal(t, 200, f.do(t, "POST", "/notifications/read-all", alice.token, "", nil))
		require.Equal(t, 0, unread())
	})

	t.Run("delete", func(t *testing.T) {
		require.Equal(t, 200, f.do(t, "DELETE", "/notifications/"+second.String(), alice.token, "", nil))
		require.Equal(t, 404, f.do(t, "DELETE", "/notifications/"+second.String(), alice.token, "", nil))
	})

	t.Run("bad paging is clamped", func(t *testing.T) {
		var l list
		require.Equal(t, 200, f.do(t, "GET", "/notifications?limit=-1&offset=-5", alice.token, "", &l))
		require.Equal(t, []string{"first"}, titles(l))
	})
}

func TestCreateNotificationAPIIsAdminOnly(t *testing.T) {
	f := newAPIFixture(t)
	user := f.user(t, false)
	admin := f.user(t, true)
	body := `{"type":"system","title":"hello","message":"from the admin"}`
	path := "/notifications/" + user.id.String()

	require.Equal(t, 403, f.do(t, "POST", path, user.token, body, nil))

	var n struct {
		ID     string `json:"id"`
		UserID string `json:"user_id"`
	}
	require.Equal(t, 201, f.do(t, "POST", path, admin.token, body, &n))
	require.Equal(t, user.id.String(), n.UserID)

	var count int
	require.NoError(t, f.pool.QueryRow(context.Background(),
		`SELECT count(*) FROM notifications WHERE user_id = $1 AND title = 'hello'`, user.id).Scan(&count))
	require.Equal(t, 1, count, "one notification created, none for anyone else")

	require.Equal(t, 400, f.do(t, "POST", path, admin.token, `{"type":"bogus","title":"x","message":"y"}`, nil))
	require.Equal(t, 400, f.do(t, "POST", "/notifications/not-a-uuid", admin.token, body, nil))
	require.Equal(t, 404, f.do(t, "POST", "/notifications/"+uuid.NewString(), admin.token, body, nil))
}

func TestAuditLogsAPI(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	alice := f.user(t, false)
	bob := f.user(t, false)

	// Start from a known set: drop what register and login wrote
	_, err := f.pool.Exec(ctx, `DELETE FROM audit_log WHERE user_id = ANY($1)`, []uuid.UUID{alice.id, bob.id})
	require.NoError(t, err)
	for i := range 5 {
		_, err := f.pool.Exec(ctx, `
			INSERT INTO audit_log (user_id, action, resource_type, created_at)
			VALUES ($1, $2, 'auth', NOW() - make_interval(mins => $3))`,
			alice.id, fmt.Sprintf("action-%d", i), i)
		require.NoError(t, err)
	}
	_, err = f.pool.Exec(ctx, `INSERT INTO audit_log (user_id, action) VALUES ($1, 'bob-only')`, bob.id)
	require.NoError(t, err)

	type page struct {
		Logs []struct {
			UserID *string `json:"user_id"`
			Action string  `json:"action"`
		} `json:"logs"`
		Total   int  `json:"total"`
		Limit   int  `json:"limit"`
		Offset  int  `json:"offset"`
		HasMore bool `json:"has_more"`
	}
	get := func(query string) page {
		var p page
		require.Equal(t, 200, f.do(t, "GET", "/audit-logs"+query, alice.token, "", &p))
		return p
	}
	actions := func(p page) []string {
		var out []string
		for _, l := range p.Logs {
			require.Equal(t, alice.id.String(), *l.UserID, "only the caller's entries")
			out = append(out, l.Action)
		}
		return out
	}

	p := get("?limit=2")
	require.Equal(t, 5, p.Total)
	require.True(t, p.HasMore)
	require.Equal(t, []string{"action-0", "action-1"}, actions(p), "newest first")

	p = get("?limit=2&offset=4")
	require.False(t, p.HasMore)
	require.Equal(t, []string{"action-4"}, actions(p))

	p = get("?limit=0&offset=-3")
	require.Equal(t, 50, p.Limit, "an invalid limit falls back to 50")
	require.Equal(t, 0, p.Offset)
	require.Len(t, actions(p), 5)
}

func TestMFAAPI(t *testing.T) {
	f := newAPIFixture(t)
	u := f.user(t, false)

	status := func() (bool, int) {
		var s struct {
			Enabled   bool `json:"mfa_enabled"`
			Remaining int  `json:"backup_codes_remaining"`
		}
		require.Equal(t, 200, f.do(t, "GET", "/auth/mfa/status", u.token, "", &s))
		return s.Enabled, s.Remaining
	}
	code := func(secret string) string {
		c, err := totp.GenerateCode(secret, time.Now())
		require.NoError(t, err)
		return c
	}
	var errBody struct {
		Code string `json:"code"`
	}

	enabled, _ := status()
	require.False(t, enabled)

	var setup struct {
		Secret    string `json:"secret"`
		QRCodeURL string `json:"qr_code_url"`
	}
	require.Equal(t, 200, f.do(t, "POST", "/auth/mfa/setup", u.token, "", &setup))
	require.True(t, strings.HasPrefix(setup.QRCodeURL, "otpauth://totp/"))
	enable := func(secret, c string, out any) int {
		return f.do(t, "POST", "/auth/mfa/enable", u.token,
			fmt.Sprintf(`{"secret":%q,"code":%q,"password":"Api-Test-Passw0rd!"}`, secret, c), out)
	}

	// The password is checked before the code (#1069)
	for name, body := range map[string]string{
		"no password":            fmt.Sprintf(`{"secret":%q,"code":%q}`, setup.Secret, code(setup.Secret)),
		"a wrong password":       fmt.Sprintf(`{"secret":%q,"code":%q,"password":"wrong"}`, setup.Secret, code(setup.Secret)),
		"a wrong password, code": fmt.Sprintf(`{"secret":%q,"code":"000000","password":"wrong"}`, setup.Secret),
	} {
		require.Equal(t, 401, f.do(t, "POST", "/auth/mfa/enable", u.token, body, &errBody), name)
		require.Equal(t, "INVALID_CREDENTIALS", errBody.Code, name)
	}
	enabled, _ = status()
	require.False(t, enabled)

	require.Equal(t, 400, enable(setup.Secret, "000000", &errBody), "a wrong code")
	require.Equal(t, "INVALID_MFA_CODE", errBody.Code)

	var codes struct {
		BackupCodes []string `json:"backup_codes"`
	}
	require.Equal(t, 200, enable(setup.Secret, code(setup.Secret), &codes))
	require.Len(t, codes.BackupCodes, 10)
	enabled, remaining := status()
	require.True(t, enabled)
	require.Equal(t, 10, remaining)

	t.Run("a second enrolment can't replace the secret", func(t *testing.T) {
		var other struct {
			Secret string `json:"secret"`
		}
		require.Equal(t, 200, f.do(t, "POST", "/auth/mfa/setup", u.token, "", &other))
		require.Equal(t, 409, enable(other.Secret, code(other.Secret), &errBody))
		require.Equal(t, "MFA_ALREADY_ENABLED", errBody.Code)
		// The second secret was not stored: its codes are not accepted
		require.Equal(t, 400, f.do(t, "POST", "/auth/mfa/disable", u.token, `{"code":"`+code(other.Secret)+`"}`, nil))
	})

	t.Run("new backup codes need the password", func(t *testing.T) {
		require.Equal(t, 401, f.do(t, "POST", "/auth/mfa/backup-codes/regenerate", u.token, `{"password":"wrong"}`, &errBody))
		require.Equal(t, "INVALID_CREDENTIALS", errBody.Code)
		require.Equal(t, 200, f.do(t, "POST", "/auth/mfa/backup-codes/regenerate", u.token,
			`{"password":"Api-Test-Passw0rd!"}`, &codes))
		require.Len(t, codes.BackupCodes, 10)
	})

	t.Run("sign in with a backup code", func(t *testing.T) {
		var step1 struct {
			MFARequired  bool   `json:"mfa_required"`
			SessionToken string `json:"session_token"`
		}
		require.Equal(t, 200, f.do(t, "POST", "/auth/login", "", u.creds, &step1))
		require.True(t, step1.MFARequired)

		// Typed without dashes and in lower case
		typed := strings.ToLower(strings.ReplaceAll(codes.BackupCodes[1], "-", ""))
		verify := fmt.Sprintf(`{"session_token":%q,"code":%q}`, step1.SessionToken, typed)
		var step2 struct {
			Token string `json:"token"`
		}
		require.Equal(t, 200, f.do(t, "POST", "/auth/mfa/verify", "", verify, &step2))
		require.NotEmpty(t, step2.Token)

		require.Equal(t, 200, f.do(t, "POST", "/auth/login", "", u.creds, &step1))
		verify = fmt.Sprintf(`{"session_token":%q,"code":%q}`, step1.SessionToken, typed)
		require.NotEqual(t, 200, f.do(t, "POST", "/auth/mfa/verify", "", verify, nil), "a backup code works once")
	})

	t.Run("disable with a backup code", func(t *testing.T) {
		require.Equal(t, 400, f.do(t, "POST", "/auth/mfa/disable", u.token, `{"code":"nope"}`, &errBody))
		require.Equal(t, "INVALID_MFA_CODE", errBody.Code)
		require.Equal(t, 200, f.do(t, "POST", "/auth/mfa/disable", u.token, `{"code":"`+codes.BackupCodes[0]+`"}`, nil))
		enabled, _ := status()
		require.False(t, enabled)
		require.Equal(t, 400, f.do(t, "POST", "/auth/mfa/disable", u.token, `{"code":"123456"}`, &errBody))
		require.Equal(t, "MFA_NOT_ENABLED", errBody.Code)
	})
}

// enableMFA turns MFA on for u and returns the backup codes.
func (f apiFixture) enableMFA(t *testing.T, u apiUser) []string {
	t.Helper()
	var setup struct {
		Secret string `json:"secret"`
	}
	require.Equal(t, 200, f.do(t, "POST", "/auth/mfa/setup", u.token, "", &setup))
	code, err := totp.GenerateCode(setup.Secret, time.Now())
	require.NoError(t, err)
	var codes struct {
		BackupCodes []string `json:"backup_codes"`
	}
	require.Equal(t, 200, f.do(t, "POST", "/auth/mfa/enable", u.token,
		fmt.Sprintf(`{"secret":%q,"code":%q,"password":"Api-Test-Passw0rd!"}`, setup.Secret, code), &codes))
	return codes.BackupCodes
}

// pendingMFA signs in with the password only and returns the pending token.
func (f apiFixture) pendingMFA(t *testing.T, creds string) string {
	t.Helper()
	var login struct {
		MFARequired  bool   `json:"mfa_required"`
		SessionToken string `json:"session_token"`
	}
	require.Equal(t, 200, f.do(t, "POST", "/auth/login", "", creds, &login))
	require.True(t, login.MFARequired)
	return login.SessionToken
}

func TestPasswordResetEndsSessionsAPI(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	alice, bob := f.user(t, false), f.user(t, false)
	backupCodes := f.enableMFA(t, alice)
	pending := f.pendingMFA(t, alice.creds)
	verify := func(pending string, out any) int {
		return f.do(t, "POST", "/auth/mfa/verify", "",
			fmt.Sprintf(`{"session_token":%q,"code":%q}`, pending, backupCodes[0]), out)
	}
	require.Equal(t, 200, f.do(t, "GET", "/profile", alice.token, "", nil))

	resetToken, err := auth.NewPasswordManager(f.pool).CreateResetToken(ctx, alice.id, "", "")
	require.NoError(t, err)
	const newPassword = "New-Api-Test-Passw0rd!"
	require.Equal(t, 200, f.do(t, "POST", "/auth/password/reset-confirm", "",
		fmt.Sprintf(`{"token":%q,"new_password":%q}`, resetToken, newPassword), nil))

	require.Equal(t, 401, f.do(t, "GET", "/profile", alice.token, "", nil), "the old session")
	require.Equal(t, 401, f.do(t, "PUT", "/account/keys", alice.token, `{}`, nil), "the old session can't store a key")
	var errBody struct {
		Code string `json:"code"`
	}
	require.Equal(t, 401, verify(pending, &errBody), "the pending MFA login")
	require.Equal(t, "EXPIRED_TOKEN", errBody.Code)
	require.Equal(t, 200, f.do(t, "GET", "/profile", bob.token, "", nil), "another user's session stays valid")
	require.Equal(t, 401, f.do(t, "POST", "/auth/login", "", alice.creds, nil), "the old password")

	// The refused attempt above must not have used up the backup code
	var email string
	require.NoError(t, f.pool.QueryRow(ctx, `SELECT email_plaintext FROM users WHERE id = $1`, alice.id).Scan(&email))
	var login struct {
		Token string `json:"token"`
	}
	require.Equal(t, 200, verify(f.pendingMFA(t, fmt.Sprintf(`{"email":%q,"password":%q}`, email, newPassword)), &login))
	require.Equal(t, 200, f.do(t, "GET", "/profile", login.Token, "", nil), "a login after the reset")
}

func TestDeleteAccountRemovesSessionsFromRedisAPI(t *testing.T) {
	f := newAPIFixture(t)
	alice, bob := f.user(t, false), f.user(t, false)
	require.Equal(t, 200, f.do(t, "POST", "/auth/login", "", alice.creds, nil))
	f.enableMFA(t, alice)
	f.pendingMFA(t, alice.creds)
	t.Cleanup(func() {
		_, _ = f.pool.Exec(context.Background(), `DELETE FROM audit_log WHERE resource_id = $1`, alice.id)
	})

	stored := func() (sessions, pending int) {
		for _, key := range f.mr.Keys() {
			switch {
			case strings.HasPrefix(key, "session:"):
				sessions++
			case strings.HasPrefix(key, "mfa_session:"):
				pending++
			}
		}
		return sessions, pending
	}
	sessions, pending := stored()
	require.Equal(t, 5, sessions, "three of alice's and two of bob's: user() stores one at registration and one at login")
	require.Equal(t, 1, pending)

	require.Equal(t, 200, f.do(t, "DELETE", "/account", alice.token, `{"password":"Api-Test-Passw0rd!"}`, nil))

	sessions, pending = stored()
	require.Equal(t, 2, sessions, "only bob's are left")
	require.Zero(t, pending)
	require.Equal(t, 401, f.do(t, "GET", "/profile", alice.token, "", nil))
	require.Equal(t, 200, f.do(t, "GET", "/profile", bob.token, "", nil))
}

// The request passes the session check while a reset is open, and its update
// waits for the row lock until the reset commits (#1069).
func TestKeyStoredDuringPasswordResetIsRefusedAPI(t *testing.T) {
	f := newAPIFixture(t)
	ctx := context.Background()
	key := base64.StdEncoding.EncodeToString(make([]byte, 72))

	for _, tc := range []struct{ path, body, storedColumn string }{
		{"/account/keys", fmt.Sprintf(`{"account_key_encrypted":%q}`, key), "account_key_encrypted"},
		{"/account/key-pair", fmt.Sprintf(`{"public_key":%q,"private_key_encrypted":%q}`,
			base64.StdEncoding.EncodeToString(make([]byte, 32)), key), "public_key"},
	} {
		t.Run(tc.path, func(t *testing.T) {
			u := f.user(t, false)
			isPair := tc.storedColumn == "public_key"
			// A key pair is stored only when there is an account key
			_, err := f.pool.Exec(ctx, `
				UPDATE users SET account_key_encrypted = CASE WHEN $2 THEN 'old'::bytea END WHERE id = $1`, u.id, isPair)
			require.NoError(t, err)
			tx, err := f.pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			var pid int
			require.NoError(t, tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
			// What a reset does, and for the key pair also the account key of the
			// next login
			_, err = tx.Exec(ctx, `
				UPDATE users SET session_epoch = session_epoch + 1, public_key = NULL,
				       account_key_encrypted = CASE WHEN $2 THEN 'new'::bytea END
				WHERE id = $1`, u.id, isPair)
			require.NoError(t, err)

			type answer struct {
				status int
				err    error
			}
			answered := make(chan answer, 1)
			req := httptest.NewRequest("PUT", "/api/v1"+tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+u.token)
			go func() {
				resp, err := f.app.Test(req, -1)
				if err != nil {
					answered <- answer{err: err}
					return
				}
				_ = resp.Body.Close()
				answered <- answer{status: resp.StatusCode}
			}()
			require.Eventually(t, func() bool {
				var waiting bool
				err := f.pool.QueryRow(ctx,
					`SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting)
				return err == nil && waiting
			}, 5*time.Second, 10*time.Millisecond, "the update waits for the reset")
			require.NoError(t, tx.Commit(ctx))

			got := <-answered
			require.NoError(t, got.err)
			require.Equal(t, 401, got.status)
			var stored bool
			require.NoError(t, f.pool.QueryRow(ctx,
				fmt.Sprintf(`SELECT COALESCE(%s <> 'new', false) FROM users WHERE id = $1`, tc.storedColumn), u.id).Scan(&stored))
			require.False(t, stored)
		})
	}
}

// An open connection closes when its session ends or the user loses the note,
// and stays open otherwise (#1069).
func TestOpenWebSocketIsCheckedAgainAPI(t *testing.T) {
	interval := websocketpkg.RecheckInterval
	websocketpkg.RecheckInterval = 50 * time.Millisecond
	t.Cleanup(func() { websocketpkg.RecheckInterval = interval })
	f := newAPIFixture(t)
	ctx := context.Background()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = f.app.Listener(ln) }()
	t.Cleanup(func() { _ = f.app.Shutdown() })

	newNote := func(t *testing.T, owner apiUser) (id uuid.UUID) {
		t.Helper()
		require.NoError(t, f.pool.QueryRow(ctx, `
			INSERT INTO notes (workspace_id, title_encrypted, content_encrypted, content_hash, created_by)
			SELECT id, 't', 'c', 'h', owner_id FROM workspaces WHERE owner_id = $1 LIMIT 1 RETURNING id`, owner.id).Scan(&id))
		return id
	}
	// open connects and returns a channel that gets the read error at the end
	open := func(t *testing.T, u apiUser, note uuid.UUID) <-chan error {
		t.Helper()
		c, _, err := fastws.DefaultDialer.Dial(
			fmt.Sprintf("ws://%s/ws?note_id=%s&token=%s", ln.Addr(), note, u.token), nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		ended := make(chan error, 1)
		go func() {
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					ended <- err
					return
				}
			}
		}()
		return ended
	}

	for name, end := range map[string]func(t *testing.T, u apiUser, note uuid.UUID){
		"password reset": func(t *testing.T, u apiUser, _ uuid.UUID) {
			pm := auth.NewPasswordManager(f.pool)
			token, err := pm.CreateResetToken(ctx, u.id, "", "")
			require.NoError(t, err)
			require.NoError(t, pm.CompletePasswordReset(ctx, token, "New-Api-Test-Passw0rd!"))
		},
		"logout": func(t *testing.T, u apiUser, _ uuid.UUID) {
			require.Equal(t, 200, f.do(t, "POST", "/auth/logout", u.token, "", nil))
		},
		"account deletion": func(t *testing.T, u apiUser, _ uuid.UUID) {
			t.Cleanup(func() { _, _ = f.pool.Exec(ctx, `DELETE FROM audit_log WHERE resource_id = $1`, u.id) })
			require.Equal(t, 200, f.do(t, "DELETE", "/account", u.token, `{"password":"Api-Test-Passw0rd!"}`, nil))
		},
		"note moved to the trash": func(t *testing.T, u apiUser, note uuid.UUID) {
			require.Equal(t, 200, f.do(t, "DELETE", "/notes/"+note.String(), u.token, "", nil))
		},
	} {
		t.Run(name, func(t *testing.T) {
			u, other := f.user(t, false), f.user(t, false)
			note := newNote(t, u)
			ended, otherEnded := open(t, u, note), open(t, other, newNote(t, other))
			select {
			case err := <-ended:
				t.Fatalf("closed while the session was valid: %v", err)
			case <-time.After(200 * time.Millisecond):
			}

			end(t, u, note)
			select {
			case err := <-ended:
				require.True(t, fastws.IsCloseError(err, fastws.ClosePolicyViolation), "%v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("still open")
			}
			select {
			case err := <-otherEnded:
				t.Fatalf("another user's connection closed: %v", err)
			case <-time.After(150 * time.Millisecond):
			}
		})
	}

	// Last: it ends every session in the fixture's Redis
	t.Run("session expiry", func(t *testing.T) {
		u := f.user(t, false)
		ended := open(t, u, newNote(t, u))
		f.mr.FastForward(auth.SessionDuration + time.Second)
		select {
		case err := <-ended:
			require.True(t, fastws.IsCloseError(err, fastws.ClosePolicyViolation), "%v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("still open")
		}
	})
}
