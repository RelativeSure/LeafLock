package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pquerna/otp/totp"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appcrypto "leaflock/crypto"
	"leaflock/database"
)

func TestBearerToken(t *testing.T) {
	cases := map[string]string{
		"":                  "",
		"Bearer":            "",
		"Bearer ":           "",
		"Token abc":         "",
		"Bearerabc":         "",
		"Bearer abc":        "abc",
		"bearer abc":        "abc",
		"  Bearer  abc  ":   "abc",
		"BEARER abc.def-gh": "abc.def-gh",
	}
	for header, want := range cases {
		app := fiber.New()
		var got string
		app.Get("/", func(c *fiber.Ctx) error {
			got = bearerToken(c)
			return nil
		})
		req := httptest.NewRequest("GET", "/", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		_, err := app.Test(req)
		require.NoError(t, err)
		assert.Equal(t, want, got, "header %q", header)
	}
}

type sessionFixture struct {
	pool    *pgxpool.Pool
	session *SessionManager
	mr      *miniredis.Miniredis
	handler *Handler
	service *Service
}

// newSessionFixture wires the real session manager (on miniredis) to the
// test database, which the middleware reads for deleted_at, is_admin and session_epoch.
func newSessionFixture(t *testing.T) sessionFixture {
	t.Helper()
	if testing.Short() {
		t.Skip("needs the test database (make test-db-up)")
	}
	pool, cleanup := setupAuthTestDB(t)
	t.Cleanup(cleanup)

	mr := miniredis.RunT(t)
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	session := NewSessionManager(redis.NewClient(&redis.Options{Addr: mr.Addr()}), appcrypto.NewCryptoService(key))
	service := &Service{db: pool, session: session}
	return sessionFixture{
		pool:    pool,
		session: session,
		mr:      mr,
		handler: NewHandler(service, &MockEmailService{}, LoadConfig()),
		service: service,
	}
}

// user inserts a user and returns its ID and a session token for it.
func (f sessionFixture) user(t *testing.T, isAdmin bool) (uuid.UUID, string) {
	t.Helper()
	ctx := context.Background()
	email := fmt.Sprintf("session-%s@example.com", uuid.NewString())
	var id uuid.UUID
	require.NoError(t, f.pool.QueryRow(ctx, `
		INSERT INTO users (email_plaintext, email_hash, password_hash, salt, is_admin)
		VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt', $2) RETURNING id`,
		email, isAdmin).Scan(&id))
	t.Cleanup(func() { _, _ = f.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id) })
	_, token, err := f.session.CreateSession(ctx, id, "127.0.0.1", "test", true, 1)
	require.NoError(t, err)
	return id, token
}

// call sends GET / with the given Authorization header through mw and returns
// the status and the auth locals the next handler saw.
func call(t *testing.T, mw fiber.Handler, authorization string) (int, map[string]any) {
	t.Helper()
	app := fiber.New()
	app.Get("/", mw, func(c *fiber.Ctx) error {
		out := map[string]any{}
		if id, ok := c.Locals("user_id").(uuid.UUID); ok {
			out["user_id"] = id.String()
			out["is_admin"] = c.Locals("is_admin").(bool)
			out["token"] = c.Locals("token").(string)
		}
		return c.JSON(out)
	})
	req := httptest.NewRequest("GET", "/", nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := app.Test(req, -1)
	require.NoError(t, err)
	body := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, body
}

func TestRequireSession(t *testing.T) {
	f := newSessionFixture(t)
	ctx := context.Background()

	t.Run("valid session sets user_id, is_admin and token", func(t *testing.T) {
		id, token := f.user(t, false)
		status, body := call(t, f.handler.RequireSession, "Bearer "+token)
		require.Equal(t, 200, status)
		assert.Equal(t, id.String(), body["user_id"])
		assert.Equal(t, false, body["is_admin"])
		assert.Equal(t, token, body["token"])
	})

	t.Run("is_admin comes from the database", func(t *testing.T) {
		_, token := f.user(t, true)
		status, body := call(t, f.handler.RequireSession, "Bearer "+token)
		require.Equal(t, 200, status)
		assert.Equal(t, true, body["is_admin"])
	})

	rejected := func(t *testing.T, authorization string) {
		t.Helper()
		status, body := call(t, f.handler.RequireSession, authorization)
		assert.Equal(t, 401, status)
		assert.Equal(t, ErrCodeInvalidToken, body["code"])
		assert.Nil(t, body["user_id"], "the next handler must not run")
	}

	t.Run("missing header", func(t *testing.T) { rejected(t, "") })
	t.Run("not a Bearer header", func(t *testing.T) { rejected(t, "Token abc") })
	t.Run("unknown token", func(t *testing.T) { rejected(t, "Bearer "+uuid.NewString()) })

	t.Run("token of a soft-deleted user", func(t *testing.T) {
		id, token := f.user(t, false)
		_, err := f.pool.Exec(ctx, `UPDATE users SET deleted_at = NOW() WHERE id = $1`, id)
		require.NoError(t, err)
		rejected(t, "Bearer "+token)
	})

	t.Run("token after logout", func(t *testing.T) {
		_, token := f.user(t, false)
		require.NoError(t, f.session.DeleteSession(ctx, token))
		rejected(t, "Bearer "+token)
	})

	t.Run("token after the session expired", func(t *testing.T) {
		_, token := f.user(t, false)
		f.mr.FastForward(SessionDuration + 1)
		rejected(t, "Bearer "+token)
	})

	// A login with MFA on returns a pending token that only /auth/mfa/verify
	// accepts. It must not work as a session.
	t.Run("MFA-pending token", func(t *testing.T) {
		id, _ := f.user(t, false)
		pending, err := f.session.CreateMFASession(ctx, id, "x@example.com", "127.0.0.1", "test", true, 1)
		require.NoError(t, err)
		rejected(t, "Bearer "+pending)
	})
}

func TestOptionalSession(t *testing.T) {
	f := newSessionFixture(t)

	t.Run("no token passes through anonymously", func(t *testing.T) {
		status, body := call(t, f.handler.OptionalSession, "")
		require.Equal(t, 200, status)
		assert.Nil(t, body["user_id"])
	})

	t.Run("bad token passes through anonymously", func(t *testing.T) {
		status, body := call(t, f.handler.OptionalSession, "Bearer "+uuid.NewString())
		require.Equal(t, 200, status)
		assert.Nil(t, body["user_id"])
	})

	t.Run("valid token sets the locals", func(t *testing.T) {
		id, token := f.user(t, false)
		status, body := call(t, f.handler.OptionalSession, "Bearer "+token)
		require.Equal(t, 200, status)
		assert.Equal(t, id.String(), body["user_id"])
		assert.Equal(t, token, body["token"])
	})
}

// validate runs ValidateSessionToken, the check of the WebSocket upgrade.
func (f sessionFixture) validate(t *testing.T, token string) (uuid.UUID, error) {
	t.Helper()
	app := fiber.New()
	var id uuid.UUID
	var verr error
	app.Get("/", func(c *fiber.Ctx) error {
		id, verr = f.service.ValidateSessionToken(c.Context(), token)
		return nil
	})
	_, err := app.Test(httptest.NewRequest("GET", "/", nil), -1)
	require.NoError(t, err)
	return id, verr
}

func TestValidateSessionToken(t *testing.T) {
	f := newSessionFixture(t)
	ctx := context.Background()

	t.Run("valid token returns the user", func(t *testing.T) {
		want, token := f.user(t, false)
		got, err := f.validate(t, token)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("unknown token", func(t *testing.T) {
		_, err := f.validate(t, uuid.NewString())
		assert.Error(t, err)
	})

	t.Run("soft-deleted user", func(t *testing.T) {
		id, token := f.user(t, false)
		_, err := f.pool.Exec(ctx, `UPDATE users SET deleted_at = NOW() WHERE id = $1`, id)
		require.NoError(t, err)
		_, err = f.validate(t, token)
		assert.ErrorIs(t, err, ErrSessionEnded)
	})

	t.Run("expired session", func(t *testing.T) {
		_, token := f.user(t, false)
		f.mr.FastForward(SessionDuration + 1)
		_, err := f.validate(t, token)
		assert.ErrorIs(t, err, ErrSessionEnded)
	})

	// An open WebSocket closes at once when the session ended, but not when
	// Redis is briefly down
	t.Run("a Redis failure is not an ended session", func(t *testing.T) {
		_, token := f.user(t, false)
		f.mr.SetError("redis is down")
		active, err := f.service.SessionActive(ctx, token)
		f.mr.SetError("")
		assert.False(t, active)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrSessionEnded)

		active, err = f.service.SessionActive(ctx, token)
		require.NoError(t, err)
		assert.True(t, active)
		require.NoError(t, f.session.DeleteSession(ctx, token))
		active, err = f.service.SessionActive(ctx, token)
		require.NoError(t, err)
		assert.False(t, active)
	})
}

const resetPassword = "NewSecureP@ssw0rd123!"

// reset gives the user resetPassword through the real reset flow.
func (f sessionFixture) reset(t *testing.T, id uuid.UUID) {
	t.Helper()
	pm := NewPasswordManager(f.pool)
	token, err := pm.CreateResetToken(context.Background(), id, "", "")
	require.NoError(t, err)
	require.NoError(t, pm.CompletePasswordReset(context.Background(), token, resetPassword))
}

// refused checks that neither the API nor the WebSocket upgrade accepts token.
func (f sessionFixture) refused(t *testing.T, token string) {
	t.Helper()
	status, _ := call(t, f.handler.RequireSession, "Bearer "+token)
	assert.Equal(t, 401, status, "RequireSession")
	_, err := f.validate(t, token)
	assert.ErrorIs(t, err, ErrSessionEnded, "ValidateSessionToken")
}

func TestPasswordResetEndsSessions(t *testing.T) {
	f := newSessionFixture(t)

	t.Run("also when Redis fails during the reset", func(t *testing.T) {
		id, first := f.user(t, false)
		_, second, err := f.session.CreateSession(context.Background(), id, "127.0.0.1", "test", true, 1)
		require.NoError(t, err)
		_, others := f.user(t, false)

		f.mr.SetError("redis is down")
		f.reset(t, id)
		f.mr.SetError("")

		f.refused(t, first)
		f.refused(t, second)
		status, _ := call(t, f.handler.RequireSession, "Bearer "+others)
		assert.Equal(t, 200, status, "another user's session stays valid")
	})

	t.Run("a session stored without an epoch is refused", func(t *testing.T) {
		id, _ := f.user(t, false)
		_, token, err := f.session.CreateSession(context.Background(), id, "127.0.0.1", "test", true, 0)
		require.NoError(t, err)
		f.refused(t, token)
	})
}

// afterReadDB calls hook once, right after the row of the first query that
// contains match was read.
type afterReadDB struct {
	database.Database
	match string
	hook  func()
}

type afterReadRow struct {
	pgx.Row
	hook func()
}

func (r afterReadRow) Scan(dest ...any) error {
	err := r.Row.Scan(dest...)
	r.hook()
	return err
}

func (d *afterReadDB) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	row := d.Database.QueryRow(ctx, sql, args...)
	if d.hook == nil || !strings.Contains(sql, d.match) {
		return row
	}
	hook := d.hook
	d.hook = nil
	return afterReadRow{Row: row, hook: hook}
}

// A reset that commits between reading the user and storing the session must
// not leave a valid session behind.
func TestPasswordResetDuringLogin(t *testing.T) {
	f := newSessionFixture(t)
	ctx := context.Background()
	const oldPassword = "OldSecureP@ssw0rd123!"

	setup := func(t *testing.T) (*Service, *afterReadDB, uuid.UUID, string) {
		t.Helper()
		db := &afterReadDB{Database: f.pool}
		service := NewService(db, f.session.redis, "test-secret")
		service.session = f.session // the fixture's handler reads these sessions
		email := fmt.Sprintf("race-%s@example.com", uuid.NewString())
		reg, err := service.Register(WithSkipAutoLogin(ctx), email, oldPassword)
		require.NoError(t, err)
		id := uuid.MustParse(reg.UserID)
		t.Cleanup(func() {
			_, _ = f.pool.Exec(ctx, `DELETE FROM audit_log WHERE user_id = $1`, id)
			_, _ = f.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
		})
		return service, db, id, email
	}

	t.Run("password login", func(t *testing.T) {
		service, db, id, email := setup(t)
		db.match, db.hook = "password_hash", func() { f.reset(t, id) }
		login, err := service.Login(ctx, email, oldPassword, "")
		require.NoError(t, err)
		require.Nil(t, db.hook, "the reset ran")
		f.refused(t, login.Token)

		login, err = service.Login(ctx, email, resetPassword, "")
		require.NoError(t, err)
		status, _ := call(t, f.handler.RequireSession, "Bearer "+login.Token)
		assert.Equal(t, 200, status, "a login after the reset")
		_, err = f.validate(t, login.Token)
		assert.NoError(t, err)
	})

	t.Run("MFA code", func(t *testing.T) {
		service, db, id, email := setup(t)
		key, err := service.mfa.GenerateTOTPSecret(email)
		require.NoError(t, err)
		code, err := totp.GenerateCode(key.Secret(), time.Now())
		require.NoError(t, err)
		_, err = service.mfa.EnableMFA(ctx, id, oldPassword, key.Secret(), code)
		require.NoError(t, err)
		pending, err := service.Login(ctx, email, oldPassword, "")
		require.NoError(t, err)
		require.True(t, pending.MFARequired)

		db.match, db.hook = "mfa_secret_encrypted", func() { f.reset(t, id) }
		login, err := service.VerifyMFA(ctx, pending.SessionToken, code)
		require.NoError(t, err)
		require.Nil(t, db.hook, "the reset ran")
		f.refused(t, login.Token)
	})
}

// A reset that commits between the password check and the update must not let
// a stolen session turn MFA on, and must leave MFA alone if it was on (#1069).
func TestPasswordResetDuringEnableMFA(t *testing.T) {
	f := newSessionFixture(t)
	ctx := context.Background()
	const oldPassword = "OldSecureP@ssw0rd123!"
	db := &afterReadDB{Database: f.pool}
	service := NewService(db, f.session.redis, "test-secret")
	reg, err := service.Register(WithSkipAutoLogin(ctx), fmt.Sprintf("mfa-race-%s@example.com", uuid.NewString()), oldPassword)
	require.NoError(t, err)
	id := uuid.MustParse(reg.UserID)
	t.Cleanup(func() {
		_, _ = f.pool.Exec(ctx, `DELETE FROM audit_log WHERE user_id = $1`, id)
		_, _ = f.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	})
	enable := func(password string) error {
		key, err := service.mfa.GenerateTOTPSecret("x@example.com")
		require.NoError(t, err)
		code, err := totp.GenerateCode(key.Secret(), time.Now())
		require.NoError(t, err)
		_, err = service.mfa.EnableMFA(ctx, id, password, key.Secret(), code)
		return err
	}
	enabled := func() (on bool) {
		require.NoError(t, f.pool.QueryRow(ctx, `SELECT mfa_enabled FROM users WHERE id = $1`, id).Scan(&on))
		return on
	}

	db.match, db.hook = "password_hash", func() { f.reset(t, id) }
	require.ErrorIs(t, enable(oldPassword), ErrInvalidPassword)
	require.Nil(t, db.hook, "the reset ran")
	require.False(t, enabled())

	require.NoError(t, enable(resetPassword))
	require.ErrorIs(t, enable(resetPassword), ErrMFAAlreadyEnabled)
	f.reset(t, id)
	require.True(t, enabled(), "a reset doesn't turn MFA off")
}
