package auth

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appcrypto "leaflock/crypto"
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
// test database, which the middleware reads for deleted_at and is_admin.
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
		INSERT INTO users (email_plaintext, email_hash, password_hash, salt, master_key_encrypted, is_admin)
		VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt', 'key', $2) RETURNING id`,
		email, isAdmin).Scan(&id))
	t.Cleanup(func() { _, _ = f.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id) })
	_, token, err := f.session.CreateSession(ctx, id, "127.0.0.1", "test", true)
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
		pending, err := f.session.CreateMFASession(ctx, id, "x@example.com", "127.0.0.1", "test", true)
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

func TestValidateSessionToken(t *testing.T) {
	f := newSessionFixture(t)
	ctx := context.Background()

	validate := func(t *testing.T, token string) (uuid.UUID, error) {
		t.Helper()
		app := fiber.New()
		var id uuid.UUID
		var verr error
		app.Get("/", func(c *fiber.Ctx) error {
			id, verr = f.service.ValidateSessionToken(c, token)
			return nil
		})
		_, err := app.Test(httptest.NewRequest("GET", "/", nil))
		require.NoError(t, err)
		return id, verr
	}

	t.Run("valid token returns the user", func(t *testing.T) {
		want, token := f.user(t, false)
		got, err := validate(t, token)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})

	t.Run("unknown token", func(t *testing.T) {
		_, err := validate(t, uuid.NewString())
		assert.Error(t, err)
	})

	t.Run("soft-deleted user", func(t *testing.T) {
		id, token := f.user(t, false)
		_, err := f.pool.Exec(ctx, `UPDATE users SET deleted_at = NOW() WHERE id = $1`, id)
		require.NoError(t, err)
		_, err = validate(t, token)
		assert.ErrorIs(t, err, fiber.ErrUnauthorized)
	})

	t.Run("expired session", func(t *testing.T) {
		_, token := f.user(t, false)
		f.mr.FastForward(SessionDuration + 1)
		_, err := validate(t, token)
		assert.Error(t, err)
	})
}
