package middleware

import (
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestNewRateLimitConfig(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cfg := NewRateLimitConfig(rdb)
	require.NotNil(t, cfg)
	require.NotNil(t, cfg.AuthLimiter)
	require.NotNil(t, cfg.RegisterLimiter)
	require.NotNil(t, cfg.AttachmentUploadLimiter)

	app := fiber.New()
	app.Use(cfg.AuthLimiter)
	app.Get("/", func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })

	resp, err := app.Test(httptest.NewRequest("GET", "/", nil))
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode)
}

// Regression: all tiers used the bare client IP as the storage key, so they
// shared one counter. Ten CRUD requests then exhausted the auth limit (10).
func TestRateLimitTiersHaveIndependentCounters(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cfg := NewRateLimitConfig(rdb)
	app := fiber.New()
	ok := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) }
	app.Get("/crud", cfg.StandardCRUDLimiter, ok)
	app.Post("/login", cfg.AuthLimiter, ok)

	for i := 0; i < 15; i++ {
		resp, err := app.Test(httptest.NewRequest("GET", "/crud", nil))
		require.NoError(t, err)
		require.Equal(t, fiber.StatusOK, resp.StatusCode)
	}

	resp, err := app.Test(httptest.NewRequest("POST", "/login", nil))
	require.NoError(t, err)
	require.Equal(t, fiber.StatusOK, resp.StatusCode, "auth tier must not be consumed by CRUD traffic")
}
