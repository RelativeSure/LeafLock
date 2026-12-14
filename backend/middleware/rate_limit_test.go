package middleware

import (
	"net/http/httptest"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"leaflock/config"
)

func TestNewRateLimitConfig(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cfg := NewRateLimitConfig(rdb, config.RateLimitModeStandard)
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

	cfg := NewRateLimitConfig(rdb, config.RateLimitModeStandard)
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

// Regression (#828): failed authentications must be throttled per IP before
// session validation, while successful requests are never counted.
func TestAuthFailureLimiterCountsOnlyFailures(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })

	cfg := NewRateLimitConfig(rdb, config.RateLimitModeStandard)
	app := fiber.New()
	app.Get("/ok", cfg.AuthFailureLimiter, func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
	app.Get("/denied", cfg.AuthFailureLimiter, func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusUnauthorized) })

	for i := 0; i < 100; i++ {
		resp, err := app.Test(httptest.NewRequest("GET", "/ok", nil))
		require.NoError(t, err)
		require.Equal(t, fiber.StatusOK, resp.StatusCode, "successful requests must not be limited")
	}

	limited := false
	for i := 0; i < 70; i++ {
		resp, err := app.Test(httptest.NewRequest("GET", "/denied", nil))
		require.NoError(t, err)
		if resp.StatusCode == fiber.StatusTooManyRequests {
			limited = true
			break
		}
	}
	require.True(t, limited, "repeated 401s must hit the failure limit")
}

// Relaxed mode (end-to-end tests) multiplies every limit; standard keeps them.
func TestRelaxedModeRaisesLimits(t *testing.T) {
	requestsUntilLimited := func(mode string) int {
		mr := miniredis.RunT(t)
		rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
		t.Cleanup(func() { _ = rdb.Close() })

		cfg := NewRateLimitConfig(rdb, mode)
		app := fiber.New()
		app.Post("/login", cfg.AuthLimiter, func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) })
		for i := 1; i <= 200; i++ {
			resp, err := app.Test(httptest.NewRequest("POST", "/login", nil))
			require.NoError(t, err)
			if resp.StatusCode == fiber.StatusTooManyRequests {
				return i
			}
		}
		return 0
	}

	require.Equal(t, 11, requestsUntilLimited(config.RateLimitModeStandard), "auth allows 10 per window")
	require.Equal(t, 10*RelaxedLimitFactor+1, requestsUntilLimited(config.RateLimitModeRelaxed))
}
