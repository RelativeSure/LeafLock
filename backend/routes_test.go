package main

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appconfig "leaflock/config"
	appserver "leaflock/server"
)

func TestSetupRoutesInitializesDocs(t *testing.T) {
	app := fiber.New(fiber.Config{DisableStartupMessage: true})

	cfg := &appconfig.Config{
		AllowedOrigins: []string{"*"},
		AuthSecret:     strings.Repeat("s", 32),
		Environment:    "development",
	}

	mr, err := miniredis.Run()
	require.NoError(t, err)
	defer mr.Close()

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	readyState := appserver.NewReadyState(nil, cfg, rdb)

	require.NotPanics(t, func() {
		setupRoutes(app, nil, rdb, cfg, time.Now(), readyState)
	})

	resp, err := app.Test(httptest.NewRequest("GET", "/api/v1/docs/openapi.json", nil))
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
}

func TestSetupRoutesCorsAndMetricsInProduction(t *testing.T) {
	app := fiber.New(fiber.Config{DisableStartupMessage: true})

	t.Setenv("ENABLE_METRICS", "true")

	cfg := &appconfig.Config{
		AllowedOrigins: []string{"https://example.com", "https://*.example.com"},
		AuthSecret:     strings.Repeat("p", 32),
		Environment:    "production",
	}

	mr, err := miniredis.Run()
	require.NoError(t, err)
	defer mr.Close()

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	readyState := appserver.NewReadyState(nil, cfg, rdb)

	require.NotPanics(t, func() {
		setupRoutes(app, nil, rdb, cfg, time.Now(), readyState)
	})

	// Exact origin match
	reqExact := httptest.NewRequest("GET", "/api/v1/docs/openapi.json", nil)
	reqExact.Header.Set("Origin", "https://example.com")
	respExact, err := app.Test(reqExact)
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, respExact.StatusCode)
	assert.Equal(t, "https://example.com", respExact.Header.Get("Access-Control-Allow-Origin"))
	require.NoError(t, respExact.Body.Close())

	// Wildcard origin match
	reqWildcard := httptest.NewRequest("GET", "/api/v1/docs/openapi.json", nil)
	reqWildcard.Header.Set("Origin", "https://sub.example.com")
	respWildcard, err := app.Test(reqWildcard)
	require.NoError(t, err)
	assert.Equal(t, fiber.StatusOK, respWildcard.StatusCode)
	assert.Equal(t, "https://sub.example.com", respWildcard.Header.Get("Access-Control-Allow-Origin"))
	require.NoError(t, respWildcard.Body.Close())
}

// Regression: protected routes were registered via api.Group("", authMW), which
// Fiber mounts as Use() on the whole prefix. Public routes registered after it
// (e.g. /share/:token) then required auth, and unknown paths returned 401.
func TestAuthedRouterOnlyGuardsItsOwnRoutes(t *testing.T) {
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	api := app.Group("/api/v1")
	deny := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusUnauthorized) }
	ok := func(c *fiber.Ctx) error { return c.SendStatus(fiber.StatusOK) }

	protected := authedRouter{r: api, auth: []fiber.Handler{deny}}
	protected.Get("/notes", ok)
	api.Get("/share/:token", ok)

	cases := map[string]int{
		"/api/v1/notes":      fiber.StatusUnauthorized,
		"/api/v1/share/abc":  fiber.StatusOK,
		"/api/v1/no-such-rt": fiber.StatusNotFound,
	}
	for path, want := range cases {
		resp, err := app.Test(httptest.NewRequest("GET", path, nil))
		require.NoError(t, err)
		assert.Equal(t, want, resp.StatusCode, path)
	}
}
