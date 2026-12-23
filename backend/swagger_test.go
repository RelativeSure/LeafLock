package main

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	appconfig "leaflock/config"
	appserver "leaflock/server"
)

func TestAdminOnlyFromEnv(t *testing.T) {
	// Bootstrap admin functionality has been removed
	// This test now verifies that access is always denied

	// Test that bootstrap admin functionality is removed
	app := fiber.New()
	app.Get("/protected", func(c *fiber.Ctx) error {
		c.Locals("user_id", "123e4567-e89b-12d3-a456-426614174000")
		return c.Next()
	}, AdminOnlyFromEnv(), func(c *fiber.Ctx) error {
		return c.SendStatus(fiber.StatusOK)
	})

	resp, err := app.Test(httptest.NewRequest("GET", "/protected", nil), -1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != fiber.StatusForbidden {
		t.Fatalf("expected 403 (bootstrap admin removed), got %d", resp.StatusCode)
	}
}

func TestSwaggerHandlers(t *testing.T) {
	app := fiber.New()
	app.Get("/docs", swaggerUIHandler)
	app.Get("/json", swaggerJSONHandler)

	resp, err := app.Test(httptest.NewRequest("GET", "/json", nil), -1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("expected 200 from swaggerJSONHandler, got %d", resp.StatusCode)
	}
	contentType := resp.Header.Get("Content-Type")
	if contentType != "application/json" {
		t.Fatalf("expected json content type, got %s", contentType)
	}

	resp, err = app.Test(httptest.NewRequest("GET", "/docs", nil), -1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.StatusCode != fiber.StatusOK {
		t.Fatalf("expected 200 from swaggerUIHandler, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Type") != "text/html" {
		t.Fatalf("expected html content type, got %s", resp.Header.Get("Content-Type"))
	}
}

func docsApp(t *testing.T) *fiber.App {
	t.Helper()
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	cfg := &appconfig.Config{
		AllowedOrigins: []string{"*"},
		AuthSecret:     strings.Repeat("s", 32),
		Environment:    "development",
		RateLimitMode:  appconfig.RateLimitModeRelaxed,
	}
	app := fiber.New(fiber.Config{DisableStartupMessage: true})
	setupRoutes(app, nil, rdb, cfg, time.Now(), appserver.NewReadyState(nil, cfg, rdb))
	return app
}

// The page was blank: the Content-Security-Policy refused its scripts.
func TestSwaggerPageLoadsOnlyFilesFromThisServer(t *testing.T) {
	app := docsApp(t)
	get := func(path string) (int, string, string) {
		resp, err := app.Test(httptest.NewRequest("GET", path, nil), -1)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, resp.Header.Get("Content-Type"), string(body)
	}

	_, _, page := get("/api/v1/docs")
	require.NotRegexp(t, `<script>`, page, "no inline scripts")
	links := regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(page, -1)
	require.Len(t, links, 3)
	for _, link := range links {
		require.True(t, strings.HasPrefix(link[1], "/api/v1/docs/assets/"), link[1])
		status, contentType, body := get(link[1])
		require.Equal(t, 200, status, link[1])
		require.NotEmpty(t, body)
		if strings.HasSuffix(link[1], ".css") {
			require.Contains(t, contentType, "text/css")
		} else {
			require.Contains(t, contentType, "javascript")
		}
	}
	status, _, _ := get("/api/v1/docs/assets/swagger-ui.js.map")
	require.Equal(t, 404, status)
}

// Fails when a route is added, changed or removed without `make swagger`.
func TestSpecMatchesRoutes(t *testing.T) {
	app := docsApp(t)
	data, err := openAPIFS.ReadFile("docs/openapi.json")
	require.NoError(t, err)
	var spec struct {
		Host  string `json:"host"`
		Paths map[string]map[string]struct {
			Security []any `json:"security"`
		} `json:"paths"`
	}
	require.NoError(t, json.Unmarshal(data, &spec))
	require.Empty(t, spec.Host, "a host would send requests from the page to the wrong server")

	param := regexp.MustCompile(`:\w+|\{\w+\}`)
	routes, documented := map[string]bool{}, map[string]bool{}
	for _, r := range app.GetRoutes(true) {
		path, isAPI := strings.CutPrefix(r.Path, "/api/v1")
		if !isAPI || path == "" || path == "/" || strings.HasPrefix(path, "/docs") || r.Method == "HEAD" {
			continue
		}
		routes[r.Method+" "+param.ReplaceAllString(path, "{}")] = true
	}
	for path, methods := range spec.Paths {
		for method, op := range methods {
			method = strings.ToUpper(method)
			documented[method+" "+param.ReplaceAllString(path, "{}")] = true

			public := strings.HasPrefix(path, "/share/") ||
				(strings.HasPrefix(path, "/auth/") && len(op.Security) == 0)
			require.Equal(t, public, len(op.Security) == 0, "%s %s: @Security BearerAuth", method, path)
			if !public {
				resp, err := app.Test(httptest.NewRequest(method, "/api/v1"+path, nil), -1)
				require.NoError(t, err)
				require.Equal(t, 401, resp.StatusCode, "%s %s without a token", method, path)
			}
		}
	}
	require.Equal(t, routes, documented)
}
