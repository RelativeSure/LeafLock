package metrics

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
)

func scrape(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	require.Equal(t, 200, rec.Code)
	body, err := io.ReadAll(rec.Body)
	require.NoError(t, err)
	return string(body)
}

// Requests are labelled by route template and the status the client gets. An
// unmatched URL must not become its own time series, or any client could
// create unlimited ones.
func TestMetricsLabelRequestsByRouteTemplate(t *testing.T) {
	app := fiber.New()
	app.Use(PrometheusMiddleware())
	app.Get("/notes/:id", func(c *fiber.Ctx) error { return c.SendStatus(204) })
	app.Get("/fails", func(c *fiber.Ctx) error { return fiber.NewError(409, "conflict") })

	for _, path := range []string{"/notes/123", "/notes/456", "/no-such-path-8f3a", "/fails"} {
		_, err := app.Test(httptest.NewRequest("GET", path, nil), -1)
		require.NoError(t, err)
	}

	out := scrape(t)
	require.Contains(t, out, `leaflock_http_requests_total{endpoint="/notes/:id",method="GET",status_code="204"}`)
	require.Contains(t, out, `leaflock_http_requests_total{endpoint="unmatched",method="GET",status_code="404"}`)
	require.Contains(t, out, `leaflock_http_requests_total{endpoint="/fails",method="GET",status_code="409"}`)
	require.False(t, strings.Contains(out, "no-such-path-8f3a"), "raw unmatched paths must not be labels")
	require.False(t, strings.Contains(out, `endpoint="/notes/123"`), "IDs must not be labels")
}

func TestMetricsHandlerServesOnlyMetrics(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	require.Equal(t, 404, rec.Code)
	require.Contains(t, scrape(t), "go_goroutines")
}
