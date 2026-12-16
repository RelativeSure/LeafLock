package metrics

import (
	"errors"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// HTTP metrics
	httpRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "leaflock_http_requests_total",
			Help: "Total number of HTTP requests",
		},
		[]string{"method", "endpoint", "status_code"},
	)

	httpRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "leaflock_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds",
			Buckets: []float64{0.001, 0.01, 0.1, 0.5, 1, 5, 10},
		},
		[]string{"method", "endpoint"},
	)

	notesTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "leaflock_notes_total",
			Help: "Note creates, updates and deletes (moves to the trash)",
		},
		[]string{"operation"}, // create, update, delete
	)

	// Set by the WebSocket hub when a connection opens or closes
	websocketConnections = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "leaflock_websocket_connections",
			Help: "Open WebSocket connections",
		},
	)

	// Counted by RedisHook
	redisOperationsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "leaflock_redis_operations_total",
			Help: "Redis commands sent, by command name",
		},
		[]string{"operation"},
	)

	// Error metrics
	errorsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "leaflock_errors_total",
			Help: "Errors the code reports with IncrementError",
		},
		[]string{"type", "component"},
	)
)

// PrometheusMiddleware creates a Fiber middleware for Prometheus metrics
func PrometheusMiddleware() fiber.Handler {
	return func(c *fiber.Ctx) error {
		start := time.Now()
		own := c.Route()

		err := c.Next()

		duration := time.Since(start).Seconds()
		method := c.Method()

		// Label by route template (/notes/:id), not the URL, so the label set
		// stays small. When no later route matched, c.Route() is still this
		// middleware; those requests share one label instead of one per URL.
		path := c.Route().Path
		if c.Route() == own || path == "" {
			path = "unmatched"
		}

		// The app's ErrorHandler writes the response for a returned error
		// after this middleware returns, so read the status from the error:
		// a *fiber.Error's code, otherwise 500, as ErrorHandler does.
		status := c.Response().StatusCode()
		if err != nil {
			status = fiber.StatusInternalServerError
			var fe *fiber.Error
			if errors.As(err, &fe) {
				status = fe.Code
			}
		}
		statusCode := strconv.Itoa(status)

		httpRequestsTotal.WithLabelValues(method, path, statusCode).Inc()
		httpRequestDuration.WithLabelValues(method, path).Observe(duration)

		return err
	}
}

// IncrementNoteOperation counts a note create, update or delete.
func IncrementNoteOperation(operation string) {
	notesTotal.WithLabelValues(operation).Inc()
}

// UpdateWebSocketConnections sets the open WebSocket connection gauge.
func UpdateWebSocketConnections(count int) {
	websocketConnections.Set(float64(count))
}

// IncrementError counts an error of errorType in component.
func IncrementError(errorType, component string) {
	errorsTotal.WithLabelValues(errorType, component).Inc()
}
