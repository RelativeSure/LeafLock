package websocket

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
)

func websocketGauge(want string) func() bool {
	return func() bool {
		return testutil.GatherAndCompare(prometheus.DefaultGatherer, strings.NewReader(`
# HELP leaflock_websocket_connections Open WebSocket connections
# TYPE leaflock_websocket_connections gauge
leaflock_websocket_connections `+want+"\n"), "leaflock_websocket_connections") == nil
	}
}

func TestHubReportsOpenConnectionsToMetrics(t *testing.T) {
	hub := NewHub()
	go hub.Run()
	defer hub.Close()

	noteID := uuid.New()
	a := &Connection{ID: uuid.New().String(), UserID: uuid.New(), NoteID: noteID, Send: make(chan []byte, 8)}
	b := &Connection{ID: uuid.New().String(), UserID: uuid.New(), NoteID: noteID, Send: make(chan []byte, 8)}

	hub.RegisterConnection(a)
	hub.RegisterConnection(b)
	assert.Eventually(t, websocketGauge("2"), testTimeout, pollInterval)

	hub.UnregisterConnection(a)
	assert.Eventually(t, websocketGauge("1"), testTimeout, pollInterval)
}
