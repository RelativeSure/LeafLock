package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestUpdateWebSocketConnectionsSetsGauge(t *testing.T) {
	UpdateWebSocketConnections(5)
	if got := testutil.ToFloat64(websocketConnections); got != 5 {
		t.Fatalf("websocketConnections = %v, want 5", got)
	}
	UpdateWebSocketConnections(0)
	if got := testutil.ToFloat64(websocketConnections); got != 0 {
		t.Fatalf("websocketConnections = %v, want 0", got)
	}
}

func TestCountersIncreaseByOne(t *testing.T) {
	before := testutil.ToFloat64(notesTotal.WithLabelValues("create"))
	IncrementNoteOperation("create")
	if got := testutil.ToFloat64(notesTotal.WithLabelValues("create")); got != before+1 {
		t.Fatalf("notesTotal counter expected %v got %v", before+1, got)
	}

	before = testutil.ToFloat64(errorsTotal.WithLabelValues("auth", "handler"))
	IncrementError("auth", "handler")
	if got := testutil.ToFloat64(errorsTotal.WithLabelValues("auth", "handler")); got != before+1 {
		t.Fatalf("errorsTotal counter expected %v got %v", before+1, got)
	}
}
