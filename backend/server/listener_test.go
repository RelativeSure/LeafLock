package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"
)

func supportsIPv6Loopback() bool {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	defer func() { _ = ln.Close() }() // Test cleanup

	done := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close() // Test cleanup
		}
		close(done)
	}()

	conn, err := net.Dial("tcp6", ln.Addr().String())
	if err != nil {
		return false
	}
	_ = conn.Close() // Test cleanup
	<-done
	return true
}

func waitForHTTP(t *testing.T, url string, expect int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body) // Test operation
			_ = resp.Body.Close()                 // Test cleanup
			if resp.StatusCode == expect {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s to return %d", url, expect)
}

// startOnFreePort starts app with ListenWithIPv6Fallback and waits until it
// accepts connections on [::1]. The port comes from the kernel and is closed
// before the server binds it, so another process can take it in between. When
// that happens the bind fails and we try a new port.
func startOnFreePort(t *testing.T, app *fiber.App) (string, <-chan error) {
	t.Helper()
	for attempt := 1; attempt <= 5; attempt++ {
		probe, err := net.Listen("tcp", ":0")
		require.NoError(t, err)
		port := strconv.Itoa(probe.Addr().(*net.TCPAddr).Port)
		_ = probe.Close() // Free the port for the server

		errCh := make(chan error, 1)
		go func() {
			errCh <- ListenWithIPv6Fallback(app, port, time.Now())
		}()

		err = waitForListener(net.JoinHostPort("::1", port), errCh, 5*time.Second)
		if err == nil {
			return port, errCh
		}
		t.Logf("attempt %d: server did not start on port %s: %v", attempt, port, err)
	}
	t.Fatal("server did not start after 5 attempts")
	return "", nil
}

// waitForListener dials addr until it connects. It gives up early if the
// server returns, which means it failed to bind.
func waitForListener(addr string, errCh <-chan error, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-errCh:
			return fmt.Errorf("server stopped: %w", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = conn.Close() // Test cleanup
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("timed out dialing %s", addr)
}

func TestListenWithIPv6Fallback_DualStackAcceptsIPv4AndIPv6(t *testing.T) {
	if !supportsIPv6Loopback() {
		t.Skip("skipping: IPv6 loopback not available")
	}

	app := fiber.New()
	app.Get("/health", func(c *fiber.Ctx) error {
		return c.SendStatus(fiber.StatusNoContent)
	})

	port, errCh := startOnFreePort(t, app)
	waitForHTTP(t, fmt.Sprintf("http://[::1]:%s/health", port), http.StatusNoContent, 5*time.Second)
	waitForHTTP(t, fmt.Sprintf("http://127.0.0.1:%s/health", port), http.StatusNoContent, 5*time.Second)

	require.NoError(t, app.Shutdown())
	require.NoError(t, <-errCh)
}
