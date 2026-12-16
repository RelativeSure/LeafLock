package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"

	"leaflock/crypto"
	"leaflock/services"
)

// recordingNotifier uses the real preference check and records sends.
type recordingNotifier struct {
	*services.NotificationService
	sent int
}

func (r *recordingNotifier) SendNoteSharedNotification(ctx context.Context, recipientEmail, recipientName, senderName, noteTitle, permission, noteURL string) error {
	r.sent++
	return nil
}

// The Email Notifications switch in Settings controls share emails (#918). It
// used to write a column nothing read, so turning it off changed nothing.
func TestShareEmailFollowsTheSettingsSwitch(t *testing.T) {
	pool, noteID, userID := versionsTestNote(t)
	ctx := context.Background()

	settings := NewSettingsHandler(pool)
	app := fiber.New()
	app.Put("/settings", func(c *fiber.Ctx) error {
		c.Locals("user_id", userID)
		return settings.UpdateSettings(c)
	})

	notifier := &recordingNotifier{NotificationService: services.NewNotificationService(pool, nil)}
	collab := NewCollaborationHandler(pool, crypto.NewCryptoService(make([]byte, 32)), notifier)
	share := ShareNoteRequest{UserEmail: "recipient@example.invalid", Permission: "read"}

	for _, on := range []bool{false, true} {
		req := httptest.NewRequest("PUT", "/settings", strings.NewReader(fmt.Sprintf(`{"emailNotifications":%t}`, on)))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req, -1)
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode)

		var saved UserSettings
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&saved))
		require.Equal(t, on, saved.EmailNotifications, "GET /settings returns what was saved")

		notifier.sent = 0
		collab.sendShareNotification(ctx, share, userID, userID, noteID)
		require.Equal(t, on, notifier.sent == 1, "switch on=%t", on)
	}
}
