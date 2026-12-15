package auth

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/stretchr/testify/require"

	appconfig "leaflock/config"
)

// With ENABLE_REGISTRATION off, Register refuses before it touches the
// database, so a handler without a service is enough to prove it.
func TestRegisterReturns403WhenRegistrationIsOff(t *testing.T) {
	previous := appconfig.RegEnabled.Load()
	appconfig.RegEnabled.Store(0)
	t.Cleanup(func() { appconfig.RegEnabled.Store(previous) })

	app := fiber.New()
	app.Post("/register", (&Handler{}).Register)

	payload, err := json.Marshal(RegisterRequest{
		Email:    "new@example.com",
		Password: strings.Repeat("long enough ", 3),
	})
	require.NoError(t, err)
	req := httptest.NewRequest("POST", "/register", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")

	resp, err := app.Test(req)
	require.NoError(t, err)
	require.Equal(t, fiber.StatusForbidden, resp.StatusCode)

	var got ErrorResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	require.Equal(t, ErrCodeRegistrationDisabled, got.Code)
}
