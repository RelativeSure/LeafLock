package handlers

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"leaflock/crypto"
	"leaflock/utils"
)

// Every endpoint answers a body it can't parse with the same 400 and message
// (#873). These handlers parse the body before touching the database, and the
// mock has no expectations, so a database call would fail the test.
func TestUnreadableBodyGetsOneMessage(t *testing.T) {
	db := &MockDB{}
	cs := crypto.NewCryptoService(make([]byte, 32))
	cases := map[string]fiber.Handler{
		"create note":       NewNotesHandler(db, cs).CreateNote,
		"bulk delete notes": NewNotesHandler(db, cs).BulkDeleteNotes,
		"create folder":     NewFoldersHandler(db, cs).CreateFolder,
		"create tag":        NewTagsHandler(db, cs).CreateTag,
		"create template":   NewTemplatesHandler(db, cs).CreateTemplate,
		"update settings":   NewSettingsHandler(db).UpdateSettings,
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			app := fiber.New()
			app.Post("/", func(c *fiber.Ctx) error {
				c.Locals("user_id", uuid.New())
				return handler(c)
			})
			req := httptest.NewRequest("POST", "/", strings.NewReader("{not json"))
			req.Header.Set("Content-Type", "application/json")
			resp, err := app.Test(req, -1)
			require.NoError(t, err)
			require.Equal(t, 400, resp.StatusCode)

			var body map[string]string
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
			require.Equal(t, utils.ErrInvalidBody, body["error"])
		})
	}
}
