package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"leaflock/config"
	"leaflock/crypto"
)

// testEncryptedKey has the size of a real encrypted key.
var testEncryptedKey = bytes.Repeat([]byte{7}, encryptedKeySize)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// keysTestApp serves the note and key routes against the test database.
func keysTestApp(pool *pgxpool.Pool) func(t *testing.T, as uuid.UUID, method, path string, body any) (int, map[string]any) {
	cryptoService := crypto.NewCryptoService(make([]byte, 32))
	notes := NewNotesHandler(pool, cryptoService)
	account := NewAccountHandler(pool, nil, &config.Config{})
	return func(t *testing.T, as uuid.UUID, method, path string, body any) (int, map[string]any) {
		t.Helper()
		app := fiber.New()
		app.Use(func(c *fiber.Ctx) error {
			c.Locals("user_id", as)
			c.Locals("session_epoch", 1) // the column's default
			return c.Next()
		})
		app.Get("/account/keys", account.GetKeys)
		app.Put("/account/keys", account.SetKeys)
		app.Put("/account/key-pair", account.SetKeyPair)
		app.Get("/account/export", account.ExportData)
		app.Get("/notes", notes.GetNotes)
		app.Get("/notes/trash", notes.GetTrash)
		app.Post("/notes", notes.CreateNote)
		app.Get("/notes/:id", notes.GetNote)
		app.Put("/notes/:id", notes.UpdateNote)
		app.Delete("/notes/:id", notes.DeleteNote)
		app.Get("/notes/:id/versions/:version", notes.GetNoteVersion)
		app.Post("/notes/:id/versions/:version", notes.RestoreNoteVersion)

		payload, err := json.Marshal(body)
		require.NoError(t, err)
		req := httptest.NewRequest(method, path, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req, -1)
		require.NoError(t, err)
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
}

func TestAccountKeyIsStoredOnce(t *testing.T) {
	pool, _, userID := versionsTestNote(t)
	call := keysTestApp(pool)

	status, body := call(t, userID, "GET", "/account/keys", nil)
	require.Equal(t, 200, status)
	require.Nil(t, body["account_key_encrypted"], "a new account has no key")

	for name, bad := range map[string]string{"empty": "", "not base64": "!!!", "a raw 32-byte key": b64(make([]byte, 32))} {
		status, _ = call(t, userID, "PUT", "/account/keys", fiber.Map{"account_key_encrypted": bad})
		require.Equal(t, 400, status, name)
	}

	status, _ = call(t, userID, "PUT", "/account/keys", fiber.Map{"account_key_encrypted": b64(testEncryptedKey)})
	require.Equal(t, 201, status)

	other := bytes.Repeat([]byte{9}, encryptedKeySize)
	status, _ = call(t, userID, "PUT", "/account/keys", fiber.Map{"account_key_encrypted": b64(other)})
	require.Equal(t, 409, status, "replacing the key would make every note unreadable")

	_, body = call(t, userID, "GET", "/account/keys", nil)
	require.Equal(t, b64(testEncryptedKey), body["account_key_encrypted"])
}

func TestKeyPairIsStoredOnce(t *testing.T) {
	pool, _, userID := versionsTestNote(t)
	call := keysTestApp(pool)
	public := b64(make([]byte, publicKeySize))
	pair := fiber.Map{"public_key": public, "private_key_encrypted": b64(testEncryptedKey)}

	status, _ := call(t, userID, "PUT", "/account/key-pair", pair)
	require.Equal(t, 409, status, "there is no account key to encrypt it with yet")
	status, _ = call(t, userID, "PUT", "/account/keys", fiber.Map{"account_key_encrypted": b64(testEncryptedKey)})
	require.Equal(t, 201, status)

	for name, bad := range map[string]fiber.Map{
		"short public key":  {"public_key": b64([]byte("short")), "private_key_encrypted": b64(testEncryptedKey)},
		"plain private key": {"public_key": public, "private_key_encrypted": b64(make([]byte, 32))},
	} {
		status, _ = call(t, userID, "PUT", "/account/key-pair", bad)
		require.Equal(t, 400, status, name)
	}
	status, _ = call(t, userID, "PUT", "/account/key-pair", pair)
	require.Equal(t, 201, status)
	status, _ = call(t, userID, "PUT", "/account/key-pair", pair)
	require.Equal(t, 409, status, "replacing it would lose the notes shared with the user")

	_, body := call(t, userID, "GET", "/account/keys", nil)
	require.Equal(t, public, body["public_key"])
	require.Equal(t, b64(testEncryptedKey), body["private_key_encrypted"])
}

// The session check passed before a password reset raised session_epoch (#1069).
func TestKeysFromBeforeAPasswordResetAreRefused(t *testing.T) {
	pool, _, userID := versionsTestNote(t)
	call := keysTestApp(pool)
	ctx := context.Background()
	keys := fiber.Map{"account_key_encrypted": b64(testEncryptedKey)}
	pair := fiber.Map{"public_key": b64(make([]byte, publicKeySize)), "private_key_encrypted": b64(testEncryptedKey)}
	refused := func(path string, body fiber.Map) {
		t.Helper()
		status, answer := call(t, userID, "PUT", path, body)
		require.Equal(t, 401, status)
		require.Equal(t, "INVALID_TOKEN", answer["code"])
	}

	_, err := pool.Exec(ctx, `UPDATE users SET session_epoch = 2 WHERE id = $1`, userID)
	require.NoError(t, err)
	refused("/account/keys", keys)

	// A login after the reset has stored the new account key
	_, err = pool.Exec(ctx, `UPDATE users SET account_key_encrypted = $2 WHERE id = $1`, userID, testEncryptedKey)
	require.NoError(t, err)
	refused("/account/keys", keys)
	refused("/account/key-pair", pair)

	var stored bool
	require.NoError(t, pool.QueryRow(ctx, `SELECT public_key IS NOT NULL FROM users WHERE id = $1`, userID).Scan(&stored))
	require.False(t, stored)
}

func TestCreateNoteNeedsAnEncryptedKey(t *testing.T) {
	pool, _, userID := versionsTestNote(t)
	call := keysTestApp(pool)
	count := func() (n int) {
		require.NoError(t, pool.QueryRow(context.Background(),
			`SELECT COUNT(*) FROM notes WHERE created_by = $1`, userID).Scan(&n))
		return n
	}
	before := count()
	for name, bad := range map[string]string{"missing": "", "a raw 32-byte key": b64(make([]byte, 32))} {
		status, body := call(t, userID, "POST", "/notes", fiber.Map{
			"title_encrypted": b64([]byte("t")), "content_encrypted": b64([]byte("c")), "key_encrypted": bad,
		})
		require.Equal(t, 400, status, name)
		require.Equal(t, errInvalidKey, body["error"], name)
	}
	require.Equal(t, before, count())
}

func TestNoteKeyComesWithTheNote(t *testing.T) {
	pool, _, userID := versionsTestNote(t)
	call := keysTestApp(pool)
	key := b64(testEncryptedKey)

	status, body := call(t, userID, "POST", "/notes", fiber.Map{
		"title_encrypted": b64([]byte("t1")), "content_encrypted": b64([]byte("c1")), "key_encrypted": key,
	})
	require.Equal(t, 201, status)
	note := body["note"].(map[string]any)
	require.Equal(t, key, note["key_encrypted"])
	path := "/notes/" + note["id"].(string)

	keyIn := func(listPath string) any {
		_, body := call(t, userID, "GET", listPath, nil)
		for _, n := range body["notes"].([]any) {
			if n := n.(map[string]any); n["id"] == note["id"] {
				return n["key_encrypted"]
			}
		}
		t.Fatalf("%s doesn't list the note", listPath)
		return nil
	}

	_, body = call(t, userID, "GET", path, nil)
	require.Equal(t, key, body["key_encrypted"])
	require.Equal(t, key, keyIn("/notes"))
	require.Equal(t, key, keyIn("/account/export"))

	// The first save keeps the old state as version 1
	status, _ = call(t, userID, "PUT", path, fiber.Map{
		"title_encrypted": b64([]byte("t2")), "content_encrypted": b64([]byte("c2")), "key_epoch": 1, "version": 1,
	})
	require.Equal(t, 200, status)
	_, body = call(t, userID, "GET", path+"/versions/1", nil)
	require.Equal(t, key, body["key_encrypted"])
	require.Equal(t, b64([]byte("c1")), body["content_encrypted"])

	// A restore stores what the browser sends, and refuses to run without it
	status, _ = call(t, userID, "POST", path+"/versions/1", nil)
	require.Equal(t, 400, status)
	again := fiber.Map{"title_encrypted": b64([]byte("t1-again")), "content_encrypted": b64([]byte("c1-again")), "key_epoch": 1}
	status, _ = call(t, userID, "POST", path+"/versions/99", again)
	require.Equal(t, 404, status)
	status, _ = call(t, userID, "POST", path+"/versions/1", again)
	require.Equal(t, 200, status)
	_, body = call(t, userID, "GET", path, nil)
	require.Equal(t, b64([]byte("c1-again")), body["content_encrypted"])

	status, _ = call(t, userID, "DELETE", path, nil)
	require.Equal(t, 200, status)
	require.Equal(t, key, keyIn("/notes/trash"))
}

// A version made before the note got a new key still comes with its own key.
func TestNoteVersionKeepsTheKeyItWasEncryptedWith(t *testing.T) {
	pool, noteID, userID := versionsTestNote(t)
	call := keysTestApp(pool)
	ctx := context.Background()
	newKey := bytes.Repeat([]byte{8}, encryptedKeySize)

	require.NoError(t, snapshotNoteVersion(ctx, pool, noteID, userID, 1, []byte("t"), []byte("c"), []byte("h"), true))
	_, err := pool.Exec(ctx, `INSERT INTO note_keys (note_id, user_id, key_epoch, key_encrypted)
		VALUES ($1, $2, 1, $3), ($1, $2, 2, $4)`, noteID, userID, testEncryptedKey, newKey)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `UPDATE notes SET key_epoch = 2 WHERE id = $1`, noteID)
	require.NoError(t, err)
	require.NoError(t, snapshotNoteVersion(ctx, pool, noteID, userID, 2, []byte("t"), []byte("c"), []byte("h"), true))

	path := "/notes/" + noteID.String()
	_, body := call(t, userID, "GET", path, nil)
	require.Equal(t, b64(newKey), body["key_encrypted"])
	_, body = call(t, userID, "GET", path+"/versions/1", nil)
	require.Equal(t, b64(testEncryptedKey), body["key_encrypted"])
	require.Equal(t, float64(1), body["key_epoch"])
	_, body = call(t, userID, "GET", path+"/versions/2", nil)
	require.Equal(t, b64(newKey), body["key_encrypted"])
	require.Equal(t, float64(2), body["key_epoch"])
}
