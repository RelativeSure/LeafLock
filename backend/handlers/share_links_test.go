package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"leaflock/crypto"
	"leaflock/middleware"
	"leaflock/services"
)

// shareLinksTest runs the share-link routes, with the real middleware, against
// the test database.
type shareLinksTest struct {
	t      *testing.T
	pool   *pgxpool.Pool
	app    *fiber.App
	userID uuid.UUID // who is signed in
	noteID uuid.UUID
}

func newShareLinksTest(t *testing.T) *shareLinksTest {
	pool, noteID, userID := versionsTestNote(t)
	_, err := pool.Exec(context.Background(), `INSERT INTO note_keys (note_id, user_id, key_encrypted)
		VALUES ($1, $2, $3)`, noteID, userID, testEncryptedKey)
	require.NoError(t, err)

	s := &shareLinksTest{t: t, pool: pool, app: fiber.New(), userID: userID, noteID: noteID}
	rdb := redis.NewClient(&redis.Options{Addr: miniredis.RunT(t).Addr()})
	cryptoService := crypto.NewCryptoService(make([]byte, 32))
	links := NewShareLinksHandler(pool, cryptoService, rdb)
	notes := NewNotesHandler(pool, cryptoService)

	access := middleware.ShareLinkMiddleware(pool, cryptoService, rdb)
	s.app.Get("/share/:token", access, links.GetSharedNote)
	s.app.Post("/share/:token", access, links.GetSharedNote)
	s.app.Use(func(c *fiber.Ctx) error {
		c.Locals("user_id", s.userID)
		return c.Next()
	})
	s.app.Post("/notes/:id/share-links", links.CreateShareLink)
	s.app.Get("/notes/:id/share-links", links.GetNoteShareLinks)
	s.app.Get("/share-links", links.GetAllUserShareLinks)
	s.app.Post("/share-links/:id/revoke", links.RevokeShareLink)
	s.app.Put("/share-links/:id", links.UpdateShareLink)
	s.app.Get("/notes/:id", notes.GetNote)
	s.app.Put("/notes/:id", notes.UpdateNote)
	return s
}

func (s *shareLinksTest) call(method, path string, body any) (int, map[string]any) {
	s.t.Helper()
	payload := []byte{}
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		require.NoError(s.t, err)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.app.Test(req, -1)
	require.NoError(s.t, err)
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (s *shareLinksTest) notePath() string { return "/notes/" + s.noteID.String() }

func testToken(b byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func newLink(token string, extra fiber.Map) fiber.Map {
	body := fiber.Map{
		"token":                token,
		"key_encrypted":        b64(testEncryptedKey),
		"owner_link_encrypted": b64(make([]byte, ownerLinkSize)),
		"access_proof":         b64(testProof),
		"key_epoch":            1,
	}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

// uniqueToken avoids clashes with links other runs left in the shared database.
func uniqueToken() string {
	a, b := uuid.New(), uuid.New()
	return base64.RawURLEncoding.EncodeToString(append(a[:], b[:]...))
}

func (s *shareLinksTest) create(extra fiber.Map) (id, token string) {
	s.t.Helper()
	token = uniqueToken()
	status, body := s.call("POST", s.notePath()+"/share-links", newLink(token, extra))
	require.Equal(s.t, 201, status, body)
	return body["id"].(string), token
}

func rotation(version int, links ...fiber.Map) fiber.Map {
	return fiber.Map{"rotation": fiber.Map{
		"version":           version,
		"title_encrypted":   b64([]byte("t-new")),
		"content_encrypted": b64([]byte("c-new")),
		"key_encrypted":     b64(bytes.Repeat([]byte{8}, encryptedKeySize)),
		"share_links":       links,
	}}
}

func TestCreateShareLinkValidation(t *testing.T) {
	s := newShareLinksTest(t)
	path := s.notePath() + "/share-links"
	for name, tc := range map[string]struct {
		path  string
		extra fiber.Map
		want  int
	}{
		"note ID":                     {"/notes/invalid/share-links", nil, 400},
		"short token":                 {path, fiber.Map{"token": "abc"}, 400},
		"raw key":                     {path, fiber.Map{"key_encrypted": b64(make([]byte, 32))}, 400},
		"owner link of another size":  {path, fiber.Map{"owner_link_encrypted": b64(testEncryptedKey)}, 400},
		"no proof":                    {path, fiber.Map{"access_proof": ""}, 400},
		"unknown expiry":              {path, fiber.Map{"expires_in": "2y"}, 400},
		"no uses":                     {path, fiber.Map{"max_uses": 0}, 400},
		"key the note no longer uses": {path, fiber.Map{"key_epoch": 2}, 409},
		"note that doesn't exist":     {"/notes/" + uuid.NewString() + "/share-links", nil, 404},
	} {
		status, body := s.call("POST", tc.path, newLink(testToken(1), tc.extra))
		require.Equal(t, tc.want, status, "%s: %v", name, body)
	}

	_, _, stranger := versionsTestNote(t)
	s.userID = stranger
	status, _ := s.call("POST", path, newLink(testToken(1), nil))
	require.Equal(t, 404, status, "another user's note")
}

func TestShareLinkOpensTheNoteWithoutRevealingTheOwner(t *testing.T) {
	s := newShareLinksTest(t)
	_, token := s.create(nil)

	var stored string
	require.NoError(t, s.pool.QueryRow(context.Background(),
		`SELECT token_hash FROM share_links WHERE note_id = $1`, s.noteID).Scan(&stored))
	require.Equal(t, services.HashToken(token), stored)

	status, body := s.call("GET", "/share/"+token, nil)
	require.Equal(t, 200, status)
	require.Equal(t, b64([]byte("c")), body["content_encrypted"])
	require.Equal(t, b64(testEncryptedKey), body["key_encrypted"])
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	require.NotContains(t, string(raw), s.userID.String())
	require.NotContains(t, string(raw), "example.com")

	status, _ = s.call("GET", "/share/"+testToken(2), nil)
	require.Equal(t, 404, status)
}

func TestShareLinkPasswordAndUseLimit(t *testing.T) {
	s := newShareLinksTest(t)
	_, token := s.create(fiber.Map{"password": "blåbær", "max_uses": 1})

	status, body := s.call("GET", "/share/"+token, nil)
	require.Equal(t, 401, status)
	require.Equal(t, true, body["requires_password"])
	require.NotContains(t, body, "key_encrypted")
	status, _ = s.call("POST", "/share/"+token, fiber.Map{"password": "wrong"})
	require.Equal(t, 401, status)

	// Failed attempts didn't use it up
	status, _ = s.call("POST", "/share/"+token, fiber.Map{"password": "blåbær"})
	require.Equal(t, 200, status)
	status, _ = s.call("POST", "/share/"+token, fiber.Map{"password": "blåbær"})
	require.Equal(t, 403, status)
	// A used-up link says so without asking for the password
	status, _ = s.call("GET", "/share/"+token, nil)
	require.Equal(t, 403, status)
}

func TestListShareLinks(t *testing.T) {
	s := newShareLinksTest(t)
	id, token := s.create(fiber.Map{"expires_in": "24h", "max_uses": 5})

	for _, path := range []string{s.notePath() + "/share-links", "/share-links"} {
		status, body := s.call("GET", path, nil)
		require.Equal(t, 200, status)
		links := body["share_links"].([]any)
		require.Len(t, links, 1, path)
		link := links[0].(map[string]any)
		require.Equal(t, id, link["id"])
		require.Equal(t, float64(5), link["max_uses"])
		raw, _ := json.Marshal(body)
		require.False(t, strings.Contains(string(raw), token), "the server doesn't have the token")
		if path == "/share-links" {
			// What the browser needs to show the note's title
			require.Equal(t, b64([]byte("t")), link["title_encrypted"])
			require.Equal(t, b64(testEncryptedKey), link["note_key_encrypted"])
			require.Equal(t, float64(1), link["note_key_epoch"])
		} else {
			require.Equal(t, b64(make([]byte, ownerLinkSize)), link["owner_link_encrypted"])
			require.Equal(t, b64(testProof), link["access_proof"])
		}
	}

	status, _ := s.call("GET", "/notes/invalid/share-links", nil)
	require.Equal(t, 400, status)
	_, _, s.userID = versionsTestNote(t)
	status, _ = s.call("GET", s.notePath()+"/share-links", nil)
	require.Equal(t, 404, status)
	_, body := s.call("GET", "/share-links", nil)
	require.Empty(t, body["share_links"])
}

func TestRevokeShareLinkGivesTheNoteANewKey(t *testing.T) {
	s := newShareLinksTest(t)
	ctx := context.Background()
	require.NoError(t, snapshotNoteVersion(ctx, s.pool, s.noteID, s.userID, 1, []byte("t"), []byte("c"), []byte("h"), true))
	revoked, revokedToken := s.create(nil)
	kept, keptToken := s.create(nil)
	keptKey := bytes.Repeat([]byte{5}, encryptedKeySize)
	newProof := bytes.Repeat([]byte{6}, encryptedKeySize)
	rewrapped := fiber.Map{"id": kept, "key_encrypted": b64(keptKey), "access_proof": b64(newProof)}
	revokePath := "/share-links/" + revoked + "/revoke"

	// Refused rotations revoke nothing
	for name, body := range map[string]fiber.Map{
		"older note":           rotation(99, rewrapped),
		"link left out":        rotation(1),
		"the revoked link too": rotation(1, rewrapped, fiber.Map{"id": revoked, "key_encrypted": b64(keptKey), "access_proof": b64(newProof)}),
		"another note's link":  rotation(1, fiber.Map{"id": uuid.NewString(), "key_encrypted": b64(keptKey), "access_proof": b64(newProof)}),
	} {
		status, out := s.call("POST", revokePath, body)
		require.Equal(t, 409, status, name)
		require.Equal(t, "NOTE_CHANGED", out["code"], name)
	}
	status, _ := s.call("POST", revokePath, rotation(1, fiber.Map{"id": kept, "key_encrypted": b64(keptKey)}))
	require.Equal(t, 400, status, "no proof for the link that stays")
	status, _ = s.call("GET", "/share/"+revokedToken, nil)
	require.Equal(t, 200, status)

	status, body := s.call("POST", revokePath, rotation(1, rewrapped))
	require.Equal(t, 200, status, body)

	status, _ = s.call("GET", "/share/"+revokedToken, nil)
	require.Equal(t, 403, status)
	status, body = s.call("GET", "/share/"+keptToken, nil)
	require.Equal(t, 200, status)
	require.Equal(t, b64(keptKey), body["key_encrypted"])
	require.Equal(t, b64([]byte("c-new")), body["content_encrypted"])

	_, body = s.call("GET", s.notePath()+"/share-links", nil)
	for _, item := range body["share_links"].([]any) {
		link := item.(map[string]any)
		if link["id"] == kept {
			require.Equal(t, b64(newProof), link["access_proof"], "for the new note key")
		} else {
			require.Nil(t, link["access_proof"], "revoked")
		}
	}

	_, note := s.call("GET", s.notePath(), nil)
	require.Equal(t, float64(2), note["key_epoch"])
	require.Equal(t, b64(bytes.Repeat([]byte{8}, encryptedKeySize)), note["key_encrypted"])

	// The old version still comes with the key that encrypted it
	var oldKey []byte
	require.NoError(t, s.pool.QueryRow(ctx, `
		SELECT k.key_encrypted FROM note_versions v
		JOIN note_keys k ON k.note_id = v.note_id AND k.key_epoch = v.key_epoch
		WHERE v.note_id = $1`, s.noteID).Scan(&oldKey))
	require.Equal(t, testEncryptedKey, oldKey)

	// A save with the old key is refused, one with the new key works
	save := fiber.Map{"title_encrypted": b64([]byte("t3")), "content_encrypted": b64([]byte("c3")), "key_epoch": 1, "version": 2}
	status, body = s.call("PUT", s.notePath(), save)
	require.Equal(t, 409, status)
	require.Equal(t, "KEY_CHANGED", body["code"])
	save["key_epoch"] = 2
	status, _ = s.call("PUT", s.notePath(), save)
	require.Equal(t, 200, status)

	// Nothing that could open the link is kept
	var left int
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM share_links
		WHERE id = $1 AND (key_encrypted IS NOT NULL OR owner_link_encrypted IS NOT NULL OR access_proof IS NOT NULL)`, revoked).Scan(&left))
	require.Zero(t, left)
}

func TestRevokeShareLinkWithoutANewKey(t *testing.T) {
	s := newShareLinksTest(t)
	id, token := s.create(nil)
	owner := s.userID

	_, _, s.userID = versionsTestNote(t)
	status, _ := s.call("POST", "/share-links/"+id+"/revoke", nil)
	require.Equal(t, 404, status, "another user's link")
	s.userID = owner

	status, _ = s.call("POST", "/share-links/"+token+"/revoke", nil)
	require.Equal(t, 400, status, "links are addressed by ID, not token")
	status, _ = s.call("POST", "/share-links/"+id+"/revoke", nil)
	require.Equal(t, 200, status)
	status, _ = s.call("GET", "/share/"+token, nil)
	require.Equal(t, 403, status)
	_, note := s.call("GET", s.notePath(), nil)
	require.Equal(t, float64(1), note["key_epoch"])

	status, _ = s.call("PUT", "/share-links/"+id, fiber.Map{"expires_in": "1h"})
	require.Equal(t, 404, status, "a revoked link can't be extended")
}

func TestUpdateShareLinkExpiry(t *testing.T) {
	s := newShareLinksTest(t)
	id, token := s.create(fiber.Map{"expires_in": "1h"})
	_, err := s.pool.Exec(context.Background(),
		`UPDATE share_links SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1`, id)
	require.NoError(t, err)

	status, _ := s.call("PUT", "/share-links/"+id, fiber.Map{"expires_in": "2y"})
	require.Equal(t, 400, status)
	status, _ = s.call("PUT", "/share-links/"+id, fiber.Map{"expires_in": "7d"})
	require.Equal(t, 200, status)
	status, _ = s.call("GET", "/share/"+token, nil)
	require.Equal(t, 200, status)
}

func TestParseDuration(t *testing.T) {
	cases := map[string]time.Duration{
		"1h":  time.Hour,
		"24h": 24 * time.Hour,
		"1d":  24 * time.Hour,
		"7d":  7 * 24 * time.Hour,
		"30d": 30 * 24 * time.Hour,
	}
	for input, expected := range cases {
		dur, err := parseDuration(input)
		require.NoError(t, err, input)
		require.Equal(t, expected, dur, input)
	}
	_, err := parseDuration("invalid")
	require.Error(t, err)
}
