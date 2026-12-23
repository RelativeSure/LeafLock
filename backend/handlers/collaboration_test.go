package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"leaflock/crypto"
)

// collabTest runs the note and collaboration routes against the test database.
type collabTest struct {
	t             *testing.T
	pool          *pgxpool.Pool
	app           *fiber.App
	as            uuid.UUID // who is signed in
	owner, friend uuid.UUID
	noteID        uuid.UUID
}

func testPublicKey(b byte) []byte { return bytes.Repeat([]byte{b}, publicKeySize) }

func newCollabTest(t *testing.T) *collabTest {
	pool, noteID, owner := versionsTestNote(t)
	_, _, friend := versionsTestNote(t)
	ctx := context.Background()
	_, err := pool.Exec(ctx, `INSERT INTO note_keys (note_id, user_id, key_encrypted)
		VALUES ($1, $2, $3)`, noteID, owner, testEncryptedKey)
	require.NoError(t, err)

	s := &collabTest{t: t, pool: pool, app: fiber.New(), as: owner, owner: owner, friend: friend, noteID: noteID}
	s.setPublicKey(owner, testPublicKey(1))
	s.setPublicKey(friend, testPublicKey(2))

	collab := NewCollaborationHandler(pool, nil)
	notes := NewNotesHandler(pool, crypto.NewCryptoService(make([]byte, 32)))
	s.app.Use(func(c *fiber.Ctx) error {
		c.Locals("user_id", s.as)
		return c.Next()
	})
	s.app.Get("/collaborations", collab.GetSharedNotes)
	s.app.Post("/notes/:id/share/recipient", collab.FindRecipient)
	s.app.Post("/notes/:id/share", collab.ShareNote)
	s.app.Get("/notes/:id/collaborators", collab.GetCollaborators)
	s.app.Put("/notes/:id/collaborators/:userId", collab.UpdateCollaborator)
	s.app.Post("/notes/:id/collaborators/:userId/remove", collab.RemoveCollaborator)
	s.app.Delete("/notes/:id/lost-access/:userId", collab.DismissLostAccess)
	s.app.Get("/notes", notes.GetNotes)
	s.app.Get("/notes/lost-access", collab.GetLostAccess)
	s.app.Get("/notes/:id", notes.GetNote)
	s.app.Put("/notes/:id", notes.UpdateNote)
	s.app.Delete("/notes/:id", notes.DeleteNote)
	s.app.Get("/notes/:id/versions", notes.GetNoteVersions)
	s.app.Get("/notes/:id/versions/:version", notes.GetNoteVersion)
	return s
}

func (s *collabTest) setPublicKey(user uuid.UUID, key []byte) {
	_, err := s.pool.Exec(context.Background(), `UPDATE users SET public_key = $2 WHERE id = $1`, user, key)
	require.NoError(s.t, err)
}

func (s *collabTest) email(user uuid.UUID) (email string) {
	require.NoError(s.t, s.pool.QueryRow(context.Background(),
		`SELECT email_plaintext FROM users WHERE id = $1`, user).Scan(&email))
	return email
}

// call sends a request as the given user to a path below the note.
func (s *collabTest) call(as uuid.UUID, method, path string, body any) (int, map[string]any) {
	s.t.Helper()
	s.as = as
	if !strings.HasPrefix(path, "/collaborations") {
		path = "/notes/" + s.noteID.String() + path
	}
	payload, err := json.Marshal(body)
	require.NoError(s.t, err)
	req := httptest.NewRequest(method, path, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.app.Test(req, -1)
	require.NoError(s.t, err)
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

var (
	friendsKey     = bytes.Repeat([]byte{5}, personKeySize)
	testContactKey = bytes.Repeat([]byte{7}, encryptedKeySize)
	testProof      = bytes.Repeat([]byte{9}, encryptedKeySize)
)

func (s *collabTest) shareBody(permission string, extra fiber.Map) fiber.Map {
	body := fiber.Map{
		"user_email": s.email(s.friend), "permission": permission, "key_epoch": 1,
		"key_encrypted": b64(friendsKey), "recipient_public_key": b64(testPublicKey(2)),
		"sender_public_key": b64(testPublicKey(1)), "contact_key_encrypted": b64(testContactKey),
		"access_proof": b64(testProof),
	}
	for k, v := range extra {
		body[k] = v
	}
	return body
}

func (s *collabTest) share(permission string) {
	s.t.Helper()
	status, body := s.call(s.owner, "POST", "/share", s.shareBody(permission, nil))
	require.Equal(s.t, 201, status, body)
}

func save(epoch, version int) fiber.Map {
	return fiber.Map{
		"title_encrypted": b64([]byte("t2")), "content_encrypted": b64([]byte("c2")),
		"key_epoch": epoch, "version": version,
	}
}

func TestFindRecipient(t *testing.T) {
	s := newCollabTest(t)
	find := func(as uuid.UUID, email string) (int, map[string]any) {
		return s.call(as, "POST", "/share/recipient", fiber.Map{"user_email": email})
	}

	status, body := find(s.owner, " "+strings.ToUpper(s.email(s.friend)))
	require.Equal(t, 200, status)
	require.Equal(t, b64(testPublicKey(2)), body["public_key"])
	require.Equal(t, s.friend.String(), body["user_id"])

	status, body = find(s.owner, "nobody@example.invalid")
	require.Equal(t, 404, status)
	require.Equal(t, "USER_NOT_FOUND", body["code"])
	status, _ = find(s.owner, s.email(s.owner))
	require.Equal(t, 400, status, "oneself")
	status, _ = find(s.friend, s.email(s.owner))
	require.Equal(t, 404, status, "someone else's note")

	s.setPublicKey(s.friend, nil)
	status, body = find(s.owner, s.email(s.friend))
	require.Equal(t, 409, status)
	require.Equal(t, "NO_KEYS", body["code"])
}

func TestShareNoteValidation(t *testing.T) {
	s := newCollabTest(t)
	for name, tc := range map[string]struct {
		extra fiber.Map
		want  int
	}{
		"permission":               {fiber.Map{"permission": "admin"}, 400},
		"raw key":                  {fiber.Map{"key_encrypted": b64(make([]byte, 32))}, 400},
		"no recipient key":         {fiber.Map{"recipient_public_key": ""}, 400},
		"unknown person":           {fiber.Map{"user_email": "nobody@example.invalid"}, 404},
		"old note key":             {fiber.Map{"key_epoch": 2}, 409},
		"person's key has changed": {fiber.Map{"recipient_public_key": b64(testPublicKey(9))}, 409},
		"no sender key":            {fiber.Map{"sender_public_key": ""}, 400},
		"own key has changed":      {fiber.Map{"sender_public_key": b64(testPublicKey(9))}, 409},
		"key without its note":     {fiber.Map{"key_encrypted": b64(testEncryptedKey)}, 400},
		"no remembered key":        {fiber.Map{"contact_key_encrypted": ""}, 400},
		"no proof":                 {fiber.Map{"access_proof": ""}, 400},
		"with oneself":             {fiber.Map{"user_email": s.email(s.owner)}, 400},
	} {
		status, body := s.call(s.owner, "POST", "/share", s.shareBody("read", tc.extra))
		require.Equal(t, tc.want, status, "%s: %v", name, body)
	}
	status, _ := s.call(s.friend, "POST", "/share", s.shareBody("read", nil))
	require.Equal(t, 404, status, "only the owner can share")

	status, _ = s.call(s.friend, "GET", "", nil)
	require.Equal(t, 404, status, "none of these gave access")

	s.share("read")
	status, body := s.call(s.owner, "POST", "/share", s.shareBody("write", nil))
	require.Equal(t, 409, status)
	require.Equal(t, "ALREADY_SHARED", body["code"])
}

func TestReadCollaborator(t *testing.T) {
	s := newCollabTest(t)
	s.share("read")

	_, list := s.call(s.friend, "GET", "/collaborations", nil)
	notes := list["notes"].([]any)
	require.Len(t, notes, 1)
	status, single := s.call(s.friend, "GET", "", nil)
	require.Equal(t, 200, status)
	for _, note := range []map[string]any{notes[0].(map[string]any), single} {
		require.Equal(t, b64([]byte("c")), note["content_encrypted"])
		require.Equal(t, b64(friendsKey), note["key_encrypted"])
		require.Equal(t, b64(testPublicKey(1)), note["sender_public_key"])
		require.Equal(t, "read", note["permission"])
		require.Equal(t, float64(1), note["version"])
	}
	require.Equal(t, s.email(s.owner), notes[0].(map[string]any)["owner_email"])

	// Everything but reading is refused
	status, body := s.call(s.friend, "PUT", "", save(1, 1))
	require.Equal(t, 403, status)
	require.Equal(t, "READ_ONLY", body["code"])
	for _, tc := range [][2]string{{"DELETE", ""}, {"GET", "/collaborators"}, {"GET", "/versions/1"}} {
		status, _ = s.call(s.friend, tc[0], tc[1], nil)
		require.Equal(t, 404, status, tc)
	}

	// The owner still gets their own key, and sees that the note is shared
	_, note := s.call(s.owner, "GET", "", nil)
	require.Equal(t, b64(testEncryptedKey), note["key_encrypted"])
	require.Nil(t, note["sender_public_key"])
	require.Equal(t, "owner", note["permission"])

	// In the trash it is gone for the collaborator
	status, _ = s.call(s.owner, "DELETE", "", nil)
	require.Equal(t, 200, status)
	status, _ = s.call(s.friend, "GET", "", nil)
	require.Equal(t, 404, status)
	_, list = s.call(s.friend, "GET", "/collaborations", nil)
	require.Empty(t, list["notes"])
}

func TestWriteCollaboratorAndConflicts(t *testing.T) {
	s := newCollabTest(t)
	s.share("read")
	path := "/collaborators/" + s.friend.String()
	status, _ := s.call(s.friend, "PUT", path, fiber.Map{"permission": "write"})
	require.Equal(t, 404, status, "a collaborator can't raise their own permission")
	status, _ = s.call(s.owner, "PUT", path, fiber.Map{"permission": "admin"})
	require.Equal(t, 400, status)
	status, _ = s.call(s.owner, "PUT", path, fiber.Map{"permission": "write"})
	require.Equal(t, 200, status)

	status, body := s.call(s.friend, "PUT", "", save(1, 1))
	require.Equal(t, 200, status, body)
	require.Equal(t, float64(2), body["note"].(map[string]any)["version"])

	// The owner still has version 1 open: their save must not overwrite this one
	status, body = s.call(s.owner, "PUT", "", save(1, 1))
	require.Equal(t, 409, status)
	require.Equal(t, "NOTE_CHANGED", body["code"])

	// Saving anyway keeps the replaced text, however new the last version is
	overwrite := save(1, 2)
	overwrite["keep_replaced"] = true
	status, _ = s.call(s.owner, "PUT", "", overwrite)
	require.Equal(t, 200, status)
	status, body = s.call(s.owner, "GET", "/versions/2", nil)
	require.Equal(t, 200, status)
	require.Equal(t, b64([]byte("c2")), body["content_encrypted"])
	require.Equal(t, s.email(s.owner), body["created_by"])
}

func TestRemoveCollaboratorGivesTheNoteANewKey(t *testing.T) {
	s := newCollabTest(t)
	ctx := context.Background()
	s.share("write")
	_, _, other := versionsTestNote(t)
	s.setPublicKey(other, testPublicKey(3))
	status, _ := s.call(s.owner, "POST", "/share", s.shareBody("read", fiber.Map{
		"user_email": s.email(other), "recipient_public_key": b64(testPublicKey(3)),
	}))
	require.Equal(t, 201, status)

	othersKey := bytes.Repeat([]byte{6}, personKeySize)
	with := func(people ...uuid.UUID) fiber.Map {
		body := rotation(1)
		keys := []fiber.Map{}
		for _, id := range people {
			keys = append(keys, fiber.Map{"user_id": id, "key_encrypted": b64(othersKey), "access_proof": b64(testProof)})
		}
		body["rotation"].(fiber.Map)["collaborators"] = keys
		body["rotation"].(fiber.Map)["sender_public_key"] = b64(testPublicKey(1))
		return body
	}
	remove := "/collaborators/" + s.friend.String() + "/remove"

	for name, body := range map[string]fiber.Map{
		"someone left out":       with(),
		"the removed person too": with(other, s.friend),
		"a stranger":             with(uuid.New()),
	} {
		status, out := s.call(s.owner, "POST", remove, body)
		require.Equal(t, 409, status, name)
		require.Equal(t, "NOTE_CHANGED", out["code"], name)
	}
	// A tab from before the owner's password reset has an old private key
	stale := with(other)
	stale["rotation"].(fiber.Map)["sender_public_key"] = b64(testPublicKey(9))
	status, _ = s.call(s.owner, "POST", remove, stale)
	require.Equal(t, 409, status)
	status, _ = s.call(other, "POST", remove, nil)
	require.Equal(t, 404, status, "a collaborator can't remove someone else")
	status, _ = s.call(s.friend, "GET", "", nil)
	require.Equal(t, 200, status, "nobody was removed")

	status, body := s.call(s.owner, "POST", remove, with(other))
	require.Equal(t, 200, status, body)
	status, _ = s.call(s.friend, "GET", "", nil)
	require.Equal(t, 404, status)
	status, _ = s.call(s.friend, "PUT", "", save(2, 2))
	require.Equal(t, 404, status)
	var keysLeft int
	require.NoError(t, s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM note_keys
		WHERE note_id = $1 AND user_id = $2`, s.noteID, s.friend).Scan(&keysLeft))
	require.Zero(t, keysLeft)

	_, note := s.call(other, "GET", "", nil)
	require.Equal(t, float64(2), note["key_epoch"])
	require.Equal(t, b64(othersKey), note["key_encrypted"])
	require.Equal(t, b64([]byte("c-new")), note["content_encrypted"])

	// The person can be added again, with the new key
	status, _ = s.call(s.owner, "POST", "/share", s.shareBody("read", fiber.Map{"key_epoch": 2}))
	require.Equal(t, 201, status)
}

// The owner's browser compares the key it used before with the one it gets now (#1001).
func TestOwnerRemembersPublicKeys(t *testing.T) {
	s := newCollabTest(t)
	_, _, other := versionsTestNote(t)
	s.setPublicKey(other, testPublicKey(3))
	remembered := func(as uuid.UUID, email string) any {
		status, body := s.call(as, "POST", "/share/recipient", fiber.Map{"user_email": email})
		require.Equal(t, 200, status, body)
		return body["contact_key_encrypted"]
	}
	require.Nil(t, remembered(s.owner, s.email(s.friend)), "the first time")

	// A refused share remembers nothing
	status, _ := s.call(s.owner, "POST", "/share", s.shareBody("read", fiber.Map{"key_epoch": 2}))
	require.Equal(t, 409, status)
	require.Nil(t, remembered(s.owner, s.email(s.friend)))

	s.share("read")
	require.Equal(t, b64(testContactKey), remembered(s.owner, s.email(s.friend)))
	require.Nil(t, remembered(s.owner, s.email(other)))
	status, _ = s.call(s.owner, "POST", "/share", s.shareBody("read", fiber.Map{
		"user_email": s.email(other), "recipient_public_key": b64(testPublicKey(3)),
	}))
	require.Equal(t, 201, status)

	// Removing the other person with a key the owner accepted for the friend
	accepted, newProof := bytes.Repeat([]byte{8}, encryptedKeySize), bytes.Repeat([]byte{10}, encryptedKeySize)
	_, body := s.call(s.owner, "GET", "/collaborators", nil)
	for _, person := range body["collaborators"].([]any) {
		require.Equal(t, b64(testProof), person.(map[string]any)["access_proof"])
	}
	remove := func(contactKey string) (int, map[string]any) {
		body := rotation(1)
		body["rotation"].(fiber.Map)["sender_public_key"] = b64(testPublicKey(1))
		body["rotation"].(fiber.Map)["collaborators"] = []fiber.Map{{
			"user_id": s.friend, "key_encrypted": b64(friendsKey), "contact_key_encrypted": contactKey,
			"access_proof": b64(newProof),
		}}
		return s.call(s.owner, "POST", "/collaborators/"+other.String()+"/remove", body)
	}
	status, _ = remove(b64([]byte("short")))
	require.Equal(t, 400, status)
	status, body = remove(b64(accepted))
	require.Equal(t, 200, status, body)
	_, body = s.call(s.owner, "GET", "/collaborators", nil)
	people := body["collaborators"].([]any)
	require.Len(t, people, 1)
	require.Equal(t, b64(accepted), people[0].(map[string]any)["contact_key_encrypted"])
	require.Equal(t, b64(newProof), people[0].(map[string]any)["access_proof"], "for the new note key")

	// It stays after the friend loses access
	status, _ = s.call(s.owner, "POST", "/collaborators/"+s.friend.String()+"/remove", nil)
	require.Equal(t, 200, status)
	require.Equal(t, b64(accepted), remembered(s.owner, s.email(s.friend)))
}

// A password reset moves the person from collaborations to lost_access
// (auth.CompletePasswordReset); the rows are made by hand here (#1001).
func TestOwnerSeesWhoLostAccess(t *testing.T) {
	s := newCollabTest(t)
	path := "/lost-access/" + s.friend.String()
	lose := func() {
		_, err := s.pool.Exec(context.Background(),
			`INSERT INTO lost_access (note_id, user_id, permission) VALUES ($1, $2, 'write')`, s.noteID, s.friend)
		require.NoError(t, err)
	}
	lost := func() []any {
		status, body := s.call(s.owner, "GET", "/collaborators", nil)
		require.Equal(t, 200, status)
		require.Empty(t, body["collaborators"])
		return body["lost_access"].([]any)
	}
	listed := func(as uuid.UUID) (ids []uuid.UUID) {
		s.as = as
		resp, err := s.app.Test(httptest.NewRequest("GET", "/notes/lost-access", nil), -1)
		require.NoError(t, err)
		require.Equal(t, 200, resp.StatusCode)
		var out struct {
			NoteIDs []uuid.UUID `json:"note_ids"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		return out.NoteIDs
	}
	flagged := func() any {
		s.as = s.owner
		resp, err := s.app.Test(httptest.NewRequest("GET", "/notes", nil), -1)
		require.NoError(t, err)
		var out struct{ Notes []map[string]any }
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		require.Len(t, out.Notes, 1)
		return out.Notes[0]["has_lost_access"]
	}
	require.Empty(t, lost())
	require.Equal(t, false, flagged())
	require.Empty(t, listed(s.owner))

	lose()
	require.Equal(t, []uuid.UUID{s.noteID}, listed(s.owner))
	require.Empty(t, listed(s.friend), "only for the owner")
	require.Equal(t, []any{map[string]any{
		"user_id": s.friend.String(), "user_email": s.email(s.friend), "permission": "write",
	}}, lost())
	require.Equal(t, true, flagged())
	status, _ := s.call(s.friend, "GET", "", nil)
	require.Equal(t, 404, status, "the row gives no access")
	status, _ = s.call(s.friend, "DELETE", path, nil)
	require.Equal(t, 404, status, "only the owner dismisses it")

	status, _ = s.call(s.owner, "DELETE", path, nil)
	require.Equal(t, 200, status)
	require.Empty(t, lost())

	lose()
	s.share("write")
	_, body := s.call(s.owner, "GET", "/collaborators", nil)
	require.Len(t, body["collaborators"], 1)
	require.Empty(t, body["lost_access"])
	require.Equal(t, false, flagged())
}

func TestCollaboratorCanLeave(t *testing.T) {
	s := newCollabTest(t)
	s.share("write")
	leave := "/collaborators/" + s.friend.String() + "/remove"
	status, _ := s.call(s.friend, "POST", leave, rotation(1))
	require.Equal(t, 400, status, "only the owner changes the key")
	status, _ = s.call(s.friend, "POST", leave, nil)
	require.Equal(t, 200, status)
	status, _ = s.call(s.friend, "GET", "", nil)
	require.Equal(t, 404, status)
	status, _ = s.call(s.friend, "POST", leave, nil)
	require.Equal(t, 404, status)
	_, note := s.call(s.owner, "GET", "", nil)
	require.Equal(t, float64(1), note["key_epoch"])
}

// Versions point at whoever saved them. That must not keep a collaborator from
// deleting their account, or hide the version from the owner afterwards.
func TestDeletingACollaboratorKeepsTheOwnersHistory(t *testing.T) {
	s := newCollabTest(t)
	ctx := context.Background()
	s.share("write")
	status, _ := s.call(s.friend, "PUT", "", save(1, 1))
	require.Equal(t, 200, status)

	_, err := s.pool.Exec(ctx, `DELETE FROM workspaces WHERE owner_id = $1`, s.friend)
	require.NoError(t, err)
	_, err = s.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, s.friend)
	require.NoError(t, err)

	_, body := s.call(s.owner, "GET", "/versions", nil)
	require.Len(t, body["versions"], 1)
	status, body = s.call(s.owner, "GET", "/versions/1", nil)
	require.Equal(t, 200, status)
	require.Equal(t, "", body["created_by"])
}

type stubShareNotificationService struct {
	enabled bool
	sent    bool
	last    struct {
		to         string
		sender     string
		permission string
	}
}

func (s *stubShareNotificationService) CheckUserEmailPreference(ctx context.Context, userID, preferenceType string) (bool, error) {
	return s.enabled, nil
}

func (s *stubShareNotificationService) SendNoteSharedNotification(ctx context.Context, recipientEmail, recipientName, senderName, permission string) error {
	s.sent = true
	s.last.to = recipientEmail
	s.last.sender = senderName
	s.last.permission = permission
	return nil
}

// The share email must not read or decrypt the note title: titles are
// encrypted in the browser, so the server key can't open them (#920). The mock
// has no expectation for a notes query, so one would fail the test.
func TestShareNotificationSendsNoTitle(t *testing.T) {
	mockDB := new(MockDB)
	handler := NewCollaborationHandler(mockDB, &stubShareNotificationService{enabled: true})

	userID := uuid.New()
	targetID := uuid.New()
	senderRow := new(MockRow)
	senderRow.On("Scan", mock.AnythingOfType("*string")).Run(func(args mock.Arguments) {
		*(args[0].(*string)) = "Sender"
	}).Return(nil).Once()
	recipientRow := new(MockRow)
	recipientRow.On("Scan", mock.AnythingOfType("*string")).Run(func(args mock.Arguments) {
		*(args[0].(*string)) = "Recipient"
	}).Return(nil).Once()

	mockDB.On("QueryRow",
		mock.Anything,
		mock.MatchedBy(func(query string) bool { return strings.Contains(query, "FROM users WHERE id = $1") }),
		userID,
	).Return(senderRow).Once()

	mockDB.On("QueryRow",
		mock.Anything,
		mock.MatchedBy(func(query string) bool { return strings.Contains(query, "FROM users WHERE id = $1") }),
		targetID,
	).Return(recipientRow).Once()

	req := ShareNoteRequest{
		UserEmail:  "target@example.com",
		Permission: "write",
	}

	handler.sendShareNotification(context.Background(), req, userID, targetID)

	stub := handler.notificationService.(*stubShareNotificationService)
	assert.True(t, stub.sent)
	assert.Equal(t, "target@example.com", stub.last.to)
	assert.Equal(t, "Sender", stub.last.sender)
	assert.Equal(t, "write", stub.last.permission)

	mockDB.AssertExpectations(t)
}
