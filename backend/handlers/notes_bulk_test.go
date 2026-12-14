package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"leaflock/crypto"
)

func TestParseBulkIDs(t *testing.T) {
	a, b := uuid.NewString(), uuid.NewString()

	ids, err := parseBulkIDs([]string{a, b, a}, 10)
	require.NoError(t, err)
	require.Equal(t, []string{a, b}, ids)

	_, err = parseBulkIDs([]string{a, "nope"}, 10)
	require.Error(t, err)

	_, err = parseBulkIDs([]string{a, b}, 1)
	require.Error(t, err)
}

type bulkFixture struct {
	pool      *pgxpool.Pool
	userID    uuid.UUID
	notes     []uuid.UUID
	otherNote uuid.UUID
	tags      []uuid.UUID
	otherTag  uuid.UUID
	folder    uuid.UUID
}

// newBulkFixture gives a user three notes, two tags and a folder, plus
// another user with one note and one tag.
func newBulkFixture(t *testing.T) bulkFixture {
	t.Helper()
	pool, firstNote, userID := versionsTestNote(t)
	_, otherNote, otherUser := versionsTestNote(t)
	ctx := context.Background()

	f := bulkFixture{pool: pool, userID: userID, notes: []uuid.UUID{firstNote}, otherNote: otherNote}
	for i := 0; i < 2; i++ {
		var id uuid.UUID
		require.NoError(t, pool.QueryRow(ctx, `
			INSERT INTO notes (workspace_id, title_encrypted, content_encrypted, content_hash, created_by)
			SELECT workspace_id, 't', 'c', 'h', created_by FROM notes WHERE id = $1 RETURNING id`,
			firstNote).Scan(&id))
		f.notes = append(f.notes, id)
	}
	for i := 0; i < 2; i++ {
		var id uuid.UUID
		require.NoError(t, pool.QueryRow(ctx, `
			INSERT INTO tags (user_id, name_encrypted) VALUES ($1, $2) RETURNING id`,
			userID, []byte(uuid.NewString())).Scan(&id))
		f.tags = append(f.tags, id)
	}
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO tags (user_id, name_encrypted) VALUES ($1, 'x') RETURNING id`,
		otherUser).Scan(&f.otherTag))
	require.NoError(t, pool.QueryRow(ctx, `
		INSERT INTO folders (user_id, name_encrypted) VALUES ($1, 'f') RETURNING id`,
		userID).Scan(&f.folder))
	return f
}

func bulkPost(t *testing.T, userID uuid.UUID, path string, h fiber.Handler, body any) (int, map[string]any) {
	t.Helper()
	app := fiber.New()
	app.Post(path, func(c *fiber.Ctx) error {
		c.Locals("user_id", userID)
		return h(c)
	})
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req)
	require.NoError(t, err)
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func ids(u ...uuid.UUID) []string {
	out := make([]string, len(u))
	for i, id := range u {
		out[i] = id.String()
	}
	return out
}

func (f bulkFixture) folderOf(t *testing.T, note uuid.UUID) *uuid.UUID {
	t.Helper()
	var folder *uuid.UUID
	require.NoError(t, f.pool.QueryRow(context.Background(),
		`SELECT folder_id FROM notes WHERE id = $1`, note).Scan(&folder))
	return folder
}

func (f bulkFixture) tagCount(t *testing.T, note uuid.UUID) int {
	t.Helper()
	var n int
	require.NoError(t, f.pool.QueryRow(context.Background(),
		`SELECT COUNT(*) FROM note_tags WHERE note_id = $1`, note).Scan(&n))
	return n
}

func TestBulkMoveNotesToFolder(t *testing.T) {
	f := newBulkFixture(t)
	h := NewFoldersHandler(f.pool, crypto.NewCryptoService(make([]byte, 32)))
	path := "/notes/bulk/folder"

	// The other user's note is ignored, not moved.
	status, body := bulkPost(t, f.userID, path, h.BulkMoveNotesToFolder, map[string]any{
		"note_ids":  ids(f.notes[0], f.notes[1], f.otherNote),
		"folder_id": f.folder.String(),
	})
	require.Equal(t, 200, status)
	require.EqualValues(t, 2, body["updated"])
	require.Equal(t, f.folder, *f.folderOf(t, f.notes[0]))
	require.Equal(t, f.folder, *f.folderOf(t, f.notes[1]))
	require.Nil(t, f.folderOf(t, f.notes[2]))
	require.Nil(t, f.folderOf(t, f.otherNote))

	// A null folder takes notes out of any folder.
	status, _ = bulkPost(t, f.userID, path, h.BulkMoveNotesToFolder, map[string]any{
		"note_ids": ids(f.notes[0]), "folder_id": nil,
	})
	require.Equal(t, 200, status)
	require.Nil(t, f.folderOf(t, f.notes[0]))

	// Someone else's folder, bad ids and empty lists are refused.
	var foreignFolder uuid.UUID
	require.NoError(t, f.pool.QueryRow(context.Background(), `
		INSERT INTO folders (user_id, name_encrypted)
		SELECT owner_id, 'f' FROM workspaces w JOIN notes n ON n.workspace_id = w.id WHERE n.id = $1
		RETURNING id`, f.otherNote).Scan(&foreignFolder))
	status, _ = bulkPost(t, f.userID, path, h.BulkMoveNotesToFolder, map[string]any{
		"note_ids": ids(f.notes[0]), "folder_id": foreignFolder.String(),
	})
	require.Equal(t, 404, status)
	status, _ = bulkPost(t, f.userID, path, h.BulkMoveNotesToFolder, map[string]any{
		"note_ids": []string{"nope"},
	})
	require.Equal(t, 400, status)
	status, _ = bulkPost(t, f.userID, path, h.BulkMoveNotesToFolder, map[string]any{
		"note_ids": []string{},
	})
	require.Equal(t, 400, status)
}

func TestBulkUpdateNoteTags(t *testing.T) {
	f := newBulkFixture(t)
	h := NewTagsHandler(f.pool, crypto.NewCryptoService(make([]byte, 32)))
	path := "/notes/bulk/tags"

	status, body := bulkPost(t, f.userID, path, h.BulkUpdateNoteTags, map[string]any{
		"note_ids":    ids(f.notes[0], f.notes[1], f.otherNote),
		"add_tag_ids": ids(f.tags...),
	})
	require.Equal(t, 200, status)
	require.EqualValues(t, 2, body["updated"])
	require.Equal(t, 2, f.tagCount(t, f.notes[0]))
	require.Equal(t, 2, f.tagCount(t, f.notes[1]))
	require.Equal(t, 0, f.tagCount(t, f.notes[2]))
	require.Equal(t, 0, f.tagCount(t, f.otherNote))

	// Adding again is a no-op; removing one tag leaves the other.
	status, _ = bulkPost(t, f.userID, path, h.BulkUpdateNoteTags, map[string]any{
		"note_ids":       ids(f.notes[0], f.notes[1]),
		"add_tag_ids":    ids(f.tags[1]),
		"remove_tag_ids": ids(f.tags[0]),
	})
	require.Equal(t, 200, status)
	require.Equal(t, 1, f.tagCount(t, f.notes[0]))
	require.Equal(t, 1, f.tagCount(t, f.notes[1]))

	// A tag the user doesn't own fails the whole request.
	status, _ = bulkPost(t, f.userID, path, h.BulkUpdateNoteTags, map[string]any{
		"note_ids":    ids(f.notes[2]),
		"add_tag_ids": ids(f.tags[0], f.otherTag),
	})
	require.Equal(t, 404, status)
	require.Equal(t, 0, f.tagCount(t, f.notes[2]))

	status, _ = bulkPost(t, f.userID, path, h.BulkUpdateNoteTags, map[string]any{
		"note_ids": ids(f.notes[0]),
	})
	require.Equal(t, 400, status)
}

func TestAssignTagToNoteRequiresOwnedNote(t *testing.T) {
	f := newBulkFixture(t)
	h := NewTagsHandler(f.pool, crypto.NewCryptoService(make([]byte, 32)))
	app := fiber.New()
	app.Post("/notes/:id/tags", func(c *fiber.Ctx) error {
		c.Locals("user_id", f.userID)
		return h.AssignTagToNote(c)
	})
	post := func(note uuid.UUID) int {
		body, _ := json.Marshal(map[string]string{"tag_id": f.tags[0].String()})
		req := httptest.NewRequest("POST", "/notes/"+note.String()+"/tags", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req)
		require.NoError(t, err)
		return resp.StatusCode
	}

	require.Equal(t, 404, post(f.otherNote))
	require.Equal(t, 0, f.tagCount(t, f.otherNote))
	require.Equal(t, 200, post(f.notes[0]))
	require.Equal(t, 1, f.tagCount(t, f.notes[0]))
}

func TestGetNotesIncludesFolderAndTags(t *testing.T) {
	f := newBulkFixture(t)
	cs := crypto.NewCryptoService(make([]byte, 32))
	ctx := context.Background()

	// Tag names are encrypted with the server key; give one tag a real name
	nameEnc, err := cs.Encrypt([]byte("work"))
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE tags SET name_encrypted = $1 WHERE id = $2`, nameEnc, f.tags[0])
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `INSERT INTO note_tags (note_id, tag_id) VALUES ($1, $2), ($1, $3)`,
		f.notes[0], f.tags[0], f.tags[1]) // tags[1] can't be decrypted: left out
	require.NoError(t, err)
	_, err = f.pool.Exec(ctx, `UPDATE notes SET folder_id = $1 WHERE id = $2`, f.folder, f.notes[0])
	require.NoError(t, err)

	h := NewNotesHandler(f.pool, cs)
	app := fiber.New()
	app.Get("/notes", func(c *fiber.Ctx) error {
		c.Locals("user_id", f.userID)
		return h.GetNotes(c)
	})
	resp, err := app.Test(httptest.NewRequest("GET", "/notes", nil))
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)

	var body struct {
		Notes []struct {
			ID       string   `json:"id"`
			FolderID *string  `json:"folder_id"`
			Tags     []string `json:"tags"`
		} `json:"notes"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.Len(t, body.Notes, 3)
	for _, n := range body.Notes {
		if n.ID == f.notes[0].String() {
			require.Equal(t, f.folder.String(), *n.FolderID)
			require.Equal(t, []string{"work"}, n.Tags)
		} else {
			require.Nil(t, n.FolderID)
			require.Equal(t, []string{}, n.Tags)
		}
	}
}
