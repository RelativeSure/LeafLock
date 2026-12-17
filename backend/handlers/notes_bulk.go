package handlers

import (
	"context"
	"errors"
	"leaflock/utils"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// maxBulkNotes caps how many notes one bulk request may touch.
const maxBulkNotes = 500

var errBulkIDs = errors.New("invalid ids")

// parseBulkIDs validates and de-duplicates UUID strings. It returns them in
// canonical form so they can be passed to Postgres as $n::uuid[].
func parseBulkIDs(raw []string, limit int) ([]string, error) {
	if limit > 0 && len(raw) > limit {
		return nil, errBulkIDs
	}
	seen := make(map[uuid.UUID]struct{}, len(raw))
	ids := make([]string, 0, len(raw))
	for _, s := range raw {
		id, err := uuid.Parse(s)
		if err != nil {
			return nil, errBulkIDs
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id.String())
	}
	return ids, nil
}

type bulkFolderRequest struct {
	NoteIDs  []string `json:"note_ids"`
	FolderID *string  `json:"folder_id"`
}

// BulkMoveNotesToFolder moves the user's notes into one folder, or out of
// any folder when folder_id is null or empty.
//
// @Summary Move notes to a folder
// @Description Puts up to 500 of the user's notes into folder_id, or out of any folder when folder_id is null or empty. Notes in the trash and IDs the user doesn't own are skipped. updated is the number of notes moved.
// @Tags Folders
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body bulkFolderRequest true "Note IDs and the target folder, or null"
// @Success 200 {object} object{updated=int} "Number of notes moved"
// @Failure 400 {object} map[string]string "Invalid body, 0 or over 500 note IDs, or invalid folder ID"
// @Failure 404 {object} map[string]string "Folder not found"
// @Failure 500 {object} map[string]string "Database error"
// @Router /notes/bulk/folder [post]
func (h *FoldersHandler) BulkMoveNotesToFolder(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	var req bulkFolderRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	noteIDs, err := parseBulkIDs(req.NoteIDs, maxBulkNotes)
	if err != nil || len(noteIDs) == 0 {
		return c.Status(400).JSON(fiber.Map{"error": "Give between 1 and 500 valid note IDs"})
	}

	ctx := context.Background()
	var folderID *uuid.UUID
	if req.FolderID != nil && *req.FolderID != "" {
		parsed, err := uuid.Parse(*req.FolderID)
		if err != nil {
			return c.Status(400).JSON(fiber.Map{"error": "Invalid folder ID"})
		}
		var exists bool
		if err := h.db.QueryRow(ctx, `SELECT true FROM folders WHERE id = $1 AND user_id = $2`,
			parsed, userID).Scan(&exists); err != nil {
			return c.Status(404).JSON(fiber.Map{"error": "Folder not found"})
		}
		folderID = &parsed
	}

	result, err := h.db.Exec(ctx, `
		UPDATE notes
		SET folder_id = $1, updated_at = NOW()
		FROM workspaces w
		WHERE notes.id = ANY($2::uuid[])
		  AND notes.workspace_id = w.id
		  AND w.owner_id = $3
		  AND notes.deleted_at IS NULL`,
		folderID, noteIDs, userID)
	if err != nil {
		utils.LogRequestError(c, "BulkMoveNotesToFolder: failed to move notes", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to move notes"})
	}

	return c.JSON(fiber.Map{"updated": result.RowsAffected()})
}

type bulkTagsRequest struct {
	NoteIDs      []string `json:"note_ids"`
	AddTagIDs    []string `json:"add_tag_ids"`
	RemoveTagIDs []string `json:"remove_tag_ids"`
}

// BulkUpdateNoteTags adds and removes tags on the user's notes in one
// transaction.
//
// @Summary Add and remove tags on notes
// @Description Adds add_tag_ids to and removes remove_tag_ids from up to 500 of the user's notes, in one transaction. Notes in the trash and IDs the user doesn't own are skipped. updated is the number of notes matched.
// @Tags Tags
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body bulkTagsRequest true "Note IDs and the tag IDs to add and remove"
// @Success 200 {object} object{updated=int} "Number of notes matched"
// @Failure 400 {object} map[string]string "Invalid body, 0 or over 500 note IDs, invalid tag ID, or no tags given"
// @Failure 404 {object} map[string]string "Tag not found"
// @Failure 500 {object} map[string]string "Database error"
// @Router /notes/bulk/tags [post]
func (h *TagsHandler) BulkUpdateNoteTags(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	var req bulkTagsRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	noteIDs, err := parseBulkIDs(req.NoteIDs, maxBulkNotes)
	if err != nil || len(noteIDs) == 0 {
		return c.Status(400).JSON(fiber.Map{"error": "Give between 1 and 500 valid note IDs"})
	}
	addIDs, errAdd := parseBulkIDs(req.AddTagIDs, 0)
	removeIDs, errRemove := parseBulkIDs(req.RemoveTagIDs, 0)
	if errAdd != nil || errRemove != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid tag ID"})
	}
	if len(addIDs)+len(removeIDs) == 0 {
		return c.Status(400).JSON(fiber.Map{"error": "No tags to add or remove"})
	}

	ctx := context.Background()
	allTags := append(append([]string{}, addIDs...), removeIDs...)
	var owned int
	if err := h.db.QueryRow(ctx, `
		SELECT COUNT(DISTINCT id) FROM tags WHERE id = ANY($1::uuid[]) AND user_id = $2`,
		allTags, userID).Scan(&owned); err != nil {
		utils.LogRequestError(c, "BulkUpdateNoteTags: failed to check tags", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to check tags"})
	}
	if distinct, _ := parseBulkIDs(allTags, 0); owned != len(distinct) {
		return c.Status(404).JSON(fiber.Map{"error": "Tag not found"})
	}

	tx, err := h.db.Begin(ctx)
	if err != nil {
		utils.LogRequestError(c, "BulkUpdateNoteTags: failed to update tags", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to update tags"})
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var matched int
	if err := tx.QueryRow(ctx, `
		SELECT COUNT(*) FROM notes n
		JOIN workspaces w ON n.workspace_id = w.id
		WHERE n.id = ANY($1::uuid[]) AND w.owner_id = $2 AND n.deleted_at IS NULL`,
		noteIDs, userID).Scan(&matched); err != nil {
		utils.LogRequestError(c, "BulkUpdateNoteTags: failed to update tags", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to update tags"})
	}

	if len(addIDs) > 0 {
		if _, err := tx.Exec(ctx, `
			INSERT INTO note_tags (note_id, tag_id)
			SELECT n.id, t.id
			FROM notes n
			JOIN workspaces w ON n.workspace_id = w.id
			CROSS JOIN tags t
			WHERE n.id = ANY($1::uuid[]) AND w.owner_id = $3 AND n.deleted_at IS NULL
			  AND t.id = ANY($2::uuid[]) AND t.user_id = $3
			ON CONFLICT (note_id, tag_id) DO NOTHING`,
			noteIDs, addIDs, userID); err != nil {
			utils.LogRequestError(c, "BulkUpdateNoteTags: failed to add tags", err)
			return c.Status(500).JSON(fiber.Map{"error": "Failed to add tags"})
		}
	}

	if len(removeIDs) > 0 {
		if _, err := tx.Exec(ctx, `
			DELETE FROM note_tags
			USING notes n, workspaces w
			WHERE note_tags.note_id = n.id
			  AND n.workspace_id = w.id
			  AND w.owner_id = $3
			  AND note_tags.note_id = ANY($1::uuid[])
			  AND note_tags.tag_id = ANY($2::uuid[])`,
			noteIDs, removeIDs, userID); err != nil {
			utils.LogRequestError(c, "BulkUpdateNoteTags: failed to remove tags", err)
			return c.Status(500).JSON(fiber.Map{"error": "Failed to remove tags"})
		}
	}

	if err := tx.Commit(ctx); err != nil {
		utils.LogRequestError(c, "BulkUpdateNoteTags: failed to update tags", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to update tags"})
	}

	return c.JSON(fiber.Map{"updated": matched})
}
