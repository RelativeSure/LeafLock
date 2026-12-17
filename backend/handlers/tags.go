package handlers

import (
	"context"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"leaflock/crypto"
	"leaflock/database"
	"leaflock/utils"
)

// TagsHandler manages tag operations for notes.
type TagsHandler struct {
	db     database.Database
	crypto *crypto.CryptoService
}

// NewTagsHandler builds a TagsHandler instance.
func NewTagsHandler(db database.Database, cryptoService *crypto.CryptoService) *TagsHandler {
	return &TagsHandler{db: db, crypto: cryptoService}
}

type createTagRequest struct {
	Name  string `json:"name" validate:"required"`
	Color string `json:"color,omitempty"`
}

type assignTagRequest struct {
	TagID string `json:"tag_id" validate:"required"`
}

// GetTags lists the user's tags.
//
// @Summary List tags
// @Description The user's tags. Names are decrypted on the server.
// @Tags Tags
// @Produce json
// @Security BearerAuth
// @Success 200 {object} object{tags=[]object{id=string,name=string,color=string,created_at=string,updated_at=string}} "The tags"
// @Failure 500 {object} map[string]string "Database error"
// @Router /tags [get]
func (h *TagsHandler) GetTags(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	ctx := context.Background()

	rows, err := h.db.Query(ctx, `
        SELECT id, name_encrypted, color, created_at, updated_at
        FROM tags
        WHERE user_id = $1
        ORDER BY name_encrypted ASC`,
		userID)
	if err != nil {
		utils.LogRequestError(c, "GetTags: failed to fetch tags", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch tags"})
	}
	defer rows.Close()

	tags := []fiber.Map{}
	for rows.Next() {
		var (
			id        uuid.UUID
			nameEnc   []byte
			color     string
			createdAt time.Time
			updatedAt time.Time
		)

		if err := rows.Scan(&id, &nameEnc, &color, &createdAt, &updatedAt); err != nil {
			continue
		}

		name, err := h.crypto.Decrypt(nameEnc)
		if err != nil {
			continue
		}

		tags = append(tags, fiber.Map{
			"id":         id,
			"name":       string(name),
			"color":      color,
			"created_at": createdAt,
			"updated_at": updatedAt,
		})
	}

	return c.JSON(fiber.Map{"tags": tags})
}

// CreateTag creates a tag. Names are unique per user, ignoring case.
//
// @Summary Create a tag
// @Description Creates a tag. Names are trimmed and must be unique per user, ignoring case. color defaults to #3b82f6.
// @Tags Tags
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body createTagRequest true "Tag name and color"
// @Success 201 {object} object{id=string,message=string} "The new tag's ID"
// @Failure 400 {object} map[string]string "Invalid body, empty name or invalid color"
// @Failure 409 {object} map[string]string "A tag with this name exists"
// @Failure 500 {object} map[string]string "Database error"
// @Router /tags [post]
func (h *TagsHandler) CreateTag(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	var req createTagRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	if req.Color != "" && !utils.IsValidHexColor(req.Color) {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid color format"})
	}
	if req.Color == "" {
		req.Color = "#3b82f6"
	}

	normalizedName := strings.TrimSpace(req.Name)
	if normalizedName == "" {
		return c.Status(400).JSON(fiber.Map{"error": "Tag name cannot be empty"})
	}

	encryptedName, err := h.crypto.Encrypt([]byte(normalizedName))
	if err != nil {
		utils.LogRequestError(c, "CreateTag: failed to encrypt tag name", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to encrypt tag name"})
	}

	lowerName := strings.ToLower(normalizedName)
	hashInput := userID.String() + ":" + lowerName
	nameHash := sha256.Sum256([]byte(hashInput))

	ctx := context.Background()
	var tagID uuid.UUID
	err = h.db.QueryRow(ctx, `
	        INSERT INTO tags (user_id, name_encrypted, name_hash, color)
	        VALUES ($1, $2, $3, $4)
	        RETURNING id`,
		userID, encryptedName, nameHash[:], req.Color).Scan(&tagID)
	if err != nil {
		utils.LogRequestError(c, "CreateTag: failed to create tag", err)
		if strings.Contains(err.Error(), "idx_tags_name_hash_unique") || strings.Contains(err.Error(), "duplicate") {
			return c.Status(409).JSON(fiber.Map{"error": "Tag with this name already exists"})
		}
		return c.Status(500).JSON(fiber.Map{"error": "Failed to create tag"})
	}

	return c.Status(201).JSON(fiber.Map{"id": tagID, "message": "Tag created successfully"})
}

// DeleteTag deletes a tag and removes it from every note.
//
// @Summary Delete a tag
// @Description Deletes the tag and removes it from every note.
// @Tags Tags
// @Produce json
// @Security BearerAuth
// @Param id path string true "Tag ID"
// @Success 200 {object} object{message=string} "Tag deleted"
// @Failure 400 {object} map[string]string "Invalid tag ID"
// @Failure 404 {object} map[string]string "Tag not found"
// @Failure 500 {object} map[string]string "Database error"
// @Router /tags/{id} [delete]
func (h *TagsHandler) DeleteTag(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	tagID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid tag ID"})
	}

	ctx := context.Background()
	result, err := h.db.Exec(ctx, `
        DELETE FROM tags
        WHERE id = $1 AND user_id = $2`,
		tagID, userID)
	if err != nil {
		utils.LogRequestError(c, "DeleteTag: failed to delete tag", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to delete tag"})
	}
	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Tag not found"})
	}

	return c.JSON(fiber.Map{"message": "Tag deleted successfully"})
}

// AssignTagToNote adds a tag to a note. Adding a tag twice is not an error.
//
// @Summary Add a tag to a note
// @Description Adds the tag to the note. Adding a tag the note already has succeeds and changes nothing.
// @Tags Tags
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param request body assignTagRequest true "Tag ID"
// @Success 200 {object} object{message=string} "Tag added"
// @Failure 400 {object} map[string]string "Invalid body, note ID or tag ID"
// @Failure 404 {object} map[string]string "Tag or note not found"
// @Failure 500 {object} map[string]string "Database error"
// @Router /notes/{id}/tags [post]
func (h *TagsHandler) AssignTagToNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	var req assignTagRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	tagID, err := uuid.Parse(req.TagID)
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid tag ID"})
	}

	ctx := context.Background()
	var tagExists bool
	err = h.db.QueryRow(ctx, `
        SELECT true FROM tags WHERE id = $1 AND user_id = $2`,
		tagID, userID).Scan(&tagExists)
	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Tag not found"})
	}

	var noteExists bool
	err = h.db.QueryRow(ctx, `
        SELECT true FROM notes n
        JOIN workspaces w ON n.workspace_id = w.id
        WHERE n.id = $1 AND w.owner_id = $2`,
		noteID, userID).Scan(&noteExists)
	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	_, err = h.db.Exec(ctx, `
        INSERT INTO note_tags (note_id, tag_id)
        VALUES ($1, $2)
        ON CONFLICT (note_id, tag_id) DO NOTHING`,
		noteID, tagID)
	if err != nil {
		utils.LogRequestError(c, "AssignTagToNote: failed to assign tag", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to assign tag"})
	}

	return c.JSON(fiber.Map{"message": "Tag assigned successfully"})
}

// RemoveTagFromNote removes a tag from a note.
//
// @Summary Remove a tag from a note
// @Tags Tags
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param tag_id path string true "Tag ID"
// @Success 200 {object} object{message=string} "Tag removed"
// @Failure 400 {object} map[string]string "Invalid note ID or tag ID"
// @Failure 404 {object} map[string]string "The note doesn't have this tag"
// @Failure 500 {object} map[string]string "Database error"
// @Router /notes/{id}/tags/{tag_id} [delete]
func (h *TagsHandler) RemoveTagFromNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	tagID, err := uuid.Parse(c.Params("tag_id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid tag ID"})
	}

	ctx := context.Background()
	result, err := h.db.Exec(ctx, `
        DELETE FROM note_tags
        USING notes n, workspaces w, tags t
        WHERE note_tags.note_id = n.id
          AND note_tags.tag_id = t.id
          AND n.workspace_id = w.id
          AND note_tags.note_id = $1
          AND note_tags.tag_id = $2
          AND w.owner_id = $3
          AND t.user_id = $3`,
		noteID, tagID, userID)
	if err != nil {
		utils.LogRequestError(c, "RemoveTagFromNote: failed to remove tag", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to remove tag"})
	}
	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Tag assignment not found"})
	}

	return c.JSON(fiber.Map{"message": "Tag removed successfully"})
}
