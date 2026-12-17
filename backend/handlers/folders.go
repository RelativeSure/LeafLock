package handlers

import (
	"context"
	"errors"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"leaflock/crypto"
	"leaflock/database"
	"leaflock/utils"
)

// Folders Handler
type FoldersHandler struct {
	db     database.Database
	crypto *crypto.CryptoService
}

// NewFoldersHandler creates a new folders handler instance.
func NewFoldersHandler(db database.Database, cryptoService *crypto.CryptoService) *FoldersHandler {
	return &FoldersHandler{db: db, crypto: cryptoService}
}

type CreateFolderRequest struct {
	Name     string  `json:"name" validate:"required"`
	ParentID *string `json:"parent_id,omitempty"`
	Color    string  `json:"color,omitempty"`
	Position int     `json:"position,omitempty"`
}

type MoveNoteToFolderRequest struct {
	FolderID *string `json:"folder_id"`
}

// GetFolders lists the user's folders, ordered by path and position.
//
// @Summary List folders
// @Description The user's folders, ordered by path, then position. Names are decrypted on the server.
// @Tags Folders
// @Produce json
// @Security BearerAuth
// @Success 200 {object} object{folders=[]object{id=string,parent_id=string,name=string,color=string,position=int,depth=int,path=string,created_at=string,updated_at=string}} "The folders"
// @Failure 500 {object} map[string]string "Database error"
// @Router /folders [get]
func (h *FoldersHandler) GetFolders(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	ctx := context.Background()

	rows, err := h.db.Query(ctx, `
		SELECT id, parent_id, name_encrypted, color, position, depth, path, created_at, updated_at
		FROM folders
		WHERE user_id = $1
		ORDER BY path ASC, position ASC, created_at ASC`,
		userID)
	if err != nil {
		utils.LogRequestError(c, "GetFolders: failed to fetch folders", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch folders"})
	}
	defer rows.Close()

	folders := []fiber.Map{}
	for rows.Next() {
		var id uuid.UUID
		var parentID *uuid.UUID
		var nameEncrypted []byte
		var color string
		var position, depth int
		var path string
		var createdAt, updatedAt time.Time

		err := rows.Scan(&id, &parentID, &nameEncrypted, &color, &position, &depth, &path, &createdAt, &updatedAt)
		if err != nil {
			continue
		}

		nameBytes, err := h.crypto.Decrypt(nameEncrypted)
		if err != nil {
			continue
		}

		var parentIDStr *string
		if parentID != nil {
			str := parentID.String()
			parentIDStr = &str
		}

		folders = append(folders, fiber.Map{
			"id":         id,
			"parent_id":  parentIDStr,
			"name":       string(nameBytes),
			"color":      color,
			"position":   position,
			"depth":      depth,
			"path":       path,
			"created_at": createdAt,
			"updated_at": updatedAt,
		})
	}

	return c.JSON(fiber.Map{"folders": folders})
}

// CreateFolder creates a folder, at the top level or inside parent_id.
//
// @Summary Create a folder
// @Description Creates a folder at the top level, or inside parent_id (at most 10 levels deep). A missing or invalid color becomes #3b82f6.
// @Tags Folders
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body CreateFolderRequest true "Folder name, parent, color and position"
// @Success 200 {object} object{id=string,name=string,color=string,depth=int,path=string,message=string} "The new folder"
// @Failure 400 {object} map[string]string "Invalid body, invalid or unknown parent, or nesting too deep"
// @Failure 500 {object} map[string]string "Database error"
// @Router /folders [post]
func (h *FoldersHandler) CreateFolder(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	var req CreateFolderRequest

	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	if req.Color != "" && !utils.IsValidHexColor(req.Color) {
		req.Color = "#3b82f6"
	} else if req.Color == "" {
		req.Color = "#3b82f6"
	}

	encryptedName, err := h.crypto.Encrypt([]byte(req.Name))
	if err != nil {
		utils.LogRequestError(c, "CreateFolder: failed to encrypt folder name", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to encrypt folder name"})
	}

	ctx := context.Background()
	var parentID *uuid.UUID
	var depth int
	var path string

	if req.ParentID != nil && *req.ParentID != "" {
		parsed, err := uuid.Parse(*req.ParentID)
		if err != nil {
			return c.Status(400).JSON(fiber.Map{"error": "Invalid parent ID"})
		}
		parentID = &parsed

		// Get parent folder details and verify ownership
		var parentPath string
		var parentDepth int
		err = h.db.QueryRow(ctx, `
			SELECT path, depth
			FROM folders
			WHERE id = $1 AND user_id = $2`,
			*parentID, userID).Scan(&parentPath, &parentDepth)
		if err != nil {
			return c.Status(400).JSON(fiber.Map{"error": "Parent folder not found"})
		}

		// Calculate depth and path
		depth = parentDepth + 1
		if depth > 10 {
			return c.Status(400).JSON(fiber.Map{"error": "Maximum folder nesting depth (10) exceeded"})
		}
	} else {
		// Root folder
		depth = 0
		path = "/"
	}

	var folderID uuid.UUID
	err = h.db.QueryRow(ctx, `
		INSERT INTO folders (user_id, parent_id, name_encrypted, color, position, depth, path)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id`,
		userID, parentID, encryptedName, req.Color, req.Position, depth, path).Scan(&folderID)

	if err != nil {
		utils.LogRequestError(c, "CreateFolder: failed to create folder", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to create folder"})
	}

	// Update path with folder ID for non-root folders
	if parentID != nil {
		var parentPath string
		err = h.db.QueryRow(ctx, `SELECT path FROM folders WHERE id = $1`, *parentID).Scan(&parentPath)
		if err == nil {
			path = parentPath + folderID.String() + "/"
			if _, err = h.db.Exec(ctx, `UPDATE folders SET path = $1 WHERE id = $2`, path, folderID); err != nil {
				utils.LogRequestError(c, "CreateFolder: failed to update folder path", err)
				return c.Status(500).JSON(fiber.Map{"error": "Failed to update folder path"})
			}
		}
	} else {
		path = "/" + folderID.String() + "/"
		if _, err = h.db.Exec(ctx, `UPDATE folders SET path = $1 WHERE id = $2`, path, folderID); err != nil {
			utils.LogRequestError(c, "CreateFolder: failed to update folder path", err)
			return c.Status(500).JSON(fiber.Map{"error": "Failed to update folder path"})
		}
	}

	return c.JSON(fiber.Map{
		"id":      folderID,
		"name":    req.Name,
		"color":   req.Color,
		"depth":   depth,
		"path":    path,
		"message": "Folder created successfully",
	})
}

// DeleteFolder deletes a folder and moves its notes to the parent folder.
//
// @Summary Delete a folder
// @Description Deletes the folder. Its notes move to the parent folder, or out of any folder for a top-level folder.
// @Tags Folders
// @Produce json
// @Security BearerAuth
// @Param id path string true "Folder ID"
// @Success 200 {object} object{message=string} "Folder deleted"
// @Failure 400 {object} map[string]string "Invalid folder ID"
// @Failure 404 {object} map[string]string "The user has no folder with this ID"
// @Failure 500 {object} map[string]string "Database error"
// @Router /folders/{id} [delete]
func (h *FoldersHandler) DeleteFolder(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	folderID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid folder ID"})
	}

	ctx := context.Background()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		utils.LogRequestError(c, "DeleteFolder: failed to start transaction", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to delete folder"})
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Check ownership before touching notes: moving notes first let any user
	// empty someone else's folder by its ID.
	var parentID *uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT parent_id FROM folders
		WHERE id = $1 AND user_id = $2
		FOR UPDATE`,
		folderID, userID).Scan(&parentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(404).JSON(fiber.Map{"error": "Folder not found"})
	}
	if err != nil {
		utils.LogRequestError(c, "DeleteFolder: failed to look up folder", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to delete folder"})
	}

	if _, err = tx.Exec(ctx, `UPDATE notes SET folder_id = $1 WHERE folder_id = $2`, parentID, folderID); err != nil {
		utils.LogRequestError(c, "DeleteFolder: failed to move notes from folder", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to move notes from folder"})
	}
	if _, err = tx.Exec(ctx, `DELETE FROM folders WHERE id = $1`, folderID); err != nil {
		utils.LogRequestError(c, "DeleteFolder: failed to delete folder", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to delete folder"})
	}
	if err = tx.Commit(ctx); err != nil {
		utils.LogRequestError(c, "DeleteFolder: failed to commit", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to delete folder"})
	}

	return c.JSON(fiber.Map{"message": "Folder deleted successfully"})
}

// MoveNoteToFolder puts one note into a folder, or takes it out of any folder.
//
// @Summary Move a note to a folder
// @Description Puts the note into folder_id, or out of any folder when folder_id is null or empty.
// @Tags Folders
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param request body MoveNoteToFolderRequest true "Target folder, or null"
// @Success 200 {object} object{message=string} "Note moved"
// @Failure 400 {object} map[string]string "Invalid body, invalid note or folder ID, or folder not found"
// @Failure 404 {object} map[string]string "The user has no note with this ID"
// @Failure 500 {object} map[string]string "Database error"
// @Router /notes/{id}/folder [post]
func (h *FoldersHandler) MoveNoteToFolder(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	var req MoveNoteToFolderRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	ctx := context.Background()
	var folderID *uuid.UUID

	if req.FolderID != nil && *req.FolderID != "" {
		parsed, err := uuid.Parse(*req.FolderID)
		if err != nil {
			return c.Status(400).JSON(fiber.Map{"error": "Invalid folder ID"})
		}
		folderID = &parsed

		var exists bool
		err = h.db.QueryRow(ctx, `SELECT true FROM folders WHERE id = $1 AND user_id = $2`, *folderID, userID).Scan(&exists)
		if err != nil {
			return c.Status(400).JSON(fiber.Map{"error": "Folder not found"})
		}
	}

	result, err := h.db.Exec(ctx, `
		UPDATE notes
		SET folder_id = $1, updated_at = NOW()
		FROM workspaces w
		WHERE notes.id = $2
		AND notes.workspace_id = w.id
		AND w.owner_id = $3`,
		folderID, noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "MoveNoteToFolder: failed to move note", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to move note"})
	}
	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	return c.JSON(fiber.Map{"message": "Note moved successfully"})
}
