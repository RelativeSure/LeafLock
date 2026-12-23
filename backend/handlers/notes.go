package handlers

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"leaflock/crypto"
	"leaflock/database"
	"leaflock/metrics"
	"leaflock/utils"
)

// NotesHandler handles note-related requests
type NotesHandler struct {
	noteChangeListener
	db     database.Database
	crypto *crypto.CryptoService
}

// NewNotesHandler creates a new notes handler
func NewNotesHandler(db database.Database, cryptoService *crypto.CryptoService) *NotesHandler {
	return &NotesHandler{
		db:     db,
		crypto: cryptoService,
	}
}

// CreateNoteRequest represents a request to create a note
type CreateNoteRequest struct {
	TitleEncrypted    string `json:"title_encrypted" validate:"required"`
	ContentEncrypted  string `json:"content_encrypted" validate:"required"`
	KeyEncrypted      string `json:"key_encrypted" validate:"required"` // the note key, encrypted with the account key
	EncryptionVersion int    `json:"encryption_version"`
	IsPinned          bool   `json:"is_pinned"`
	PinnedOrder       int    `json:"pinned_order"`
}

// UpdateNoteRequest represents a request to update a note
type UpdateNoteRequest struct {
	TitleEncrypted    string `json:"title_encrypted" validate:"required"`
	ContentEncrypted  string `json:"content_encrypted" validate:"required"`
	KeyEpoch          int    `json:"key_epoch" validate:"required"` // which note key encrypted this; 409 KEY_CHANGED if it isn't the current one
	Version           int    `json:"version" validate:"required"`   // the note's version this edit started from; 409 NOTE_CHANGED if there is a newer one
	KeepReplaced      bool   `json:"keep_replaced,omitempty"`       // always keep the replaced state in the history
	EncryptionVersion int    `json:"encryption_version"`
	IsPinned          *bool  `json:"is_pinned,omitempty"`
	PinnedOrder       *int   `json:"pinned_order,omitempty"`
}

// RestoreNoteVersionRequest holds the restored version's title and content,
// encrypted again in the browser with the note's current key.
type RestoreNoteVersionRequest struct {
	TitleEncrypted   string `json:"title_encrypted" validate:"required"`
	ContentEncrypted string `json:"content_encrypted" validate:"required"`
	KeyEpoch         int    `json:"key_epoch" validate:"required"` // as in UpdateNoteRequest
}

// notePermission is what the user ($2) may do with note n in workspace w, with
// their collaborations row, if any, joined as c.
const notePermission = `CASE WHEN w.owner_id = $2 THEN 'owner' ELSE c.permission END`

// GetNotes godoc
// @Summary List all notes
// @Description Get all notes for the authenticated user
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Success 200 {object} map[string]interface{} "List of notes"
// @Failure 401 {object} map[string]interface{} "Unauthorized"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes [get]
func (h *NotesHandler) GetNotes(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	ctx := context.Background()

	// Get user's default workspace
	var workspaceID uuid.UUID
	err := h.db.QueryRow(ctx, `SELECT id FROM workspaces WHERE owner_id = $1 LIMIT 1`, userID).Scan(&workspaceID)
	if err != nil {
		utils.LogRequestError(c, "GetNotes: failed to get workspace", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to get workspace"})
	}

	// Get notes from workspace (pinned notes first, then by update time)
	rows, err := h.db.Query(ctx, `
		SELECT n.id, n.title_encrypted, n.content_encrypted, n.created_at, n.updated_at,
		       n.is_pinned, n.is_locked, n.locked_by, n.pinned_order, n.folder_id, k.key_encrypted, n.key_epoch, n.version,
		       EXISTS(SELECT 1 FROM collaborations c WHERE c.note_id = n.id),
		       EXISTS(SELECT 1 FROM lost_access l WHERE l.note_id = n.id)
		FROM notes n
		LEFT JOIN note_keys k ON k.note_id = n.id AND k.user_id = $2 AND k.key_epoch = n.key_epoch
		WHERE n.workspace_id = $1 AND n.deleted_at IS NULL
		ORDER BY n.is_pinned DESC, n.pinned_order DESC, n.updated_at DESC`,
		workspaceID, userID)

	if err != nil {
		utils.LogRequestError(c, "GetNotes: failed to fetch notes", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch notes"})
	}
	defer rows.Close()

	notes := []fiber.Map{}
	byID := map[uuid.UUID]fiber.Map{}
	for rows.Next() {
		var id uuid.UUID
		var titleEnc, contentEnc, keyEnc []byte
		var createdAt, updatedAt time.Time
		var isPinned, isLocked, isShared, hasLostAccess bool
		var lockedBy *uuid.UUID
		var pinnedOrder, keyEpoch, version int
		var folderID *uuid.UUID

		if err := rows.Scan(&id, &titleEnc, &contentEnc, &createdAt, &updatedAt, &isPinned, &isLocked, &lockedBy, &pinnedOrder, &folderID, &keyEnc, &keyEpoch, &version, &isShared, &hasLostAccess); err != nil {
			continue
		}

		noteMap := fiber.Map{
			"id":                 id,
			"title_encrypted":    base64.StdEncoding.EncodeToString(titleEnc),
			"content_encrypted":  base64.StdEncoding.EncodeToString(contentEnc),
			"key_encrypted":      encodeKey(keyEnc),
			"key_epoch":          keyEpoch,
			"version":            version,
			"is_shared":          isShared,
			"has_lost_access":    hasLostAccess,
			"created_at":         createdAt,
			"updated_at":         updatedAt,
			"encryption_version": defaultEncryptionVersion,
			"is_pinned":          isPinned,
			"is_locked":          isLocked,
			"pinned_order":       pinnedOrder,
			"folder_id":          folderID,
			"tags":               []string{},
		}

		if lockedBy != nil {
			noteMap["locked_by"] = lockedBy.String()
		}

		notes = append(notes, noteMap)
		byID[id] = noteMap
	}
	rows.Close()

	if len(byID) > 0 {
		h.attachTagNames(ctx, workspaceID, userID, byID)
	}

	return c.JSON(fiber.Map{"notes": notes})
}

// attachTagNames sets "tags" (decrypted tag names) on each note in byID.
// Tag names are encrypted with the server key; a tag that fails to decrypt is
// left out rather than failing the whole list.
func (h *NotesHandler) attachTagNames(ctx context.Context, workspaceID, userID uuid.UUID, byID map[uuid.UUID]fiber.Map) {
	rows, err := h.db.Query(ctx, `
		SELECT nt.note_id, t.id, t.name_encrypted
		FROM note_tags nt
		JOIN tags t ON t.id = nt.tag_id
		JOIN notes n ON n.id = nt.note_id
		WHERE n.workspace_id = $1 AND n.deleted_at IS NULL AND t.user_id = $2`,
		workspaceID, userID)
	if err != nil {
		return
	}
	defer rows.Close()

	names := map[uuid.UUID]string{}
	for rows.Next() {
		var noteID, tagID uuid.UUID
		var nameEnc []byte
		if err := rows.Scan(&noteID, &tagID, &nameEnc); err != nil {
			continue
		}
		name, ok := names[tagID]
		if !ok {
			plain, err := h.crypto.Decrypt(nameEnc)
			if err != nil {
				continue
			}
			name = string(plain)
			names[tagID] = name
		}
		if note, ok := byID[noteID]; ok {
			note["tags"] = append(note["tags"].([]string), name)
		}
	}
}

// GetNote godoc
// @Summary Get a specific note
// @Description Get a single note by ID for the authenticated user
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Success 200 {object} map[string]interface{} "Note details"
// @Failure 400 {object} map[string]interface{} "Invalid note ID"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Router /notes/{id} [get]
func (h *NotesHandler) GetNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	ctx := context.Background()
	var id uuid.UUID
	var titleEnc, contentEnc, keyEnc, senderKey []byte
	var permission string
	var keyEpoch, version int
	var createdAt, updatedAt time.Time

	err = h.db.QueryRow(ctx, `
		SELECT n.id, n.title_encrypted, n.content_encrypted, n.created_at, n.updated_at, k.key_encrypted, n.key_epoch, n.version,
		       k.sender_public_key, `+notePermission+`
		FROM notes n
		JOIN workspaces w ON n.workspace_id = w.id
		LEFT JOIN collaborations c ON c.note_id = n.id AND c.user_id = $2
		LEFT JOIN note_keys k ON k.note_id = n.id AND k.user_id = $2 AND k.key_epoch = n.key_epoch
		WHERE n.id = $1 AND (w.owner_id = $2 OR c.id IS NOT NULL) AND n.deleted_at IS NULL`,
		noteID, userID).Scan(&id, &titleEnc, &contentEnc, &createdAt, &updatedAt, &keyEnc, &keyEpoch, &version, &senderKey, &permission)

	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	return c.JSON(fiber.Map{
		"id":                 id,
		"title_encrypted":    base64.StdEncoding.EncodeToString(titleEnc),
		"content_encrypted":  base64.StdEncoding.EncodeToString(contentEnc),
		"key_encrypted":      encodeKey(keyEnc),
		"key_epoch":          keyEpoch,
		"version":            version,
		"sender_public_key":  encodeKey(senderKey),
		"permission":         permission,
		"created_at":         createdAt,
		"updated_at":         updatedAt,
		"encryption_version": defaultEncryptionVersion,
	})
}

// CreateNote stores a note encrypted in the browser, in the user's first workspace.
// title_encrypted and content_encrypted are base64 ciphertext; content_hash is
// the SHA-256 of the content ciphertext (contentDigest). key_encrypted is the
// note's own key, encrypted with the user's account key.
//
// @Summary Create a new note
// @Description Create a new note with encrypted title and content
// @Tags Notes
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body CreateNoteRequest true "Note creation data"
// @Success 201 {object} map[string]interface{} "Note created successfully"
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes [post]
func (h *NotesHandler) CreateNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	var req CreateNoteRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	ctx := context.Background()

	// Get user's default workspace
	var workspaceID uuid.UUID
	err := h.db.QueryRow(ctx, `SELECT id FROM workspaces WHERE owner_id = $1 LIMIT 1`, userID).Scan(&workspaceID)
	if err != nil {
		utils.LogRequestError(c, "CreateNote: failed to get workspace", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to get workspace"})
	}

	// Decode encrypted data
	titleEnc, err := base64.StdEncoding.DecodeString(req.TitleEncrypted)
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid title encryption"})
	}

	contentEnc, err := base64.StdEncoding.DecodeString(req.ContentEncrypted)
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid content encryption"})
	}

	keyEnc, ok := decodeKey(req.KeyEncrypted)
	if !ok {
		return c.Status(400).JSON(fiber.Map{"error": errInvalidKey})
	}

	// Create content hash for integrity
	contentHash := contentDigest(contentEnc)

	// One statement, so a note is never stored without its key
	var (
		noteID    uuid.UUID
		keyEpoch  int
		noteVer   int
		createdAt time.Time
		updatedAt time.Time
	)

	err = h.db.QueryRow(ctx, `
        WITH note AS (
            INSERT INTO notes (workspace_id, title_encrypted, content_encrypted, content_hash, created_by, is_pinned, pinned_order)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            RETURNING id, key_epoch, version, created_at, updated_at
        ), note_key AS (
            INSERT INTO note_keys (note_id, user_id, key_epoch, key_encrypted)
            SELECT id, $5, key_epoch, $8 FROM note
        )
        SELECT id, created_at, updated_at, key_epoch, version FROM note`,
		workspaceID, titleEnc, contentEnc, contentHash, userID, req.IsPinned, req.PinnedOrder, keyEnc).Scan(&noteID, &createdAt, &updatedAt, &keyEpoch, &noteVer)

	if err != nil {
		utils.LogRequestError(c, "CreateNote: failed to create note", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to create note"})
	}

	// Record metrics
	metrics.IncrementNoteOperation("create")

	version := req.EncryptionVersion
	if version == 0 {
		version = defaultEncryptionVersion
	}

	noteResponse := fiber.Map{
		"id":                 noteID,
		"title_encrypted":    base64.StdEncoding.EncodeToString(titleEnc),
		"content_encrypted":  base64.StdEncoding.EncodeToString(contentEnc),
		"created_at":         createdAt,
		"updated_at":         updatedAt,
		"encryption_version": version,
		"key_encrypted":      encodeKey(keyEnc),
		"key_epoch":          keyEpoch,
		"version":            noteVer,
		"is_pinned":          req.IsPinned,
		"pinned_order":       req.PinnedOrder,
		"is_locked":          false,
	}

	return c.Status(201).JSON(fiber.Map{"note": noteResponse})
}

// UpdateNote replaces a note's ciphertext and bumps its version. The state it
// replaces is kept as a version only when the newest version is older than
// versionSnapshotInterval (snapshotNoteVersion). Locked notes return 403.
//
// @Summary Update a note
// @Description Update an existing note with new encrypted content
// @Tags Notes
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param request body UpdateNoteRequest true "Note update data"
// @Success 200 {object} map[string]interface{} "Note updated successfully"
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Failure 403 {object} map[string]interface{} "Shared read-only (code READ_ONLY), or locked"
// @Failure 409 {object} map[string]interface{} "The note has a new key (code KEY_CHANGED) or a newer version (code NOTE_CHANGED)"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id} [put]
func (h *NotesHandler) UpdateNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	var req UpdateNoteRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	ctx := context.Background()

	// Decode encrypted data
	titleEnc, err := base64.StdEncoding.DecodeString(req.TitleEncrypted)
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid title encryption"})
	}

	contentEnc, err := base64.StdEncoding.DecodeString(req.ContentEncrypted)
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid content encryption"})
	}

	// Create content hash for integrity
	contentHash := contentDigest(contentEnc)

	// Start transaction for version history
	tx, err := h.db.Begin(ctx)
	if err != nil {
		utils.LogRequestError(c, "UpdateNote: database transaction failed", err)
		return c.Status(500).JSON(fiber.Map{"error": "Database transaction failed"})
	}
	defer func() {
		_ = tx.Rollback(ctx) // Rollback is safe to call even if tx was committed
	}()

	// Get current version and content to save as history, and check if locked
	var (
		currentVersion int
		currentTitle   []byte
		currentContent []byte
		currentHash    []byte
		createdAt      time.Time
		isLocked       bool
		keyEpoch       int
		permission     string
	)
	err = tx.QueryRow(ctx, `
        SELECT n.version, n.title_encrypted, n.content_encrypted, n.content_hash, n.created_at, n.is_locked, n.key_epoch, `+notePermission+`
        FROM notes n
        JOIN workspaces w ON n.workspace_id = w.id
        LEFT JOIN collaborations c ON c.note_id = n.id AND c.user_id = $2
        WHERE n.id = $1 AND (w.owner_id = $2 OR c.id IS NOT NULL) AND n.deleted_at IS NULL
        FOR UPDATE OF n`,
		noteID, userID).Scan(&currentVersion, &currentTitle, &currentContent, &currentHash, &createdAt, &isLocked, &keyEpoch, &permission)

	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	if permission == "read" {
		return c.Status(403).JSON(fiber.Map{"error": "You can only read this note", "code": "READ_ONLY"})
	}

	// Prevent editing locked notes
	if isLocked {
		return c.Status(403).JSON(fiber.Map{"error": "Note is locked and cannot be edited"})
	}
	if req.KeyEpoch != keyEpoch {
		return keyChanged(c)
	}

	if req.Version != currentVersion {
		return noteChanged(c)
	}

	// Keep the state before this save as a version, unless one was taken in
	// the last versionSnapshotInterval: autosave sends a save every few
	// seconds, and one checkpoint per burst of editing keeps history useful.
	if err := snapshotNoteVersion(ctx, tx, noteID, userID, currentVersion, currentTitle, currentContent, currentHash, req.KeepReplaced); err != nil {
		utils.LogRequestError(c, "UpdateNote: failed to save version history", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to save version history"})
	}

	// Build UPDATE query dynamically based on provided fields
	updateQuery := `UPDATE notes SET title_encrypted = $1, content_encrypted = $2, content_hash = $3, version = version + 1, updated_at = NOW()`
	queryArgs := []interface{}{titleEnc, contentEnc, contentHash}
	argIndex := 4

	// Pins belong to the owner's list
	isOwner := permission == "owner"
	if isOwner && req.IsPinned != nil {
		updateQuery += ", is_pinned = $" + strconv.Itoa(argIndex)
		queryArgs = append(queryArgs, *req.IsPinned)
		argIndex++
	}

	if isOwner && req.PinnedOrder != nil {
		updateQuery += ", pinned_order = $" + strconv.Itoa(argIndex)
		queryArgs = append(queryArgs, *req.PinnedOrder)
		argIndex++
	}

	// Access was checked when the row was locked
	updateQuery += ` WHERE id = $` + strconv.Itoa(argIndex) + ` RETURNING updated_at`
	queryArgs = append(queryArgs, noteID)

	var updatedAt time.Time
	err = tx.QueryRow(ctx, updateQuery, queryArgs...).Scan(&updatedAt)

	if err != nil {
		utils.LogRequestError(c, "UpdateNote: failed to update note", err)
		if errors.Is(err, pgx.ErrNoRows) {
			return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
		}
		return c.Status(500).JSON(fiber.Map{"error": "Failed to update note"})
	}

	// Commit transaction
	err = tx.Commit(ctx)
	if err != nil {
		utils.LogRequestError(c, "UpdateNote: failed to commit version history", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to commit version history"})
	}

	// Record metrics
	metrics.IncrementNoteOperation("update")

	version := req.EncryptionVersion
	if version == 0 {
		version = defaultEncryptionVersion
	}

	noteResponse := fiber.Map{
		"id":                 noteID,
		"title_encrypted":    base64.StdEncoding.EncodeToString(titleEnc),
		"content_encrypted":  base64.StdEncoding.EncodeToString(contentEnc),
		"created_at":         createdAt,
		"updated_at":         updatedAt,
		"encryption_version": version,
		"key_epoch":          keyEpoch,
		"version":            currentVersion + 1,
	}

	return c.JSON(fiber.Map{"note": noteResponse})
}

// DeleteNote godoc
// @Summary Delete a note
// @Description Soft delete a note (move to trash)
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Success 200 {object} map[string]interface{} "Note moved to trash successfully"
// @Failure 400 {object} map[string]interface{} "Invalid note ID"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id} [delete]
func (h *NotesHandler) DeleteNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	ctx := context.Background()

	// Soft delete the note
	result, err := h.db.Exec(ctx, `
		UPDATE notes
		SET deleted_at = NOW()
		FROM workspaces w
		WHERE notes.id = $1 AND notes.workspace_id = w.id AND w.owner_id = $2 AND notes.deleted_at IS NULL`,
		noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "DeleteNote: failed to delete note", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to delete note"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	h.announceChange(noteID)

	// Record metrics
	metrics.IncrementNoteOperation("delete")

	return c.JSON(fiber.Map{"message": "Note moved to trash successfully"})
}

// GetTrash godoc
// @Summary Get trash notes
// @Description Get all deleted notes for the authenticated user
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Success 200 {object} map[string]interface{} "List of trashed notes"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/trash [get]
func (h *NotesHandler) GetTrash(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	ctx := context.Background()

	// Get user's default workspace
	var workspaceID uuid.UUID
	err := h.db.QueryRow(ctx, `SELECT id FROM workspaces WHERE owner_id = $1 LIMIT 1`, userID).Scan(&workspaceID)
	if err != nil {
		utils.LogRequestError(c, "GetTrash: failed to get workspace", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to get workspace"})
	}

	// Get deleted notes from workspace
	rows, err := h.db.Query(ctx, `
		SELECT n.id, n.title_encrypted, n.content_encrypted, n.deleted_at, n.updated_at, k.key_encrypted, n.key_epoch
		FROM notes n
		LEFT JOIN note_keys k ON k.note_id = n.id AND k.user_id = $2 AND k.key_epoch = n.key_epoch
		WHERE n.workspace_id = $1 AND n.deleted_at IS NOT NULL
		ORDER BY n.deleted_at DESC`,
		workspaceID, userID)

	if err != nil {
		utils.LogRequestError(c, "GetTrash: failed to fetch trash", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch trash"})
	}
	defer rows.Close()

	trashedNotes := []fiber.Map{}
	for rows.Next() {
		var id uuid.UUID
		var titleEnc, contentEnc, keyEnc []byte
		var keyEpoch int
		var deletedAt, updatedAt time.Time

		if err := rows.Scan(&id, &titleEnc, &contentEnc, &deletedAt, &updatedAt, &keyEnc, &keyEpoch); err != nil {
			continue
		}

		trashedNotes = append(trashedNotes, fiber.Map{
			"id":                 id,
			"title_encrypted":    base64.StdEncoding.EncodeToString(titleEnc),
			"content_encrypted":  base64.StdEncoding.EncodeToString(contentEnc),
			"key_encrypted":      encodeKey(keyEnc),
			"key_epoch":          keyEpoch,
			"deleted_at":         deletedAt,
			"updated_at":         updatedAt,
			"encryption_version": defaultEncryptionVersion,
		})
	}

	return c.JSON(fiber.Map{"notes": trashedNotes})
}

// RestoreNote godoc
// @Summary Restore a note from trash
// @Description Restore a deleted note back to active state
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Success 200 {object} map[string]interface{} "Note restored successfully"
// @Failure 400 {object} map[string]interface{} "Invalid note ID"
// @Failure 404 {object} map[string]interface{} "Note not found in trash"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/restore [post]
func (h *NotesHandler) RestoreNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	ctx := context.Background()

	// Restore the note (set deleted_at to NULL)
	result, err := h.db.Exec(ctx, `
		UPDATE notes
		SET deleted_at = NULL, updated_at = NOW()
		FROM workspaces w
		WHERE notes.id = $1 AND notes.workspace_id = w.id AND w.owner_id = $2 AND notes.deleted_at IS NOT NULL`,
		noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "RestoreNote: failed to restore note", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to restore note"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found in trash"})
	}

	return c.JSON(fiber.Map{"message": "Note restored successfully"})
}

// GetNoteVersions godoc
// @Summary Get note version history
// @Description Get version history for a specific note
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Success 200 {object} map[string]interface{} "List of note versions"
// @Failure 400 {object} map[string]interface{} "Invalid note ID"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/versions [get]
func (h *NotesHandler) GetNoteVersions(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	ctx := context.Background()

	// Get all versions for the note
	rows, err := h.db.Query(ctx, `
		SELECT nv.id, nv.version_number, nv.created_at, COALESCE(u.email_plaintext, '') as created_by_email
		FROM note_versions nv
		JOIN notes n ON nv.note_id = n.id
		JOIN workspaces w ON n.workspace_id = w.id
		LEFT JOIN users u ON nv.created_by = u.id
		WHERE n.id = $1 AND w.owner_id = $2 AND n.deleted_at IS NULL
		ORDER BY nv.version_number DESC`,
		noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "GetNoteVersions: failed to fetch version history", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch version history"})
	}
	defer rows.Close()

	var versions []map[string]interface{}
	for rows.Next() {
		var versionID uuid.UUID
		var versionNumber int
		var createdAt time.Time
		var createdByEmail string

		err := rows.Scan(&versionID, &versionNumber, &createdAt, &createdByEmail)
		if err != nil {
			utils.LogRequestError(c, "GetNoteVersions: failed to read version data", err)
			return c.Status(500).JSON(fiber.Map{"error": "Failed to read version data"})
		}

		versions = append(versions, map[string]interface{}{
			"id":             versionID.String(),
			"version_number": versionNumber,
			"created_at":     createdAt.Format(time.RFC3339),
			"created_by":     createdByEmail,
		})
	}

	retention := defaultVersionRetention
	if err := h.db.QueryRow(ctx, `SELECT COALESCE(retention_policy, $2) FROM notes WHERE id = $1`, noteID, defaultVersionRetention).Scan(&retention); err != nil {
		utils.LogError("Failed to read version retention", err)
	}

	return c.JSON(fiber.Map{"versions": versions, "retention_policy": retention})
}

// RestoreNoteVersion replaces the note with a version the browser decrypted and
// encrypted again with the note's current key. Copying the stored ciphertext
// could bring back a key someone without access still has (#837).
//
// @Summary Restore note to specific version
// @Description Restore a note to a previous version, sent encrypted with the note's current key
// @Tags Notes
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param version path int true "Version number to restore"
// @Param request body RestoreNoteVersionRequest true "The version's title and content, encrypted with the current note key"
// @Success 200 {object} map[string]interface{} "Note restored to version"
// @Failure 400 {object} map[string]interface{} "Invalid note ID or version"
// @Failure 404 {object} map[string]interface{} "Version not found"
// @Failure 409 {object} map[string]interface{} "The note has a new key (code KEY_CHANGED)"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/versions/{version} [post]
func (h *NotesHandler) RestoreNoteVersion(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	versionNumber, err := strconv.Atoi(c.Params("version"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid version number"})
	}

	var req RestoreNoteVersionRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	titleEnc, err := base64.StdEncoding.DecodeString(req.TitleEncrypted)
	if err != nil || len(titleEnc) == 0 {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid title encryption"})
	}
	contentEnc, err := base64.StdEncoding.DecodeString(req.ContentEncrypted)
	if err != nil || len(contentEnc) == 0 {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid content encryption"})
	}

	ctx := context.Background()

	// Start transaction
	tx, err := h.db.Begin(ctx)
	if err != nil {
		utils.LogRequestError(c, "RestoreNoteVersion: database transaction failed", err)
		return c.Status(500).JSON(fiber.Map{"error": "Database transaction failed"})
	}
	defer func() {
		_ = tx.Rollback(ctx) // Rollback is safe to call even if tx was committed
	}()

	// The version must exist and belong to the user's note
	var versionID uuid.UUID
	err = tx.QueryRow(ctx, `
		SELECT nv.id
		FROM note_versions nv
		JOIN notes n ON nv.note_id = n.id
		JOIN workspaces w ON n.workspace_id = w.id
		WHERE n.id = $1 AND nv.version_number = $2 AND w.owner_id = $3 AND n.deleted_at IS NULL`,
		noteID, versionNumber, userID).Scan(&versionID)

	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Version not found"})
	}

	// Save current version before restoring
	var currentVersion, keyEpoch int
	var currentTitle, currentContent, currentContentHash []byte
	err = tx.QueryRow(ctx, `
		SELECT version, title_encrypted, content_encrypted, content_hash, key_epoch
		FROM notes n
		JOIN workspaces w ON n.workspace_id = w.id
		WHERE n.id = $1 AND w.owner_id = $2 AND n.deleted_at IS NULL
		FOR UPDATE OF n`,
		noteID, userID).Scan(&currentVersion, &currentTitle, &currentContent, &currentContentHash, &keyEpoch)

	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	if req.KeyEpoch != keyEpoch {
		return keyChanged(c)
	}

	// Always keep the state being replaced, so a restore can be undone
	if err := snapshotNoteVersion(ctx, tx, noteID, userID, currentVersion, currentTitle, currentContent, currentContentHash, true); err != nil {
		utils.LogRequestError(c, "RestoreNoteVersion: failed to save current version", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to save current version"})
	}

	// Restore to the selected version
	result, err := tx.Exec(ctx, `
		UPDATE notes
		SET title_encrypted = $1, content_encrypted = $2, content_hash = $3, version = version + 1, updated_at = NOW()
		FROM workspaces w
		WHERE notes.id = $4 AND notes.workspace_id = w.id AND w.owner_id = $5 AND notes.deleted_at IS NULL`,
		titleEnc, contentEnc, contentDigest(contentEnc), noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "RestoreNoteVersion: failed to restore version", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to restore version"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	// Commit transaction
	err = tx.Commit(ctx)
	if err != nil {
		utils.LogRequestError(c, "RestoreNoteVersion: failed to commit version restore", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to commit version restore"})
	}

	return c.JSON(fiber.Map{"message": "Note restored to version " + strconv.Itoa(versionNumber)})
}

// DeleteNoteVersion godoc
// @Summary Delete a specific note version
// @Description Delete a specific version from note history
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param versionId path string true "Version ID to delete"
// @Success 200 {object} map[string]interface{} "Version deleted successfully"
// @Failure 400 {object} map[string]interface{} "Invalid parameters"
// @Failure 404 {object} map[string]interface{} "Version not found"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/versions/{versionId} [delete]
func (h *NotesHandler) DeleteNoteVersion(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	versionID, err := uuid.Parse(c.Params("versionId"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid version ID"})
	}

	ctx := context.Background()

	// Delete the version
	result, err := h.db.Exec(ctx, `
		DELETE FROM note_versions nv
		USING notes n, workspaces w
		WHERE nv.id = $1 AND nv.note_id = $2 AND nv.note_id = n.id
		AND n.workspace_id = w.id AND w.owner_id = $3 AND n.deleted_at IS NULL`,
		versionID, noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "DeleteNoteVersion: failed to delete version", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to delete version"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Version not found"})
	}

	return c.JSON(fiber.Map{"message": "Version deleted successfully"})
}

// UpdateRetentionPolicy godoc
// @Summary Update note version retention policy
// @Description Update how many versions to keep for a note (10, 20, or 50)
// @Tags Notes
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param retention body map[string]int true "Retention policy (retention_policy: 10|20|50)"
// @Success 200 {object} map[string]interface{} "Retention policy updated"
// @Failure 400 {object} map[string]interface{} "Invalid parameters"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/retention [put]
func (h *NotesHandler) UpdateRetentionPolicy(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	var req struct {
		RetentionPolicy int `json:"retention_policy"`
	}
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	// Validate retention policy value
	if req.RetentionPolicy != 10 && req.RetentionPolicy != 20 && req.RetentionPolicy != 50 {
		return c.Status(400).JSON(fiber.Map{"error": "Retention policy must be 10, 20, or 50"})
	}

	ctx := context.Background()

	// Update retention policy
	result, err := h.db.Exec(ctx, `
		UPDATE notes n
		SET retention_policy = $1
		FROM workspaces w
		WHERE n.id = $2 AND n.workspace_id = w.id AND w.owner_id = $3 AND n.deleted_at IS NULL`,
		req.RetentionPolicy, noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "UpdateRetentionPolicy: failed to update retention policy", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to update retention policy"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	// Drop versions beyond the new limit
	if err := pruneNoteVersions(ctx, h.db, noteID); err != nil {
		utils.LogError("Failed to clean old note versions", err)
	}

	return c.JSON(fiber.Map{
		"message":          "Retention policy updated successfully",
		"retention_policy": req.RetentionPolicy,
	})
}

// BulkDeleteNotes godoc
// @Summary Bulk soft delete notes
// @Description Soft delete multiple notes at once (move to trash)
// @Tags Notes
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param noteIds body []string true "Array of note IDs to delete"
// @Success 200 {object} map[string]interface{} "Bulk delete results"
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/bulk/delete [post]
func (h *NotesHandler) BulkDeleteNotes(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	var req struct {
		NoteIDs []string `json:"note_ids"`
	}
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	if len(req.NoteIDs) == 0 {
		return c.Status(400).JSON(fiber.Map{"error": "No note IDs provided"})
	}

	ctx := context.Background()
	successful := 0
	failed := 0
	errors := []string{}

	// Process in chunks of 50 for performance
	chunkSize := 50
	for i := 0; i < len(req.NoteIDs); i += chunkSize {
		end := i + chunkSize
		if end > len(req.NoteIDs) {
			end = len(req.NoteIDs)
		}
		chunk := req.NoteIDs[i:end]

		// Convert strings to UUIDs
		noteUUIDs := make([]uuid.UUID, 0, len(chunk))
		for _, idStr := range chunk {
			id, err := uuid.Parse(idStr)
			if err != nil {
				failed++
				errors = append(errors, "Invalid UUID: "+idStr)
				continue
			}
			noteUUIDs = append(noteUUIDs, id)
		}

		// Bulk soft delete
		for _, noteID := range noteUUIDs {
			result, err := h.db.Exec(ctx, `
				UPDATE notes n
				SET deleted_at = NOW()
				FROM workspaces w
				WHERE n.id = $1 AND n.workspace_id = w.id AND w.owner_id = $2 AND n.deleted_at IS NULL`,
				noteID, userID)

			if err != nil {
				failed++
				errors = append(errors, "Failed to delete note: "+noteID.String())
				continue
			}

			if result.RowsAffected() > 0 {
				successful++
				h.announceChange(noteID)
			} else {
				failed++
			}
		}
	}

	return c.JSON(fiber.Map{
		"message":    "Bulk delete completed",
		"successful": successful,
		"failed":     failed,
		"total":      len(req.NoteIDs),
		"errors":     errors,
	})
}

// BulkRestoreNotes godoc
// @Summary Bulk restore notes from trash
// @Description Restore multiple notes from trash at once
// @Tags Notes
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param noteIds body []string true "Array of note IDs to restore"
// @Success 200 {object} map[string]interface{} "Bulk restore results"
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/bulk/restore [post]
func (h *NotesHandler) BulkRestoreNotes(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	var req struct {
		NoteIDs []string `json:"note_ids"`
	}
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	if len(req.NoteIDs) == 0 {
		return c.Status(400).JSON(fiber.Map{"error": "No note IDs provided"})
	}

	ctx := context.Background()
	successful := 0
	failed := 0
	errors := []string{}

	// Process in chunks
	chunkSize := 50
	for i := 0; i < len(req.NoteIDs); i += chunkSize {
		end := i + chunkSize
		if end > len(req.NoteIDs) {
			end = len(req.NoteIDs)
		}
		chunk := req.NoteIDs[i:end]

		// Convert and restore
		for _, idStr := range chunk {
			noteID, err := uuid.Parse(idStr)
			if err != nil {
				failed++
				errors = append(errors, "Invalid UUID: "+idStr)
				continue
			}

			result, err := h.db.Exec(ctx, `
				UPDATE notes n
				SET deleted_at = NULL
				FROM workspaces w
				WHERE n.id = $1 AND n.workspace_id = w.id AND w.owner_id = $2 AND n.deleted_at IS NOT NULL`,
				noteID, userID)

			if err != nil {
				failed++
				errors = append(errors, "Failed to restore note: "+noteID.String())
				continue
			}

			if result.RowsAffected() > 0 {
				successful++
			} else {
				failed++
			}
		}
	}

	return c.JSON(fiber.Map{
		"message":    "Bulk restore completed",
		"successful": successful,
		"failed":     failed,
		"total":      len(req.NoteIDs),
		"errors":     errors,
	})
}

// BulkPermanentlyDeleteNotes godoc
// @Summary Bulk permanently delete notes
// @Description Permanently delete multiple notes from trash (cannot be recovered)
// @Tags Notes
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param noteIds body []string true "Array of note IDs to permanently delete"
// @Success 200 {object} map[string]interface{} "Bulk permanent delete results"
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/bulk/permanent-delete [post]
func (h *NotesHandler) BulkPermanentlyDeleteNotes(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	var req struct {
		NoteIDs []string `json:"note_ids"`
	}
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	if len(req.NoteIDs) == 0 {
		return c.Status(400).JSON(fiber.Map{"error": "No note IDs provided"})
	}

	ctx := context.Background()
	successful := 0
	failed := 0
	errors := []string{}

	// Process in chunks
	chunkSize := 50
	for i := 0; i < len(req.NoteIDs); i += chunkSize {
		end := i + chunkSize
		if end > len(req.NoteIDs) {
			end = len(req.NoteIDs)
		}
		chunk := req.NoteIDs[i:end]

		// Convert and permanently delete
		for _, idStr := range chunk {
			noteID, err := uuid.Parse(idStr)
			if err != nil {
				failed++
				errors = append(errors, "Invalid UUID: "+idStr)
				continue
			}

			result, err := h.db.Exec(ctx, `
				DELETE FROM notes
				USING workspaces w
				WHERE notes.id = $1 AND notes.workspace_id = w.id AND w.owner_id = $2 AND notes.deleted_at IS NOT NULL`,
				noteID, userID)

			if err != nil {
				failed++
				errors = append(errors, "Failed to delete note: "+noteID.String())
				continue
			}

			if result.RowsAffected() > 0 {
				successful++
			} else {
				failed++
			}
		}
	}

	return c.JSON(fiber.Map{
		"message":    "Bulk permanent delete completed",
		"successful": successful,
		"failed":     failed,
		"total":      len(req.NoteIDs),
		"errors":     errors,
	})
}

// PermanentlyDeleteNote godoc
// @Summary Permanently delete a note
// @Description Permanently delete a note from trash (cannot be recovered)
// @Tags Notes
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Success 200 {object} map[string]interface{} "Note permanently deleted successfully"
// @Failure 400 {object} map[string]interface{} "Invalid note ID"
// @Failure 404 {object} map[string]interface{} "Note not found in trash"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/permanent [delete]
func (h *NotesHandler) PermanentlyDeleteNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	ctx := context.Background()

	// Permanently delete the note
	result, err := h.db.Exec(ctx, `
		DELETE FROM notes
		USING workspaces w
		WHERE notes.id = $1 AND notes.workspace_id = w.id AND w.owner_id = $2 AND notes.deleted_at IS NOT NULL`,
		noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "PermanentlyDeleteNote: failed to permanently delete note", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to permanently delete note"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found in trash"})
	}

	return c.JSON(fiber.Map{"message": "Note permanently deleted successfully"})
}

// TogglePinRequest represents a request to toggle pin status
type TogglePinRequest struct {
	IsPinned    bool `json:"is_pinned"`
	PinnedOrder *int `json:"pinned_order,omitempty"`
}

// TogglePin godoc
// @Summary Toggle pin status of a note
// @Description Pin or unpin a note for quick access
// @Tags Notes
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param request body TogglePinRequest true "Pin status"
// @Success 200 {object} map[string]interface{} "Pin status updated"
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/pin [post]
func (h *NotesHandler) TogglePin(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	var req TogglePinRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	ctx := context.Background()

	// Default pinned order if not provided
	pinnedOrder := 0
	if req.PinnedOrder != nil {
		pinnedOrder = *req.PinnedOrder
	}

	// Update pin status
	result, err := h.db.Exec(ctx, `
		UPDATE notes
		SET is_pinned = $1, pinned_order = $2, updated_at = NOW()
		FROM workspaces w
		WHERE notes.id = $3 AND notes.workspace_id = w.id AND w.owner_id = $4 AND notes.deleted_at IS NULL`,
		req.IsPinned, pinnedOrder, noteID, userID)

	if err != nil {
		utils.LogRequestError(c, "TogglePin: failed to update pin status", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to update pin status"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	return c.JSON(fiber.Map{
		"message":      "Pin status updated successfully",
		"is_pinned":    req.IsPinned,
		"pinned_order": pinnedOrder,
	})
}
