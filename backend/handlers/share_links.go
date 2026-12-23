package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"

	"leaflock/crypto"
	"leaflock/database"
	"leaflock/metrics"
	"leaflock/services"
	"leaflock/utils"
)

// ShareLinksHandler handles share link operations
type ShareLinksHandler struct {
	db               database.Database
	crypto           *crypto.CryptoService
	shareLinkService *services.ShareLinkService
}

// NewShareLinksHandler creates a new share links handler
func NewShareLinksHandler(db database.Database, cryptoService *crypto.CryptoService, rdb *redis.Client) *ShareLinksHandler {
	return &ShareLinksHandler{
		db:               db,
		crypto:           cryptoService,
		shareLinkService: services.NewShareLinkService(rdb),
	}
}

// ownerLinkSize is a link's token and secret, 32 bytes each, encrypted in the
// browser: 24-byte nonce, 64 bytes, 16-byte tag.
const ownerLinkSize = 24 + 64 + 16

// CreateShareLinkRequest creates a read-only link. The browser makes the token
// and the link secret. The secret stays in the link's #fragment, which browsers
// don't send, so the server can't decrypt key_encrypted.
type CreateShareLinkRequest struct {
	Token              string  `json:"token" validate:"required"`                // 32 random bytes, base64url without padding
	KeyEncrypted       string  `json:"key_encrypted" validate:"required"`        // the note key, encrypted with the link secret
	OwnerLinkEncrypted string  `json:"owner_link_encrypted" validate:"required"` // token and secret, encrypted with the account key
	AccessProof        string  `json:"access_proof" validate:"required"`         // the token, encrypted for this note and note key; see share_links.access_proof
	KeyEpoch           int     `json:"key_epoch" validate:"required"`            // which note key; 409 KEY_CHANGED if it isn't the current one
	ExpiresIn          *string `json:"expires_in,omitempty"`                     // "1h", "24h", "7d", "30d", or null for never
	MaxUses            *int    `json:"max_uses,omitempty"`                       // null for unlimited
	Password           *string `json:"password,omitempty"`                       // Optional password protection
}

// ShareLinkResponse represents a share link. The server keeps only a SHA-256 of
// the token (#874); the owner's browser reads the link back from
// owner_link_encrypted, which is null once the link is revoked.
type ShareLinkResponse struct {
	ID                 string  `json:"id"`
	NoteID             string  `json:"note_id"`
	OwnerLinkEncrypted *string `json:"owner_link_encrypted"`
	AccessProof        *string `json:"access_proof"`
	ExpiresAt          *string `json:"expires_at,omitempty"`
	MaxUses            *int    `json:"max_uses,omitempty"`
	UseCount           int     `json:"use_count"`
	IsActive           bool    `json:"is_active"`
	HasPassword        bool    `json:"has_password"`
	CreatedAt          string  `json:"created_at"`
	LastAccessedAt     *string `json:"last_accessed_at,omitempty"`
}

// CreateShareLink stores a read-only link to a note the user owns, with an
// optional Argon2id password, expiry (1h, 24h or 1d, 7d, 30d) and use limit.
// Only the token's SHA-256 is stored and cached (#874).
//
// @Summary Create a shareable link for a note
// @Description Create a public read-only link. The browser makes the token and keeps the link secret.
// @Tags ShareLinks
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param request body CreateShareLinkRequest true "Share link configuration"
// @Success 201 {object} ShareLinkResponse
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Failure 409 {object} map[string]interface{} "The note has a new key (code KEY_CHANGED)"
// @Router /notes/{id}/share-links [post]
func (h *ShareLinksHandler) CreateShareLink(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	ctx := context.Background()

	var req CreateShareLinkRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	if token, err := base64.RawURLEncoding.DecodeString(req.Token); err != nil || len(token) != 32 {
		return c.Status(400).JSON(fiber.Map{"error": "token is not 32 bytes of base64url"})
	}
	keyEnc, ok := decodeKey(req.KeyEncrypted)
	if !ok {
		return c.Status(400).JSON(fiber.Map{"error": errInvalidKey})
	}
	ownerLinkEnc, err := base64.StdEncoding.DecodeString(req.OwnerLinkEncrypted)
	if err != nil || len(ownerLinkEnc) != ownerLinkSize {
		return c.Status(400).JSON(fiber.Map{"error": "owner_link_encrypted is not a base64 encrypted link"})
	}
	proof, ok := decodeKey(req.AccessProof)
	if !ok {
		return c.Status(400).JSON(fiber.Map{"error": errInvalidProof})
	}
	if req.MaxUses != nil && *req.MaxUses < 1 {
		return c.Status(400).JSON(fiber.Map{"error": "max_uses must be at least 1"})
	}

	var expiresAt *time.Time
	if req.ExpiresIn != nil {
		duration, err := parseDuration(*req.ExpiresIn)
		if err != nil {
			return c.Status(400).JSON(fiber.Map{"error": "Invalid expires_in value"})
		}
		expiry := time.Now().Add(duration)
		expiresAt = &expiry
	}

	// Verify user owns the note
	var ownerCheck bool
	err = h.db.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM notes n
			JOIN workspaces w ON n.workspace_id = w.id
			WHERE n.id = $1 AND w.owner_id = $2 AND n.deleted_at IS NULL
		)`, noteID, userID).Scan(&ownerCheck)

	if err != nil || !ownerCheck {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	// Hash password if provided
	var passwordHash *string
	if req.Password != nil && *req.Password != "" {
		salt := make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			utils.LogRequestError(c, "CreateShareLink: failed to generate salt", err)
			return c.Status(500).JSON(fiber.Map{"error": "Failed to process password"})
		}
		hash := crypto.HashPassword(*req.Password, salt)
		passwordHash = &hash
	}

	// FOR SHARE waits for a key change in progress, then compares key_epoch with
	// its result, so a link never gets a key the note has just dropped.
	tokenHash := services.HashToken(req.Token)
	var linkID uuid.UUID
	var createdAt time.Time
	err = h.db.QueryRow(ctx, `
		INSERT INTO share_links (note_id, token_hash, key_encrypted, owner_link_encrypted, password_hash, expires_at, max_uses, created_by, access_proof)
		SELECT id, $2, $3, $4, $5, $6, $7, $8, $10 FROM notes
		WHERE id = $1 AND key_epoch = $9 AND deleted_at IS NULL
		FOR SHARE
		RETURNING id, created_at`,
		noteID, tokenHash, keyEnc, ownerLinkEnc, passwordHash, expiresAt, req.MaxUses, userID, req.KeyEpoch, proof).
		Scan(&linkID, &createdAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return keyChanged(c)
	}
	if err != nil {
		utils.LogRequestError(c, "CreateShareLink: failed to create share link", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to create share link"})
	}

	// Cache in Redis
	cacheData := services.ShareLinkCache{NoteID: noteID.String(), HasPassword: passwordHash != nil}
	if expiresAt != nil {
		cacheData.ExpiresAt = *expiresAt
	}
	if req.MaxUses != nil {
		cacheData.MaxUses = *req.MaxUses
	}

	if err := h.shareLinkService.CacheShareLink(ctx, tokenHash, cacheData); err != nil {
		// Log warning but don't fail the request
		utils.LogRequestError(c, "CreateShareLink: failed to cache share link", err)
	}

	h.auditLog(userID, "create_share_link", fiber.Map{"link_id": linkID, "note_id": noteID})

	response := ShareLinkResponse{
		ID:                 linkID.String(),
		NoteID:             noteID.String(),
		OwnerLinkEncrypted: &req.OwnerLinkEncrypted,
		AccessProof:        &req.AccessProof,
		MaxUses:            req.MaxUses,
		IsActive:           true,
		HasPassword:        passwordHash != nil,
		CreatedAt:          createdAt.Format(time.RFC3339),
	}
	if expiresAt != nil {
		expiryStr := expiresAt.Format(time.RFC3339)
		response.ExpiresAt = &expiryStr
	}

	return c.Status(201).JSON(response)
}

// GetNoteShareLinks godoc
// @Summary Get share links for a note
// @Description Get all share links for a specific note
// @Tags ShareLinks
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{} "Invalid note ID"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Router /notes/{id}/share-links [get]
func (h *ShareLinksHandler) GetNoteShareLinks(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	ctx := context.Background()

	// Verify user owns the note
	var ownerCheck bool
	err = h.db.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM notes n
			JOIN workspaces w ON n.workspace_id = w.id
			WHERE n.id = $1 AND w.owner_id = $2 AND n.deleted_at IS NULL
		)`, noteID, userID).Scan(&ownerCheck)

	if err != nil || !ownerCheck {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	// Get share links
	rows, err := h.db.Query(ctx, `
		SELECT id, owner_link_encrypted, access_proof, expires_at, max_uses, use_count, is_active,
			   password_hash IS NOT NULL as has_password, created_at, last_accessed_at
		FROM share_links
		WHERE note_id = $1
		ORDER BY created_at DESC`, noteID)

	if err != nil {
		utils.LogRequestError(c, "GetNoteShareLinks: failed to fetch share links", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch share links"})
	}
	defer rows.Close()

	links := []ShareLinkResponse{}
	for rows.Next() {
		var link ShareLinkResponse
		var linkID uuid.UUID
		var ownerLinkEnc, proof []byte
		var expiresAt, lastAccessedAt *time.Time
		var createdAt time.Time

		if err := rows.Scan(&linkID, &ownerLinkEnc, &proof, &expiresAt, &link.MaxUses,
			&link.UseCount, &link.IsActive, &link.HasPassword, &createdAt, &lastAccessedAt); err != nil {
			continue
		}

		link.ID = linkID.String()
		link.NoteID = noteID.String()
		link.OwnerLinkEncrypted = encodeKey(ownerLinkEnc)
		link.AccessProof = encodeKey(proof)
		link.CreatedAt = createdAt.Format(time.RFC3339)

		if expiresAt != nil {
			expiryStr := expiresAt.Format(time.RFC3339)
			link.ExpiresAt = &expiryStr
		}
		if lastAccessedAt != nil {
			accessedStr := lastAccessedAt.Format(time.RFC3339)
			link.LastAccessedAt = &accessedStr
		}

		links = append(links, link)
	}

	return c.JSON(fiber.Map{"share_links": links})
}

// GetAllUserShareLinks godoc
// @Summary Get all user's share links
// @Description Get all share links created by the current user across all notes
// @Tags ShareLinks
// @Produce json
// @Security BearerAuth
// @Success 200 {object} map[string]interface{}
// @Router /share-links [get]
func (h *ShareLinksHandler) GetAllUserShareLinks(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	ctx := context.Background()

	rows, err := h.db.Query(ctx, `
		SELECT sl.id, sl.note_id, n.title_encrypted, k.key_encrypted, n.key_epoch,
			   sl.expires_at, sl.max_uses, sl.use_count, sl.is_active,
			   sl.password_hash IS NOT NULL as has_password,
			   sl.created_at, sl.last_accessed_at
		FROM share_links sl
		JOIN notes n ON sl.note_id = n.id
		LEFT JOIN note_keys k ON k.note_id = n.id AND k.user_id = $1 AND k.key_epoch = n.key_epoch
		WHERE sl.created_by = $1 AND n.deleted_at IS NULL
		ORDER BY sl.created_at DESC`, userID)

	if err != nil {
		utils.LogRequestError(c, "GetAllUserShareLinks: failed to fetch share links", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch share links"})
	}
	defer rows.Close()

	links := []fiber.Map{}
	for rows.Next() {
		var linkID, noteID uuid.UUID
		var titleEncrypted, noteKeyEnc []byte
		var expiresAt, lastAccessedAt *time.Time
		var maxUses *int
		var useCount, keyEpoch int
		var isActive, hasPassword bool
		var createdAt time.Time

		if err := rows.Scan(&linkID, &noteID, &titleEncrypted, &noteKeyEnc, &keyEpoch,
			&expiresAt, &maxUses, &useCount, &isActive, &hasPassword,
			&createdAt, &lastAccessedAt); err != nil {
			continue
		}

		// The server can't read titles, so the client decrypts this like the
		// notes list (#878)
		linkData := fiber.Map{
			"id":                 linkID.String(),
			"note_id":            noteID.String(),
			"title_encrypted":    titleEncrypted,
			"note_key_encrypted": encodeKey(noteKeyEnc),
			"note_key_epoch":     keyEpoch,
			"use_count":          useCount,
			"is_active":          isActive,
			"has_password":       hasPassword,
			"created_at":         createdAt.Format(time.RFC3339),
		}

		if expiresAt != nil {
			linkData["expires_at"] = expiresAt.Format(time.RFC3339)
		}
		if maxUses != nil {
			linkData["max_uses"] = *maxUses
		}
		if lastAccessedAt != nil {
			linkData["last_accessed_at"] = lastAccessedAt.Format(time.RFC3339)
		}

		links = append(links, linkData)
	}

	return c.JSON(fiber.Map{"share_links": links})
}

// RevokeShareLinkRequest may carry a new key for the note, so that whoever had
// the link can't decrypt what is written later.
type RevokeShareLinkRequest struct {
	Rotation *KeyRotation `json:"rotation,omitempty"`
}

// RevokeShareLink stops a link from working and, when the browser sends a
// rotation, gives the note a new key in the same transaction. Without one only
// the link is revoked: an owner who can't decrypt the note any more must still
// be able to do that.
//
// @Summary Revoke a share link
// @Description Revoke a share link by its ID and optionally give the note a new key
// @Tags ShareLinks
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Share link ID"
// @Param request body RevokeShareLinkRequest false "New key for the note"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Share link not found"
// @Failure 409 {object} map[string]interface{} "The note or its links changed (code NOTE_CHANGED); nothing was revoked"
// @Router /share-links/{id}/revoke [post]
func (h *ShareLinksHandler) RevokeShareLink(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	linkID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid share link ID"})
	}
	var req RevokeShareLinkRequest
	if len(c.Body()) > 0 {
		if err := c.BodyParser(&req); err != nil {
			return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
		}
	}
	var rotation *decodedRotation
	if req.Rotation != nil {
		if rotation, err = req.Rotation.decode(); err != nil {
			return c.Status(400).JSON(fiber.Map{"error": err.Error()})
		}
	}

	ctx := context.Background()
	failed := func(err error) error {
		utils.LogRequestError(c, "RevokeShareLink: failed to revoke share link", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to revoke share link"})
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return failed(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Lock the note before the link, the order CreateShareLink uses
	var noteID uuid.UUID
	var version int
	err = tx.QueryRow(ctx, `
		SELECT n.id, n.version
		FROM notes n
		JOIN share_links sl ON sl.note_id = n.id
		WHERE sl.id = $1 AND sl.created_by = $2
		FOR UPDATE OF n`, linkID, userID).Scan(&noteID, &version)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(404).JSON(fiber.Map{"error": "Share link not found"})
	}
	if err != nil {
		return failed(err)
	}

	var tokenHash string
	if err := tx.QueryRow(ctx, `
		UPDATE share_links
		SET is_active = false, key_encrypted = NULL, owner_link_encrypted = NULL, access_proof = NULL
		WHERE id = $1
		RETURNING token_hash`, linkID).Scan(&tokenHash); err != nil {
		return failed(err)
	}

	if rotation != nil {
		err := rotateNoteKey(ctx, tx, noteID, userID, version, rotation)
		if errors.Is(err, errNoteChanged) {
			return noteChanged(c)
		}
		if err != nil {
			return failed(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return failed(err)
	}

	if err := h.shareLinkService.InvalidateShareLink(ctx, tokenHash); err != nil {
		utils.LogRequestError(c, "RevokeShareLink: failed to invalidate cache", err)
	}

	h.auditLog(userID, "revoke_share_link", fiber.Map{"link_id": linkID})

	return c.JSON(fiber.Map{"message": "Share link revoked"})
}

// UpdateShareLinkRequest sets a new expiry, counted from now.
type UpdateShareLinkRequest struct {
	ExpiresIn string `json:"expires_in" validate:"required"` // "1h", "24h", "7d" or "30d"
}

// UpdateShareLink godoc
// @Summary Change when a share link expires
// @Tags ShareLinks
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Share link ID"
// @Param request body UpdateShareLinkRequest true "New expiry"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Share link not found or revoked"
// @Router /share-links/{id} [put]
func (h *ShareLinksHandler) UpdateShareLink(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	linkID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid share link ID"})
	}
	ctx := context.Background()

	var req UpdateShareLinkRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	duration, err := parseDuration(req.ExpiresIn)
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid expires_in value"})
	}

	var tokenHash string
	err = h.db.QueryRow(ctx, `
		UPDATE share_links
		SET expires_at = $3
		WHERE id = $1 AND created_by = $2 AND is_active
		RETURNING token_hash`, linkID, userID, time.Now().Add(duration)).Scan(&tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(404).JSON(fiber.Map{"error": "Share link not found"})
	}
	if err != nil {
		utils.LogRequestError(c, "UpdateShareLink: failed to update share link", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to update share link"})
	}

	// Drop the cached copy so the next access reads the new values
	if err := h.shareLinkService.InvalidateShareLink(ctx, tokenHash); err != nil {
		utils.LogRequestError(c, "UpdateShareLink: failed to invalidate cache", err)
	}

	h.auditLog(userID, "update_share_link", fiber.Map{"link_id": linkID})

	return c.JSON(fiber.Map{"message": "Share link updated"})
}

// Helper functions

func parseDuration(str string) (time.Duration, error) {
	switch str {
	case "1h":
		return time.Hour, nil
	case "24h", "1d":
		return 24 * time.Hour, nil
	case "7d":
		return 7 * 24 * time.Hour, nil
	case "30d":
		return 30 * 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("invalid duration: %s", str)
	}
}

// GetSharedNote returns a shared note's ciphertext and its key, encrypted with
// the link secret. ShareLinkMiddleware has already checked the token, expiry,
// use count and password. Nothing about the owner is returned (#876).
//
// @Summary Access a note via share link (public endpoint)
// @Description Get an encrypted note via share link token. For a password-protected link, POST {"password": "..."}.
// @Tags ShareLinks
// @Produce json
// @Param token path string true "Share link token"
// @Success 200 {object} map[string]interface{}
// @Failure 401 {object} map[string]interface{} "Password missing or wrong"
// @Failure 403 {object} map[string]interface{} "Link expired, revoked or used up"
// @Failure 404 {object} map[string]interface{} "Share link not found"
// @Router /share/{token} [get]
// @Router /share/{token} [post]
func (h *ShareLinksHandler) GetSharedNote(c *fiber.Ctx) error {
	// Share link validation is handled by middleware
	noteID := c.Locals("share_link_note_id").(uuid.UUID)
	tokenHash := c.Locals("share_link_token_hash").(string)

	// One query, so the key always fits the ciphertext
	var titleEnc, contentEnc, keyEnc []byte
	var createdAt, updatedAt time.Time
	err := h.db.QueryRow(context.Background(), `
		SELECT n.title_encrypted, n.content_encrypted, sl.key_encrypted, n.created_at, n.updated_at
		FROM share_links sl
		JOIN notes n ON n.id = sl.note_id
		WHERE sl.token_hash = $1 AND sl.is_active AND n.id = $2 AND n.deleted_at IS NULL`, tokenHash, noteID).
		Scan(&titleEnc, &contentEnc, &keyEnc, &createdAt, &updatedAt)

	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	// Anyone with the link can call this, so nothing about the owner goes in
	// the response: no email, name or user ID (#876)
	c.Set(fiber.HeaderCacheControl, "no-store")
	return c.JSON(fiber.Map{
		"title_encrypted":   titleEnc,
		"content_encrypted": contentEnc,
		"key_encrypted":     encodeKey(keyEnc),
		"created_at":        createdAt.Format(time.RFC3339),
		"updated_at":        updatedAt.Format(time.RFC3339),
	})
}

func (h *ShareLinksHandler) auditLog(userID uuid.UUID, action string, metadata fiber.Map) {
	ctx := context.Background()

	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return
	}

	// audit_log has a jsonb metadata column; there is no metadata_encrypted,
	// so this insert used to fail and nothing was recorded
	if _, err := h.db.Exec(ctx, `
		INSERT INTO audit_log (user_id, action, resource_type, metadata)
		VALUES ($1, $2, $3, $4)`,
		userID, action, "share_link", string(metadataJSON),
	); err != nil {
		metrics.IncrementError("audit_log", "share_link")
	}
}
