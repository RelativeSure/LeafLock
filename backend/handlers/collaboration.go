package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"leaflock/database"
	"leaflock/metrics"
	"leaflock/utils"
)

// CollaborationHandler shares notes with other accounts. The owner's browser
// encrypts the note key for the other person's public key (#837).
type CollaborationHandler struct {
	noteChangeListener
	db                  database.Database
	notificationService ShareNotificationService
}

// ShareNotificationService defines the minimal notification functionality used by the handler.
type ShareNotificationService interface {
	CheckUserEmailPreference(ctx context.Context, userID, preferenceType string) (bool, error)
	SendNoteSharedNotification(ctx context.Context, recipientEmail, recipientName, senderName, permission string) error
}

// NewCollaborationHandler creates a new collaboration handler.
func NewCollaborationHandler(db database.Database, notificationService ShareNotificationService) *CollaborationHandler {
	return &CollaborationHandler{db: db, notificationService: notificationService}
}

// RecipientRequest names the person to share a note with.
type RecipientRequest struct {
	UserEmail string `json:"user_email" validate:"required,email"`
}

// RecipientResponse holds what the owner's browser needs to encrypt a note key
// for someone.
type RecipientResponse struct {
	UserID    string `json:"user_id"`
	UserEmail string `json:"user_email"`
	PublicKey string `json:"public_key"`
	// The public key the owner used for this person before, encrypted with the
	// owner's account key; null the first time
	ContactKeyEncrypted *string `json:"contact_key_encrypted"`
}

// ShareNoteRequest gives someone access to a note.
type ShareNoteRequest struct {
	UserEmail          string `json:"user_email" validate:"required,email"`
	Permission         string `json:"permission" validate:"required,oneof=read write"`
	KeyEncrypted       string `json:"key_encrypted" validate:"required"`        // the note key, encrypted for the recipient's public key
	RecipientPublicKey string `json:"recipient_public_key" validate:"required"` // the public key it was encrypted for
	SenderPublicKey    string `json:"sender_public_key" validate:"required"`    // the owner's public key, whose private key encrypted it
	KeyEpoch           int    `json:"key_epoch" validate:"required"`            // which note key
	// recipient_public_key encrypted with the owner's account key, to compare next time
	ContactKeyEncrypted string `json:"contact_key_encrypted" validate:"required"`
	// recipient_public_key again, encrypted for this note and note key; see collaborations.access_proof
	AccessProof string `json:"access_proof" validate:"required"`
}

// CollaborationResponse is a person the owner shares a note with.
type CollaborationResponse struct {
	ID         string  `json:"id"`
	NoteID     string  `json:"note_id"`
	UserID     string  `json:"user_id"`
	UserEmail  string  `json:"user_email"`
	Permission string  `json:"permission"`
	PublicKey  *string `json:"public_key"`
	CreatedAt  string  `json:"created_at"`
	// The public key the owner used, encrypted with the owner's account key
	ContactKeyEncrypted *string `json:"contact_key_encrypted"`
	AccessProof         *string `json:"access_proof"`
}

// LostAccessResponse is a person who lost access to a note by resetting their password.
type LostAccessResponse struct {
	UserID     string `json:"user_id"`
	UserEmail  string `json:"user_email"`
	Permission string `json:"permission"` // what they could do before
}

func validPermission(permission string) bool { return permission == "read" || permission == "write" }

func (h *CollaborationHandler) ownsNote(ctx context.Context, noteID, userID uuid.UUID) bool {
	var owns bool
	err := h.db.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM notes n
			JOIN workspaces w ON n.workspace_id = w.id
			WHERE n.id = $1 AND w.owner_id = $2 AND n.deleted_at IS NULL
		)`, noteID, userID).Scan(&owns)
	return err == nil && owns
}

// findRecipient looks up the account to share with. When it returns no error
// but sent is true, it has already answered the request.
func (h *CollaborationHandler) findRecipient(c *fiber.Ctx, ctx context.Context, email string, userID uuid.UUID) (id uuid.UUID, publicKey []byte, sent bool, err error) {
	lookup := h.db.QueryRow(ctx, `
		SELECT id, public_key FROM users
		WHERE lower(email_plaintext) = lower(trim($1)) AND deleted_at IS NULL`, email).Scan(&id, &publicKey)
	switch {
	case errors.Is(lookup, pgx.ErrNoRows):
		return id, nil, true, c.Status(404).JSON(fiber.Map{"error": "No account with that email address", "code": "USER_NOT_FOUND"})
	case lookup != nil:
		utils.LogRequestError(c, "findRecipient: lookup failed", lookup)
		return id, nil, true, c.Status(500).JSON(fiber.Map{"error": "Failed to look up the account"})
	case id == userID:
		return id, nil, true, c.Status(400).JSON(fiber.Map{"error": "Cannot share note with yourself"})
	case len(publicKey) == 0:
		return id, nil, true, c.Status(409).JSON(fiber.Map{"error": "This person has to sign in once before you can share with them", "code": "NO_KEYS"})
	}
	return id, publicKey, false, nil
}

// FindRecipient returns the public key of the account with an email address.
// This tells a signed-in user whether the address has an account; sharing can't
// work without that, and CollaborationLimiter slows down guessing (#837).
//
// @Summary Find the person to share a note with
// @Tags Collaboration
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param request body RecipientRequest true "Email address"
// @Success 200 {object} RecipientResponse
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Note not found, or no account (code USER_NOT_FOUND)"
// @Failure 409 {object} map[string]interface{} "The person has no keys yet (code NO_KEYS)"
// @Router /notes/{id}/share/recipient [post]
func (h *CollaborationHandler) FindRecipient(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}
	var req RecipientRequest
	if err := c.BodyParser(&req); err != nil || strings.TrimSpace(req.UserEmail) == "" {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	ctx := context.Background()
	if !h.ownsNote(ctx, noteID, userID) {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}
	id, publicKey, sent, err := h.findRecipient(c, ctx, req.UserEmail, userID)
	if sent {
		return err
	}
	var contactKey []byte
	err = h.db.QueryRow(ctx, `
		SELECT public_key_encrypted FROM contact_keys
		WHERE user_id = $1 AND contact_id = $2`, userID, id).Scan(&contactKey)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		utils.LogRequestError(c, "FindRecipient: failed to read the remembered key", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to look up the account"})
	}
	return c.JSON(RecipientResponse{
		ContactKeyEncrypted: encodeKey(contactKey),
		UserID:              id.String(),
		UserEmail:           strings.TrimSpace(req.UserEmail),
		PublicKey:           base64.StdEncoding.EncodeToString(publicKey),
	})
}

// ShareNote gives another account access to a note the user owns.
//
// @Summary Share a note with another user
// @Description Share a note by email. The browser encrypts the note key for the public key from /notes/{id}/share/recipient.
// @Tags Collaboration
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param request body ShareNoteRequest true "Share request data"
// @Success 201 {object} map[string]interface{} "Note shared successfully"
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Note not found, or no account (code USER_NOT_FOUND)"
// @Failure 409 {object} map[string]interface{} "Already shared (code ALREADY_SHARED), or the note or the person has a new key (code KEY_CHANGED)"
// @Router /notes/{id}/share [post]
func (h *CollaborationHandler) ShareNote(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	var req ShareNoteRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	if !validPermission(req.Permission) {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid permission"})
	}
	key, ok := decodePersonKey(req.KeyEncrypted)
	if !ok {
		return c.Status(400).JSON(fiber.Map{"error": errInvalidKey})
	}
	recipientKey, err := base64.StdEncoding.DecodeString(req.RecipientPublicKey)
	if err != nil || len(recipientKey) != publicKeySize {
		return c.Status(400).JSON(fiber.Map{"error": "recipient_public_key is not a base64 public key"})
	}
	senderKey, err := base64.StdEncoding.DecodeString(req.SenderPublicKey)
	if err != nil || len(senderKey) != publicKeySize {
		return c.Status(400).JSON(fiber.Map{"error": "sender_public_key is not a base64 public key"})
	}
	contactKey, ok := decodeKey(req.ContactKeyEncrypted)
	if !ok {
		return c.Status(400).JSON(fiber.Map{"error": errInvalidContactKey})
	}
	proof, ok := decodeKey(req.AccessProof)
	if !ok {
		return c.Status(400).JSON(fiber.Map{"error": errInvalidProof})
	}

	ctx := context.Background()
	if !h.ownsNote(ctx, noteID, userID) {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}
	targetUserID, _, sent, err := h.findRecipient(c, ctx, req.UserEmail, userID)
	if sent {
		return err
	}

	// One statement, so nobody gets access without the key. FOR SHARE waits for
	// a key change in progress and then compares with its result. The owner's
	// key can be outdated too: a tab from before a password reset.
	var collaborationID uuid.UUID
	err = h.db.QueryRow(ctx, `
		WITH note AS (
			SELECT n.id, n.key_epoch FROM notes n
			WHERE n.id = $1 AND n.key_epoch = $2 AND n.deleted_at IS NULL
			  AND EXISTS (SELECT 1 FROM users u WHERE u.id = $3 AND u.public_key = $4)
			  AND EXISTS (SELECT 1 FROM users u WHERE u.id = $6 AND u.public_key = $8)
			FOR SHARE OF n
		), note_key AS (
			INSERT INTO note_keys (note_id, user_id, key_epoch, key_encrypted, sender_public_key)
			SELECT id, $3, key_epoch, $5, $8 FROM note
			ON CONFLICT (note_id, user_id, key_epoch) DO UPDATE
			SET key_encrypted = EXCLUDED.key_encrypted, sender_public_key = EXCLUDED.sender_public_key
		), contact_key AS (
			INSERT INTO contact_keys (user_id, contact_id, public_key_encrypted)
			SELECT $6, $3, $9 FROM note
			ON CONFLICT (user_id, contact_id) DO UPDATE SET public_key_encrypted = EXCLUDED.public_key_encrypted
		), regained AS (
			DELETE FROM lost_access WHERE user_id = $3 AND note_id IN (SELECT id FROM note)
		)
		INSERT INTO collaborations (note_id, user_id, permission, access_proof)
		SELECT id, $3, $7, $10 FROM note
		RETURNING id`, noteID, req.KeyEpoch, targetUserID, recipientKey, key, userID, req.Permission, senderKey, contactKey, proof).Scan(&collaborationID)

	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return keyChanged(c)
	case errors.As(err, &pgErr) && pgErr.Code == "23505":
		return c.Status(409).JSON(fiber.Map{"error": "Note already shared with this user", "code": "ALREADY_SHARED"})
	case err != nil:
		utils.LogRequestError(c, "ShareNote: failed to share the note", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to share note"})
	}

	// Log the action
	h.auditLog(userID, "share_note", fiber.Map{
		"note_id":     noteID,
		"target_user": targetUserID,
		"permission":  req.Permission,
	})

	// Send email notification if user has it enabled
	if h.notificationService != nil {
		go h.sendShareNotification(context.Background(), req, userID, targetUserID)
	}

	return c.Status(201).JSON(fiber.Map{
		"message":          "Note shared successfully",
		"collaboration_id": collaborationID,
	})
}

func (h *CollaborationHandler) sendShareNotification(ctx context.Context, req ShareNoteRequest, userID, targetUserID uuid.UUID) {
	if h.notificationService == nil {
		return
	}

	enabled, err := h.notificationService.CheckUserEmailPreference(ctx, targetUserID.String(), "note_shared")
	if err != nil || !enabled {
		return
	}

	var senderName string
	if err := h.db.QueryRow(ctx, `SELECT COALESCE(display_name, email_plaintext) FROM users WHERE id = $1`, userID).Scan(&senderName); err != nil {
		senderName = "LeafLock user"
	}

	var recipientName string
	if err := h.db.QueryRow(ctx, `SELECT COALESCE(display_name, email_plaintext) FROM users WHERE id = $1`, targetUserID).Scan(&recipientName); err != nil {
		recipientName = req.UserEmail
	}

	_ = h.notificationService.SendNoteSharedNotification(
		ctx,
		req.UserEmail,
		recipientName,
		senderName,
		req.Permission,
	)
}

// GetCollaborators lists the people a note is shared with, for its owner. Their
// public keys let the browser encrypt a new note key for them. lost_access lists
// those who lost access by resetting their password.
//
// @Summary Get note collaborators
// @Description Get the users the owner has shared a note with
// @Tags Collaboration
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Success 200 {object} map[string]interface{} "List of collaborators"
// @Failure 400 {object} map[string]interface{} "Invalid note ID"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Router /notes/{id}/collaborators [get]
func (h *CollaborationHandler) GetCollaborators(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}

	ctx := context.Background()
	if !h.ownsNote(ctx, noteID, userID) {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}

	failed := func(err error) error {
		utils.LogRequestError(c, "GetCollaborators: failed to fetch collaborators", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch collaborators"})
	}
	rows, err := h.db.Query(ctx, `
		SELECT c.id, c.user_id, u.email_plaintext, c.permission, u.public_key, c.created_at, k.public_key_encrypted, c.access_proof
		FROM collaborations c
		JOIN users u ON c.user_id = u.id
		LEFT JOIN contact_keys k ON k.user_id = $2 AND k.contact_id = c.user_id
		WHERE c.note_id = $1
		ORDER BY c.created_at ASC`, noteID, userID)
	if err != nil {
		return failed(err)
	}
	defer rows.Close()

	collaborators := []CollaborationResponse{}
	for rows.Next() {
		collab := CollaborationResponse{NoteID: noteID.String()}
		var id, collaboratorID uuid.UUID
		var publicKey, contactKey, proof []byte
		var createdAt time.Time
		if err := rows.Scan(&id, &collaboratorID, &collab.UserEmail, &collab.Permission, &publicKey, &createdAt, &contactKey, &proof); err != nil {
			return failed(err)
		}
		collab.ID = id.String()
		collab.UserID = collaboratorID.String()
		collab.PublicKey = encodeKey(publicKey)
		collab.ContactKeyEncrypted = encodeKey(contactKey)
		collab.AccessProof = encodeKey(proof)
		collab.CreatedAt = createdAt.Format(time.RFC3339)
		collaborators = append(collaborators, collab)
	}
	if err := rows.Err(); err != nil {
		return failed(err)
	}

	rows.Close()

	lostRows, err := h.db.Query(ctx, `
		SELECT l.user_id, u.email_plaintext, l.permission
		FROM lost_access l
		JOIN users u ON u.id = l.user_id
		WHERE l.note_id = $1
		ORDER BY u.email_plaintext`, noteID)
	if err != nil {
		return failed(err)
	}
	defer lostRows.Close()
	lost := []LostAccessResponse{}
	for lostRows.Next() {
		var id uuid.UUID
		var person LostAccessResponse
		if err := lostRows.Scan(&id, &person.UserEmail, &person.Permission); err != nil {
			return failed(err)
		}
		person.UserID = id.String()
		lost = append(lost, person)
	}
	if err := lostRows.Err(); err != nil {
		return failed(err)
	}

	return c.JSON(fiber.Map{"collaborators": collaborators, "lost_access": lost})
}

// GetLostAccess lists the user's notes that someone lost access to, so an open
// tab can find out without loading every note.
//
// @Summary List the user's notes that someone lost access to
// @Tags Collaboration
// @Produce json
// @Security BearerAuth
// @Success 200 {object} map[string]interface{} "note_ids"
// @Router /notes/lost-access [get]
func (h *CollaborationHandler) GetLostAccess(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	ids := []uuid.UUID{}
	err := h.db.QueryRow(context.Background(), `
		SELECT COALESCE(array_agg(DISTINCT l.note_id), '{}')
		FROM lost_access l
		JOIN notes n ON n.id = l.note_id AND n.deleted_at IS NULL
		JOIN workspaces w ON w.id = n.workspace_id
		WHERE w.owner_id = $1`, userID).Scan(&ids)
	if err != nil {
		utils.LogRequestError(c, "GetLostAccess: query failed", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch lost access"})
	}
	return c.JSON(fiber.Map{"note_ids": ids})
}

// DismissLostAccess removes someone from the note's lost_access list. They had
// no access any more, so the note keeps its key.
//
// @Summary Dismiss that someone lost access to a note
// @Description For the owner, when a user lost access by resetting their password and shouldn't get it back
// @Tags Collaboration
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param userId path string true "User ID"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{} "Invalid note or user ID"
// @Failure 404 {object} map[string]interface{} "Note not found"
// @Router /notes/{id}/lost-access/{userId} [delete]
func (h *CollaborationHandler) DismissLostAccess(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}
	personID, err := uuid.Parse(c.Params("userId"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid user ID"})
	}
	ctx := context.Background()
	if !h.ownsNote(ctx, noteID, userID) {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}
	if _, err := h.db.Exec(ctx, `DELETE FROM lost_access WHERE note_id = $1 AND user_id = $2`, noteID, personID); err != nil {
		utils.LogRequestError(c, "DismissLostAccess: failed to delete the row", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to dismiss"})
	}
	return c.JSON(fiber.Map{"message": "Dismissed"})
}

// UpdateCollaboratorRequest changes what a collaborator may do.
type UpdateCollaboratorRequest struct {
	Permission string `json:"permission" validate:"required,oneof=read write"`
}

// UpdateCollaborator changes a collaborator's permission. The key stays the
// same: both permissions can read the note.
//
// @Summary Change a collaborator's permission
// @Tags Collaboration
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param userId path string true "User ID"
// @Param request body UpdateCollaboratorRequest true "New permission"
// @Success 200 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Note or collaborator not found"
// @Router /notes/{id}/collaborators/{userId} [put]
func (h *CollaborationHandler) UpdateCollaborator(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}
	collaboratorID, err := uuid.Parse(c.Params("userId"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid user ID"})
	}
	var req UpdateCollaboratorRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	if !validPermission(req.Permission) {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid permission"})
	}

	ctx := context.Background()
	if !h.ownsNote(ctx, noteID, userID) {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}
	result, err := h.db.Exec(ctx, `
		UPDATE collaborations SET permission = $3
		WHERE note_id = $1 AND user_id = $2`, noteID, collaboratorID, req.Permission)
	if err != nil {
		utils.LogRequestError(c, "UpdateCollaborator: failed to change the permission", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to change the permission"})
	}
	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Collaborator not found"})
	}
	h.announceChange(noteID)

	h.auditLog(userID, "update_collaborator", fiber.Map{
		"note_id":     noteID,
		"target_user": collaboratorID,
		"permission":  req.Permission,
	})
	return c.JSON(fiber.Map{"message": "Permission changed"})
}

// RemoveCollaboratorRequest may carry a new key for the note, so that the
// removed person can't decrypt what is written later.
type RemoveCollaboratorRequest struct {
	Rotation *KeyRotation `json:"rotation,omitempty"`
}

// RemoveCollaborator takes away someone's access and, when the owner's browser
// sends a rotation, gives the note a new key in the same transaction. A
// collaborator may remove themselves, without a rotation.
//
// @Summary Remove collaborator from note
// @Description The owner removes a user, optionally with a new note key, or a user leaves a note shared with them
// @Tags Collaboration
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Note ID"
// @Param userId path string true "User ID to remove"
// @Param request body RemoveCollaboratorRequest false "New key for the note"
// @Success 200 {object} map[string]interface{} "Collaborator removed successfully"
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 404 {object} map[string]interface{} "Note or collaborator not found"
// @Failure 409 {object} map[string]interface{} "The note or who it is shared with changed (code NOTE_CHANGED); nobody was removed"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /notes/{id}/collaborators/{userId}/remove [post]
func (h *CollaborationHandler) RemoveCollaborator(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	noteID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid note ID"})
	}
	collaboratorID, err := uuid.Parse(c.Params("userId"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid user ID"})
	}
	var req RemoveCollaboratorRequest
	if len(c.Body()) > 0 {
		if err := c.BodyParser(&req); err != nil {
			return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
		}
	}
	leaving := collaboratorID == userID
	var rotation *decodedRotation
	if req.Rotation != nil {
		if leaving {
			return c.Status(400).JSON(fiber.Map{"error": "Only the owner can change the note key"})
		}
		if rotation, err = req.Rotation.decode(); err != nil {
			return c.Status(400).JSON(fiber.Map{"error": err.Error()})
		}
	}

	ctx := context.Background()
	failed := func(err error) error {
		utils.LogRequestError(c, "RemoveCollaborator: failed to remove collaborator", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to remove collaborator"})
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return failed(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var version int
	err = tx.QueryRow(ctx, `
		SELECT n.version FROM notes n
		JOIN workspaces w ON n.workspace_id = w.id
		WHERE n.id = $1 AND (w.owner_id = $2 OR $3)
		FOR UPDATE OF n`, noteID, userID, leaving).Scan(&version)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(404).JSON(fiber.Map{"error": "Note not found"})
	}
	if err != nil {
		return failed(err)
	}

	result, err := tx.Exec(ctx, `
		DELETE FROM collaborations
		WHERE note_id = $1 AND user_id = $2`, noteID, collaboratorID)
	if err != nil {
		return failed(err)
	}
	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Collaboration not found"})
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM note_keys
		WHERE note_id = $1 AND user_id = $2`, noteID, collaboratorID); err != nil {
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
	h.announceChange(noteID)

	// Log the action
	h.auditLog(userID, "remove_collaborator", fiber.Map{
		"note_id":     noteID,
		"target_user": collaboratorID,
	})

	return c.JSON(fiber.Map{"message": "Collaborator removed successfully"})
}

// GetSharedNotes godoc
// @Summary Get shared notes
// @Description Get all notes shared with the authenticated user
// @Tags Collaboration
// @Produce json
// @Security BearerAuth
// @Success 200 {object} map[string]interface{} "List of shared notes"
// @Failure 500 {object} map[string]interface{} "Internal server error"
// @Router /collaborations [get]
func (h *CollaborationHandler) GetSharedNotes(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	failed := func(err error) error {
		utils.LogRequestError(c, "GetSharedNotes: failed to fetch shared notes", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch shared notes"})
	}
	rows, err := h.db.Query(context.Background(), `
		SELECT n.id, n.title_encrypted, n.content_encrypted, n.created_at, n.updated_at, n.version, n.key_epoch,
		       k.key_encrypted, k.sender_public_key, c.permission, u.email_plaintext
		FROM collaborations c
		JOIN notes n ON n.id = c.note_id
		JOIN workspaces w ON n.workspace_id = w.id
		JOIN users u ON w.owner_id = u.id
		LEFT JOIN note_keys k ON k.note_id = n.id AND k.user_id = c.user_id AND k.key_epoch = n.key_epoch
		WHERE c.user_id = $1 AND n.deleted_at IS NULL
		ORDER BY n.updated_at DESC`, userID)
	if err != nil {
		return failed(err)
	}
	defer rows.Close()

	notes := []fiber.Map{}
	for rows.Next() {
		var id uuid.UUID
		var titleEnc, contentEnc, keyEnc, senderKey []byte
		var createdAt, updatedAt time.Time
		var version, keyEpoch int
		var permission, ownerEmail string

		if err := rows.Scan(&id, &titleEnc, &contentEnc, &createdAt, &updatedAt, &version, &keyEpoch,
			&keyEnc, &senderKey, &permission, &ownerEmail); err != nil {
			return failed(err)
		}

		notes = append(notes, fiber.Map{
			"id":                 id,
			"title_encrypted":    base64.StdEncoding.EncodeToString(titleEnc),
			"content_encrypted":  base64.StdEncoding.EncodeToString(contentEnc),
			"key_encrypted":      encodeKey(keyEnc),
			"sender_public_key":  encodeKey(senderKey),
			"key_epoch":          keyEpoch,
			"version":            version,
			"created_at":         createdAt,
			"updated_at":         updatedAt,
			"encryption_version": defaultEncryptionVersion,
			"permission":         permission,
			"owner_email":        ownerEmail,
			"is_shared":          true,
		})
	}
	if err := rows.Err(); err != nil {
		return failed(err)
	}

	return c.JSON(fiber.Map{"notes": notes})
}

func (h *CollaborationHandler) auditLog(userID uuid.UUID, action string, metadata fiber.Map) {
	ctx := context.Background()

	metadataJSON, err := json.Marshal(metadata)
	if err != nil {
		return
	}

	// metadata is jsonb; the old metadata_encrypted column doesn't exist, so
	// this insert used to fail and nothing was recorded (#877)
	if _, err := h.db.Exec(ctx, `
		INSERT INTO audit_log (user_id, action, resource_type, metadata)
		VALUES ($1, $2, $3, $4)`,
		userID, action, "collaboration", string(metadataJSON),
	); err != nil {
		metrics.IncrementError("audit_log", "collaboration")
	}
}
