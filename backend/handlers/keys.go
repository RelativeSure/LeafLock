package handlers

import (
	"context"
	"encoding/base64"
	"errors"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"leaflock/utils"
)

// encryptedKeySize is a 32-byte key encrypted in the browser with
// XChaCha20-Poly1305: 24-byte nonce, key, 16-byte tag.
const encryptedKeySize = 24 + 32 + 16

const errInvalidKey = "key_encrypted is not a base64 encrypted key"

// decodeKey decodes an encrypted key and checks its size. The server can't
// check more than that: it never has the key that decrypts it.
func decodeKey(encoded string) ([]byte, bool) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	return key, err == nil && len(key) == encryptedKeySize
}

// encodeKey returns the key as base64, or nil (JSON null) when there is none.
func encodeKey(key []byte) *string {
	if len(key) == 0 {
		return nil
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	return &encoded
}

// AccountKeysRequest sets the account key.
type AccountKeysRequest struct {
	AccountKeyEncrypted string `json:"account_key_encrypted" validate:"required"`
}

// AccountKeysResponse holds the account key, or null before the first login.
type AccountKeysResponse struct {
	AccountKeyEncrypted *string `json:"account_key_encrypted"`
}

// GetKeys returns the account key, encrypted with the user's password-derived
// key. The browser needs it to unlock.
//
// @Summary Get the encrypted account key
// @Tags Account
// @Security BearerAuth
// @Produce json
// @Success 200 {object} AccountKeysResponse
// @Failure 401 {object} map[string]interface{} "Unauthorized"
// @Failure 500 {object} map[string]interface{} "Server error"
// @Router /account/keys [get]
func (h *AccountHandler) GetKeys(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	var key []byte
	err := h.db.QueryRow(context.Background(),
		`SELECT account_key_encrypted FROM users WHERE id = $1`, userID).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(401).JSON(fiber.Map{"error": "Unauthorized"})
	}
	if err != nil {
		utils.LogRequestError(c, "GetKeys: failed to read the account key", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to read the account key"})
	}
	return c.JSON(AccountKeysResponse{AccountKeyEncrypted: encodeKey(key)})
}

// SetKeys stores the account key the browser made at the first login. It never
// replaces one: every note key is encrypted with it, so that would make all
// notes unreadable.
//
// @Summary Set the encrypted account key
// @Description Stores the account key once; 409 if the account already has one
// @Tags Account
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body AccountKeysRequest true "Account key, encrypted in the browser"
// @Success 201 {object} AccountKeysResponse
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 401 {object} map[string]interface{} "Unauthorized"
// @Failure 409 {object} map[string]interface{} "The account already has a key"
// @Failure 500 {object} map[string]interface{} "Server error"
// @Router /account/keys [put]
func (h *AccountHandler) SetKeys(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	var req AccountKeysRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	key, ok := decodeKey(req.AccountKeyEncrypted)
	if !ok {
		return c.Status(400).JSON(fiber.Map{"error": "account_key_encrypted is not a base64 encrypted key"})
	}

	result, err := h.db.Exec(context.Background(), `
		UPDATE users SET account_key_encrypted = $1, updated_at = NOW()
		WHERE id = $2 AND account_key_encrypted IS NULL`, key, userID)
	if err != nil {
		utils.LogRequestError(c, "SetKeys: failed to store the account key", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to store the account key"})
	}
	if result.RowsAffected() == 0 {
		return c.Status(409).JSON(fiber.Map{"error": "The account already has a key"})
	}
	return c.Status(201).JSON(AccountKeysResponse{AccountKeyEncrypted: &req.AccountKeyEncrypted})
}

// keyChanged answers a save encrypted with a key the note no longer uses. The
// browser fetches the note, encrypts with the new key and tries again.
func keyChanged(c *fiber.Ctx) error {
	return c.Status(409).JSON(fiber.Map{"error": "The note has a new key", "code": "KEY_CHANGED"})
}

// errNoteChanged means the note or its links changed after the browser read them.
var errNoteChanged = errors.New("the note or its share links changed")

// KeyRotation gives a note a new key: the note encrypted again, the new key for
// its owner, and the new key for every link that stays active.
type KeyRotation struct {
	Version          int                `json:"version" validate:"required"` // the note's version when the browser read it
	TitleEncrypted   string             `json:"title_encrypted" validate:"required"`
	ContentEncrypted string             `json:"content_encrypted" validate:"required"`
	KeyEncrypted     string             `json:"key_encrypted" validate:"required"`
	ShareLinks       []RotatedShareLink `json:"share_links"`
}

// RotatedShareLink is the new note key, encrypted with one link's secret.
type RotatedShareLink struct {
	ID           uuid.UUID `json:"id"`
	KeyEncrypted string    `json:"key_encrypted"`
}

type decodedRotation struct {
	version             int
	title, content, key []byte
	links               map[uuid.UUID][]byte
}

func (r *KeyRotation) decode() (*decodedRotation, error) {
	d := &decodedRotation{version: r.Version, links: map[uuid.UUID][]byte{}}
	var err error
	if d.title, err = base64.StdEncoding.DecodeString(r.TitleEncrypted); err != nil || len(d.title) == 0 {
		return nil, errors.New("title_encrypted is not valid base64")
	}
	if d.content, err = base64.StdEncoding.DecodeString(r.ContentEncrypted); err != nil || len(d.content) == 0 {
		return nil, errors.New("content_encrypted is not valid base64")
	}
	var ok bool
	if d.key, ok = decodeKey(r.KeyEncrypted); !ok {
		return nil, errors.New(errInvalidKey)
	}
	for _, link := range r.ShareLinks {
		if d.links[link.ID], ok = decodeKey(link.KeyEncrypted); !ok {
			return nil, errors.New(errInvalidKey)
		}
	}
	return d, nil
}

// rotateNoteKey applies a rotation. The caller has locked the note row and
// passes its current version. Versions keep their old key. It returns
// errNoteChanged, and the caller must roll back, when the browser worked from an
// older note or a different set of links.
func rotateNoteKey(ctx context.Context, tx pgx.Tx, noteID, userID uuid.UUID, currentVersion int, r *decodedRotation) error {
	if r.version != currentVersion {
		return errNoteChanged
	}
	if _, err := tx.Exec(ctx, `
		UPDATE notes
		SET title_encrypted = $2, content_encrypted = $3, content_hash = $4,
		    key_epoch = key_epoch + 1, version = version + 1
		WHERE id = $1`, noteID, r.title, r.content, contentDigest(r.content)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO note_keys (note_id, user_id, key_epoch, key_encrypted)
		SELECT id, $2, key_epoch, $3 FROM notes WHERE id = $1`, noteID, userID, r.key); err != nil {
		return err
	}

	// Expired links count too: their expiry can be extended
	var active int
	if err := tx.QueryRow(ctx,
		`SELECT COUNT(*) FROM share_links WHERE note_id = $1 AND is_active`, noteID).Scan(&active); err != nil {
		return err
	}
	if active != len(r.links) {
		return errNoteChanged
	}
	for id, key := range r.links {
		result, err := tx.Exec(ctx, `
			UPDATE share_links SET key_encrypted = $3
			WHERE id = $1 AND note_id = $2 AND is_active`, id, noteID, key)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return errNoteChanged
		}
	}
	return nil
}
