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

// personKeySize is a note key encrypted for a collaborator with crypto_box:
// 24-byte nonce, 16-byte tag, key, and 20 bytes that say which note and key
// epoch it is for.
const personKeySize = 24 + 16 + 32 + 20

const (
	errInvalidKey        = "key_encrypted is not a base64 encrypted key"
	errInvalidContactKey = "contact_key_encrypted is not a base64 encrypted key"
	errInvalidProof      = "access_proof is not 32 encrypted bytes in base64"
)

// decodeKey decodes an encrypted key and checks its size. The server can't
// check more than that: it never has the key that decrypts it.
func decodeKey(encoded string) ([]byte, bool) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	return key, err == nil && len(key) == encryptedKeySize
}

// decodePersonKey decodes a note key encrypted for a collaborator.
func decodePersonKey(encoded string) ([]byte, bool) {
	key, err := base64.StdEncoding.DecodeString(encoded)
	return key, err == nil && len(key) == personKeySize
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

// publicKeySize is an X25519 public key.
const publicKeySize = 32

// AccountKeysResponse holds the user's keys, each null until the browser has
// made it.
type AccountKeysResponse struct {
	AccountKeyEncrypted *string `json:"account_key_encrypted"`
	PublicKey           *string `json:"public_key"`
	PrivateKeyEncrypted *string `json:"private_key_encrypted"`
}

// KeyPairRequest sets the key pair others use to share notes with the user.
type KeyPairRequest struct {
	PublicKey           string `json:"public_key" validate:"required"`            // X25519
	PrivateKeyEncrypted string `json:"private_key_encrypted" validate:"required"` // encrypted with the account key
}

// GetKeys returns the account key, encrypted with the user's password-derived
// key, and the key pair. The browser needs them to unlock.
//
// @Summary Get the account key and key pair
// @Tags Account
// @Security BearerAuth
// @Produce json
// @Success 200 {object} AccountKeysResponse
// @Failure 401 {object} map[string]interface{} "Unauthorized"
// @Failure 500 {object} map[string]interface{} "Server error"
// @Router /account/keys [get]
func (h *AccountHandler) GetKeys(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	var key, publicKey, privateKey []byte
	err := h.db.QueryRow(context.Background(),
		`SELECT account_key_encrypted, public_key, private_key_encrypted FROM users WHERE id = $1`, userID).
		Scan(&key, &publicKey, &privateKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(401).JSON(fiber.Map{"error": "Unauthorized"})
	}
	if err != nil {
		utils.LogRequestError(c, "GetKeys: failed to read the account key", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to read the account key"})
	}
	return c.JSON(AccountKeysResponse{
		AccountKeyEncrypted: encodeKey(key),
		PublicKey:           encodeKey(publicKey),
		PrivateKeyEncrypted: encodeKey(privateKey),
	})
}

// keyNotStored answers a key update that changed no row: 401 if the session
// ended while the request ran, otherwise 409 with conflict as the message.
func (h *AccountHandler) keyNotStored(c *fiber.Ctx, userID uuid.UUID, sessionEpoch int, conflict string) error {
	var active bool
	if err := h.db.QueryRow(context.Background(),
		`SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND session_epoch = $2)`,
		userID, sessionEpoch).Scan(&active); err != nil {
		utils.LogRequestError(c, "keyNotStored: failed to check the session", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to check the session"})
	}
	if !active {
		return c.Status(401).JSON(fiber.Map{"error": "Invalid or expired session", "code": "INVALID_TOKEN"})
	}
	return c.Status(409).JSON(fiber.Map{"error": conflict})
}

// SetKeys stores the account key the browser made at the first login. It never
// replaces one: every note key is encrypted with it, so that would make all
// notes unreadable. session_epoch keeps out a key from before a password reset,
// which the new password couldn't open (#1069).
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
// @Failure 401 {object} map[string]interface{} "No valid session, or a password reset ended it during the request"
// @Failure 409 {object} map[string]interface{} "The account already has a key"
// @Failure 500 {object} map[string]interface{} "Server error"
// @Router /account/keys [put]
func (h *AccountHandler) SetKeys(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	sessionEpoch := c.Locals("session_epoch").(int)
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
		WHERE id = $2 AND session_epoch = $3 AND account_key_encrypted IS NULL`, key, userID, sessionEpoch)
	if err != nil {
		utils.LogRequestError(c, "SetKeys: failed to store the account key", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to store the account key"})
	}
	if result.RowsAffected() == 0 {
		return h.keyNotStored(c, userID, sessionEpoch, "The account already has a key")
	}
	return c.Status(201).JSON(AccountKeysResponse{AccountKeyEncrypted: &req.AccountKeyEncrypted})
}

// SetKeyPair stores the key pair the browser made at login. Like the account
// key it is never replaced: notes already shared with the user need it. It
// checks session_epoch for the same reason as SetKeys.
//
// @Summary Set the key pair for shared notes
// @Description Stores the key pair once; 409 if the account already has one, or has no account key yet
// @Tags Account
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body KeyPairRequest true "Public key, and private key encrypted in the browser"
// @Success 201 {object} map[string]interface{}
// @Failure 400 {object} map[string]interface{} "Invalid request"
// @Failure 401 {object} map[string]interface{} "No valid session, or a password reset ended it during the request"
// @Failure 409 {object} map[string]interface{} "The account already has a key pair"
// @Failure 500 {object} map[string]interface{} "Server error"
// @Router /account/key-pair [put]
func (h *AccountHandler) SetKeyPair(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	sessionEpoch := c.Locals("session_epoch").(int)
	var req KeyPairRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}
	publicKey, err := base64.StdEncoding.DecodeString(req.PublicKey)
	if err != nil || len(publicKey) != publicKeySize {
		return c.Status(400).JSON(fiber.Map{"error": "public_key is not a base64 public key"})
	}
	privateKey, ok := decodeKey(req.PrivateKeyEncrypted)
	if !ok {
		return c.Status(400).JSON(fiber.Map{"error": "private_key_encrypted is not a base64 encrypted key"})
	}

	result, err := h.db.Exec(context.Background(), `
		UPDATE users SET public_key = $1, private_key_encrypted = $2, updated_at = NOW()
		WHERE id = $3 AND session_epoch = $4 AND public_key IS NULL AND account_key_encrypted IS NOT NULL`,
		publicKey, privateKey, userID, sessionEpoch)
	if err != nil {
		utils.LogRequestError(c, "SetKeyPair: failed to store the key pair", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to store the key pair"})
	}
	if result.RowsAffected() == 0 {
		return h.keyNotStored(c, userID, sessionEpoch, "The account already has a key pair")
	}
	return c.Status(201).JSON(fiber.Map{"message": "Key pair stored"})
}

// keyChanged answers a save encrypted with a key the note no longer uses. The
// browser fetches the note, encrypts with the new key and tries again.
func keyChanged(c *fiber.Ctx) error {
	return c.Status(409).JSON(fiber.Map{"error": "The note has a new key", "code": "KEY_CHANGED"})
}

// errNoteChanged means the note, its links or its collaborators changed after
// the browser read them.
var errNoteChanged = errors.New("the note or who it is shared with changed")

// noteChanged answers a request based on an older state of the note.
func noteChanged(c *fiber.Ctx) error {
	return c.Status(409).JSON(fiber.Map{"error": "The note has changed", "code": "NOTE_CHANGED"})
}

// KeyRotation gives a note a new key: the note encrypted again, the new key for
// its owner, and the new key for every link and collaborator that stays.
type KeyRotation struct {
	Version          int                `json:"version" validate:"required"` // the note's version when the browser read it
	TitleEncrypted   string             `json:"title_encrypted" validate:"required"`
	ContentEncrypted string             `json:"content_encrypted" validate:"required"`
	KeyEncrypted     string             `json:"key_encrypted" validate:"required"`
	ShareLinks       []RotatedShareLink `json:"share_links"`
	Collaborators    []CollaboratorKey  `json:"collaborators"`
	SenderPublicKey  string             `json:"sender_public_key,omitempty"` // the owner's; needed with collaborators
}

// CollaboratorKey is a note key, encrypted by the owner for one collaborator
// (crypto_box with the owner's private and the collaborator's public key).
type CollaboratorKey struct {
	UserID       uuid.UUID `json:"user_id"`
	KeyEncrypted string    `json:"key_encrypted"`
	// For the new note key; see collaborations.access_proof
	AccessProof string `json:"access_proof"`
	// Set when the owner accepted another public key for this person: that key,
	// encrypted with the owner's account key
	ContactKeyEncrypted string `json:"contact_key_encrypted,omitempty"`
}

// RotatedShareLink is the new note key, encrypted with one link's secret.
type RotatedShareLink struct {
	ID           uuid.UUID `json:"id"`
	KeyEncrypted string    `json:"key_encrypted"`
	AccessProof  string    `json:"access_proof"` // for the new note key; see share_links.access_proof
}

type decodedRotation struct {
	version             int
	title, content, key []byte
	links, linkProofs   map[uuid.UUID][]byte
	collaborators       map[uuid.UUID][]byte
	contactKeys         map[uuid.UUID][]byte
	proofs              map[uuid.UUID][]byte
	senderKey           []byte
}

func (r *KeyRotation) decode() (*decodedRotation, error) {
	d := &decodedRotation{
		version: r.Version, links: map[uuid.UUID][]byte{}, linkProofs: map[uuid.UUID][]byte{},
		collaborators: map[uuid.UUID][]byte{}, contactKeys: map[uuid.UUID][]byte{},
		proofs: map[uuid.UUID][]byte{},
	}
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
		if d.linkProofs[link.ID], ok = decodeKey(link.AccessProof); !ok {
			return nil, errors.New(errInvalidProof)
		}
	}
	if len(r.Collaborators) > 0 {
		key, err := base64.StdEncoding.DecodeString(r.SenderPublicKey)
		if err != nil || len(key) != publicKeySize {
			return nil, errors.New("sender_public_key is not a base64 public key")
		}
		d.senderKey = key
	}
	for _, person := range r.Collaborators {
		if d.collaborators[person.UserID], ok = decodePersonKey(person.KeyEncrypted); !ok {
			return nil, errors.New(errInvalidKey)
		}
		if d.proofs[person.UserID], ok = decodeKey(person.AccessProof); !ok {
			return nil, errors.New(errInvalidProof)
		}
		if person.ContactKeyEncrypted == "" {
			continue
		}
		if d.contactKeys[person.UserID], ok = decodeKey(person.ContactKeyEncrypted); !ok {
			return nil, errors.New(errInvalidContactKey)
		}
	}
	return d, nil
}

// rotateNoteKey applies a rotation. The caller has locked the note row and
// passes its current version. Versions keep their old key. It returns
// errNoteChanged, and the caller must roll back, when the browser worked from an
// older note or a different set of links or collaborators.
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
			UPDATE share_links SET key_encrypted = $3, access_proof = $4
			WHERE id = $1 AND note_id = $2 AND is_active`, id, noteID, key, r.linkProofs[id])
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return errNoteChanged
		}
	}

	var collaborators int
	if err := tx.QueryRow(ctx,
		`SELECT COUNT(*) FROM collaborations WHERE note_id = $1`, noteID).Scan(&collaborators); err != nil {
		return err
	}
	if collaborators != len(r.collaborators) {
		return errNoteChanged
	}
	for id, key := range r.collaborators {
		result, err := tx.Exec(ctx, `
			INSERT INTO note_keys (note_id, user_id, key_epoch, key_encrypted, sender_public_key)
			SELECT n.id, c.user_id, n.key_epoch, $3, owner.public_key
			FROM notes n
			JOIN collaborations c ON c.note_id = n.id
			JOIN users owner ON owner.id = $4 AND owner.public_key = $5
			WHERE n.id = $1 AND c.user_id = $2`, noteID, id, key, userID, r.senderKey)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return errNoteChanged
		}
		if _, err := tx.Exec(ctx, `
			UPDATE collaborations SET access_proof = $3
			WHERE note_id = $1 AND user_id = $2`, noteID, id, r.proofs[id]); err != nil {
			return err
		}
	}
	// Every id is a collaborator: the loop above ran for the same people
	for id, key := range r.contactKeys {
		if _, err := tx.Exec(ctx, `
			INSERT INTO contact_keys (user_id, contact_id, public_key_encrypted) VALUES ($1, $2, $3)
			ON CONFLICT (user_id, contact_id) DO UPDATE SET public_key_encrypted = EXCLUDED.public_key_encrypted`,
			userID, id, key); err != nil {
			return err
		}
	}
	return nil
}
