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
