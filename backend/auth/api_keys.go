package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"leaflock/crypto"
	"leaflock/utils"
)

// API keys (#1074) let programs call the API without the account's password.
// A key works only on routes registered with RequireSessionOrAPIKey; every
// other protected route refuses it.

// apiKeyPrefix tells a key from a session token, and lets secret scanners find
// a leaked one.
const apiKeyPrefix = "llk_"

const (
	APIKeyRead  = "read"  // GET requests only
	APIKeyWrite = "write" // all requests on the routes that accept keys

	maxAPIKeys       = 20
	maxAPIKeyNameLen = 100

	ErrCodeAPIKeyNotAllowed = "API_KEY_NOT_ALLOWED"
	ErrCodeAPIKeyReadOnly   = "API_KEY_READ_ONLY"
	ErrCodeTooManyAPIKeys   = "TOO_MANY_API_KEYS"

	// last_used_at is written at most this often per key
	apiKeyUsedInterval = time.Minute
)

// apiKeyLifetimes are the choices for expires_in_days. No key lasts forever.
var apiKeyLifetimes = map[int]bool{30: true, 90: true, 365: true}

// APIKey is what the owner sees of a key. The server has only its hash.
type APIKey struct {
	ID         uuid.UUID  `json:"id"`
	Name       string     `json:"name"`
	Access     string     `json:"access"` // "read" or "write"
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
}

// APIKeyList is the response of GET /api-keys.
type APIKeyList struct {
	APIKeys []APIKey `json:"api_keys"`
}

// CreateAPIKeyRequest asks for the password, so that a stolen session can't
// make itself access that outlives it.
type CreateAPIKeyRequest struct {
	Name          string `json:"name"`
	Access        string `json:"access" enums:"read,write"`
	ExpiresInDays int    `json:"expires_in_days" enums:"30,90,365"`
	Password      string `json:"password"`
}

// CreateAPIKeyResponse holds the key itself, which is never shown again.
type CreateAPIKeyResponse struct {
	APIKey
	Key string `json:"key"`
}

// apiKeyLen is the prefix plus 32 random bytes in base64.
var apiKeyLen = len(apiKeyPrefix) + base64.RawURLEncoding.EncodedLen(32)

// isAPIKey also checks the length: a session token is random base64, so it can
// start with the prefix, but it is always shorter than a key.
func isAPIKey(token string) bool {
	return len(token) == apiKeyLen && strings.HasPrefix(token, apiKeyPrefix)
}

// hashAPIKey uses a fast hash: the key has 256 random bits, and this runs on
// every request.
func hashAPIKey(key string) []byte {
	sum := sha256.Sum256([]byte(key))
	return sum[:]
}

// apiKeyUser finds the user and access of a key. pgx.ErrNoRows means the key
// is unknown, revoked or expired, or was made before a password reset.
func (s *Service) apiKeyUser(ctx context.Context, key string) (userID uuid.UUID, epoch int, access string, err error) {
	var id uuid.UUID
	var lastUsed *time.Time
	err = s.db.QueryRow(ctx, `
		SELECT k.id, k.user_id, k.session_epoch, k.access, k.last_used_at
		FROM api_keys k
		JOIN users u ON u.id = k.user_id AND u.session_epoch = k.session_epoch
		WHERE k.key_hash = $1 AND k.expires_at > NOW() AND u.deleted_at IS NULL`,
		hashAPIKey(key)).Scan(&id, &userID, &epoch, &access, &lastUsed)
	if err != nil {
		return uuid.Nil, 0, "", err
	}
	if lastUsed == nil || time.Since(*lastUsed) > apiKeyUsedInterval {
		if _, err := s.db.Exec(ctx, `UPDATE api_keys SET last_used_at = NOW() WHERE id = $1`, id); err != nil {
			return uuid.Nil, 0, "", err
		}
	}
	return userID, epoch, access, nil
}

// RequireSessionOrAPIKey accepts a session token or an API key. With a key it
// sets user_id and session_epoch as RequireSession does. is_admin is false and
// token isn't set.
func (h *Handler) RequireSessionOrAPIKey(c *fiber.Ctx) error {
	key := bearerToken(c)
	if !isAPIKey(key) {
		return h.RequireSession(c)
	}

	userID, epoch, access, err := h.service.apiKeyUser(c.Context(), key)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error: "Invalid, revoked or expired API key",
			Code:  ErrCodeInvalidToken,
		})
	}
	if err != nil {
		utils.LogRequestError(c, "RequireSessionOrAPIKey: failed to check the key", err)
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to check the API key",
			Code:  ErrCodeInternalError,
		})
	}
	if access != APIKeyWrite && c.Method() != fiber.MethodGet && c.Method() != fiber.MethodHead {
		return c.Status(fiber.StatusForbidden).JSON(ErrorResponse{
			Error: "This API key can only read",
			Code:  ErrCodeAPIKeyReadOnly,
		})
	}

	c.Locals("user_id", userID)
	c.Locals("session_epoch", epoch)
	c.Locals("is_admin", false)
	return c.Next()
}

// ListAPIKeys returns the user's keys, without the keys themselves
// @Summary List API keys
// @Description The user's API keys, newest first, including expired ones. The keys themselves can't be shown again.
// @Tags API Keys
// @Produce json
// @Security BearerAuth
// @Success 200 {object} APIKeyList
// @Failure 401 {object} ErrorResponse
// @Router /api-keys [get]
func (h *Handler) ListAPIKeys(c *fiber.Ctx) error {
	failed := func(err error) error {
		utils.LogRequestError(c, "ListAPIKeys: failed to fetch keys", err)
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to fetch API keys", Code: ErrCodeInternalError,
		})
	}
	rows, err := h.service.db.Query(c.Context(), `
		SELECT id, name, access, created_at, expires_at, last_used_at
		FROM api_keys
		WHERE user_id = $1 AND session_epoch = $2
		ORDER BY created_at DESC`, c.Locals("user_id").(uuid.UUID), c.Locals("session_epoch").(int))
	if err != nil {
		return failed(err)
	}
	defer rows.Close()

	keys := []APIKey{}
	for rows.Next() {
		var k APIKey
		if err := rows.Scan(&k.ID, &k.Name, &k.Access, &k.CreatedAt, &k.ExpiresAt, &k.LastUsedAt); err != nil {
			return failed(err)
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return failed(err)
	}
	return c.JSON(APIKeyList{APIKeys: keys})
}

// CreateAPIKey makes a key after checking the password
// @Summary Create an API key
// @Description Creates a key that programs can send as "Authorization: Bearer llk_...". The response is the only time the key is shown.
// @Tags API Keys
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body CreateAPIKeyRequest true "Name, access, lifetime and the account's password"
// @Success 201 {object} CreateAPIKeyResponse
// @Failure 400 {object} ErrorResponse "Invalid name, access or lifetime"
// @Failure 401 {object} ErrorResponse "No valid session"
// @Failure 403 {object} ErrorResponse "Wrong password"
// @Failure 409 {object} ErrorResponse "The user already has 20 keys"
// @Router /api-keys [post]
func (h *Handler) CreateAPIKey(c *fiber.Ctx) error {
	var req CreateAPIKeyRequest
	invalid := func(message string) error {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{Error: message, Code: ErrCodeValidationFailed})
	}
	if err := c.BodyParser(&req); err != nil {
		return invalid(utils.ErrInvalidBody)
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > maxAPIKeyNameLen {
		return invalid(fmt.Sprintf("The name must have 1 to %d characters", maxAPIKeyNameLen))
	}
	if req.Access != APIKeyRead && req.Access != APIKeyWrite {
		return invalid(`access must be "read" or "write"`)
	}
	if !apiKeyLifetimes[req.ExpiresInDays] {
		return invalid("expires_in_days must be 30, 90 or 365")
	}

	ctx := c.Context()
	userID := c.Locals("user_id").(uuid.UUID)
	failed := func(err error) error {
		utils.LogRequestError(c, "CreateAPIKey: failed to create the key", err)
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to create the API key", Code: ErrCodeInternalError,
		})
	}

	var passwordHash string
	if err := h.service.db.QueryRow(ctx,
		`SELECT password_hash FROM users WHERE id = $1`, userID).Scan(&passwordHash); err != nil {
		return failed(err)
	}
	if !crypto.VerifyPassword(req.Password, passwordHash) {
		// 403, not 401: the web app treats 401 as an expired session and signs out
		return c.Status(fiber.StatusForbidden).JSON(ErrorResponse{
			Error: "Invalid password", Code: ErrCodeInvalidCredentials,
		})
	}

	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return failed(err)
	}
	key := apiKeyPrefix + base64.RawURLEncoding.EncodeToString(random)

	tx, err := h.service.db.Begin(ctx)
	if err != nil {
		return failed(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// The lock makes requests of one user wait for each other, so they can't
	// pass the limit together. The epoch keeps out a request that was already
	// running when the password was reset.
	var epoch int
	err = tx.QueryRow(ctx, `SELECT session_epoch FROM users WHERE id = $1 AND session_epoch = $2 FOR UPDATE`,
		userID, c.Locals("session_epoch").(int)).Scan(&epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error: "Invalid or expired session", Code: ErrCodeInvalidToken,
		})
	}
	if err != nil {
		return failed(err)
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM api_keys WHERE user_id = $1`, userID).Scan(&count); err != nil {
		return failed(err)
	}
	if count >= maxAPIKeys {
		return c.Status(fiber.StatusConflict).JSON(ErrorResponse{
			Error: fmt.Sprintf("You can have at most %d API keys. Revoke one first.", maxAPIKeys),
			Code:  ErrCodeTooManyAPIKeys,
		})
	}

	created := APIKey{Name: req.Name, Access: req.Access}
	if err := tx.QueryRow(ctx, `
		INSERT INTO api_keys (user_id, name, key_hash, access, session_epoch, expires_at)
		VALUES ($1, $2, $3, $4, $5, NOW() + make_interval(days => $6))
		RETURNING id, created_at, expires_at`,
		userID, req.Name, hashAPIKey(key), req.Access, epoch, req.ExpiresInDays).
		Scan(&created.ID, &created.CreatedAt, &created.ExpiresAt); err != nil {
		return failed(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return failed(err)
	}

	h.service.auditLog(ctx, userID, "create_api_key", map[string]interface{}{
		"api_key_id": created.ID, "access": created.Access,
	})
	return c.Status(fiber.StatusCreated).JSON(CreateAPIKeyResponse{APIKey: created, Key: key})
}

// RevokeAPIKey deletes a key, which stops it at once
// @Summary Revoke an API key
// @Tags API Keys
// @Produce json
// @Security BearerAuth
// @Param id path string true "API key ID"
// @Success 200 {object} map[string]string
// @Failure 401 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Router /api-keys/{id} [delete]
func (h *Handler) RevokeAPIKey(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	notFound := func() error {
		return c.Status(fiber.StatusNotFound).JSON(ErrorResponse{Error: "API key not found", Code: "NOT_FOUND"})
	}
	id, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return notFound()
	}
	result, err := h.service.db.Exec(c.Context(), `DELETE FROM api_keys WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		utils.LogRequestError(c, "RevokeAPIKey: failed to delete the key", err)
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to revoke the API key", Code: ErrCodeInternalError,
		})
	}
	if result.RowsAffected() == 0 {
		return notFound()
	}
	h.service.auditLog(c.Context(), userID, "revoke_api_key", map[string]interface{}{"api_key_id": id})
	return c.JSON(fiber.Map{"message": "API key revoked"})
}
