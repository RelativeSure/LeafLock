package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"leaflock/database"
	"leaflock/utils"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ProfileHandler handles user profile operations
type ProfileHandler struct {
	db database.Database
}

// NewProfileHandler creates a new profile handler
func NewProfileHandler(db database.Database) *ProfileHandler {
	return &ProfileHandler{db: db}
}

// Profile represents a user's profile information
type Profile struct {
	ID                 string  `json:"id"`
	Email              string  `json:"email"`
	DisplayName        *string `json:"display_name"`
	Bio                *string `json:"bio"`
	AvatarURL          *string `json:"avatar_url"`
	ProfilePictureType string  `json:"profile_picture_type"`
	GravatarURL        string  `json:"gravatar_url"` // Computed Gravatar URL
	CreatedAt          string  `json:"created_at"`
	LastLogin          *string `json:"last_login,omitempty"`
}

// scanProfile reads the column list shared by GetProfile and UpdateProfile.
// id is a UUID and created_at/last_login are TIMESTAMPTZ, which pgx will not
// scan into strings, so they are scanned into native types and formatted.
func scanProfile(row pgx.Row) (Profile, error) {
	var p Profile
	var id uuid.UUID
	var createdAt time.Time
	var lastLogin *time.Time
	if err := row.Scan(&id, &p.Email, &p.DisplayName, &p.Bio, &p.AvatarURL,
		&p.ProfilePictureType, &createdAt, &lastLogin); err != nil {
		return Profile{}, err
	}
	p.ID = id.String()
	p.CreatedAt = createdAt.UTC().Format(time.RFC3339)
	if lastLogin != nil {
		formatted := lastLogin.UTC().Format(time.RFC3339)
		p.LastLogin = &formatted
	}
	p.GravatarURL = generateGravatarURL(p.Email)
	return p, nil
}

// GetProfile returns the current user's profile
// @Summary Get user profile
// @Description Retrieve the authenticated user's profile information
// @Tags Profile
// @Accept json
// @Produce json
// @Security BearerAuth
// @Success 200 {object} Profile
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /profile [get]
func (h *ProfileHandler) GetProfile(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	ctx := context.Background()

	query := `
		SELECT
			id,
			email_plaintext,
			display_name,
			bio,
			avatar_url,
			profile_picture_type,
			created_at,
			last_login
		FROM users
		WHERE id = $1 AND deleted_at IS NULL
	`

	profile, err := scanProfile(h.db.QueryRow(ctx, query, userID))
	if err != nil {
		utils.LogRequestError(c, "GetProfile: failed to fetch profile", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to fetch profile",
		})
	}

	return c.JSON(profile)
}

// generateGravatarURL generates a Gravatar URL from an email address
func generateGravatarURL(email string) string {
	// Trim whitespace and convert to lowercase
	email = strings.TrimSpace(strings.ToLower(email))

	// Gravatar accepts SHA-256; the frontend (gravatar-utils.ts) uses the same hash
	hash := sha256.Sum256([]byte(email))
	hashStr := hex.EncodeToString(hash[:])

	// Return Gravatar URL with default identicon and size 200
	return "https://www.gravatar.com/avatar/" + hashStr + "?d=identicon&s=200"
}
