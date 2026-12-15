package handlers

import (
	"context"
	"encoding/json"
	"time"

	"github.com/gofiber/fiber/v2"

	"leaflock/database"
)

type AnnouncementsHandler struct {
	db database.Database
}

type Announcement struct {
	ID          string                 `json:"id"`
	Title       string                 `json:"title"`
	Content     string                 `json:"content"`
	Visibility  string                 `json:"visibility"` // 'all' or 'logged_in'
	Style       map[string]interface{} `json:"style"`
	Active      bool                   `json:"active"`
	Dismissible bool                   `json:"dismissible"`
	Priority    int                    `json:"priority"`
	StartDate   *time.Time             `json:"start_date,omitempty"`
	EndDate     *time.Time             `json:"end_date,omitempty"`
	CreatedBy   *string                `json:"created_by,omitempty"`
	CreatedAt   time.Time              `json:"created_at"`
	UpdatedAt   time.Time              `json:"updated_at"`
}

type CreateAnnouncementRequest struct {
	Title       string                 `json:"title" validate:"required"`
	Content     string                 `json:"content" validate:"required"`
	Visibility  string                 `json:"visibility" validate:"required,oneof=all logged_in"`
	Style       map[string]interface{} `json:"style"`
	Active      bool                   `json:"active"`
	Dismissible bool                   `json:"dismissible"`
	Priority    int                    `json:"priority"`
	StartDate   *time.Time             `json:"start_date"`
	EndDate     *time.Time             `json:"end_date"`
}

type UpdateAnnouncementRequest struct {
	Title       *string                `json:"title"`
	Content     *string                `json:"content"`
	Visibility  *string                `json:"visibility" validate:"omitempty,oneof=all logged_in"`
	Style       map[string]interface{} `json:"style"`
	Active      *bool                  `json:"active"`
	Dismissible *bool                  `json:"dismissible"`
	Priority    *int                   `json:"priority"`
	StartDate   *time.Time             `json:"start_date"`
	EndDate     *time.Time             `json:"end_date"`
}

func NewAnnouncementsHandler(db database.Database) *AnnouncementsHandler {
	return &AnnouncementsHandler{db: db}
}

// GetAnnouncements returns active announcements (public endpoint)
// @Summary Get active announcements
// @Description Get all active announcements visible to the current user
// @Tags announcements
// @Accept json
// @Produce json
// @Success 200 {array} Announcement
// @Failure 500 {object} map[string]string
// @Router /api/v1/announcements [get]
func (h *AnnouncementsHandler) GetAnnouncements(c *fiber.Ctx) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Check if user is authenticated (optional)
	userID := c.Locals("userID")
	isAuthenticated := userID != nil

	// Build query based on authentication status
	var query string
	now := time.Now()

	if isAuthenticated {
		// Show both 'all' and 'logged_in' announcements
		query = `
			SELECT id, title, content, visibility, COALESCE(style, '{}'::jsonb),
			       active, dismissible, priority, start_date, end_date,
			       created_by, created_at, updated_at
			FROM announcements
			WHERE active = true
			  AND (start_date IS NULL OR start_date <= $1)
			  AND (end_date IS NULL OR end_date >= $1)
			  AND visibility IN ('all', 'logged_in')
			ORDER BY priority DESC, created_at DESC
		`
	} else {
		// Show only 'all' announcements
		query = `
			SELECT id, title, content, visibility, COALESCE(style, '{}'::jsonb),
			       active, dismissible, priority, start_date, end_date,
			       created_by, created_at, updated_at
			FROM announcements
			WHERE active = true
			  AND (start_date IS NULL OR start_date <= $1)
			  AND (end_date IS NULL OR end_date >= $1)
			  AND visibility = 'all'
			ORDER BY priority DESC, created_at DESC
		`
	}

	rows, err := h.db.Query(ctx, query, now)
	if err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to fetch announcements",
		})
	}
	defer rows.Close()

	announcements := []Announcement{}
	for rows.Next() {
		var a Announcement
		var styleJSON []byte

		if err := rows.Scan(
			&a.ID, &a.Title, &a.Content, &a.Visibility, &styleJSON,
			&a.Active, &a.Dismissible, &a.Priority, &a.StartDate, &a.EndDate,
			&a.CreatedBy, &a.CreatedAt, &a.UpdatedAt,
		); err != nil {
			continue
		}

		// Parse style JSON if present; default to empty map on error or absence.
		if len(styleJSON) > 0 {
			if err := json.Unmarshal(styleJSON, &a.Style); err != nil {
				a.Style = map[string]interface{}{}
			}
		} else {
			a.Style = map[string]interface{}{}
		}

		announcements = append(announcements, a)
	}

	return c.JSON(announcements)
}
