package handlers

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"leaflock/database"
	"leaflock/utils"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// AuditLogHandler handles audit log operations
type AuditLogHandler struct {
	db database.Database
}

// NewAuditLogHandler creates a new audit log handler
func NewAuditLogHandler(db database.Database) *AuditLogHandler {
	return &AuditLogHandler{db: db}
}

// AuditLogEntry represents an audit log entry
type AuditLogEntry struct {
	ID           string                 `json:"id"`
	UserID       *string                `json:"user_id"`
	UserEmail    *string                `json:"user_email,omitempty"` // Joined from users table
	Action       string                 `json:"action"`
	ResourceType *string                `json:"resource_type"`
	ResourceID   *string                `json:"resource_id"`
	Metadata     map[string]interface{} `json:"metadata,omitempty"`
	CreatedAt    time.Time              `json:"created_at"`
}

// GetAuditLogsRequest represents the query parameters for fetching audit logs
type GetAuditLogsRequest struct {
	UserID       string `query:"user_id"`
	Action       string `query:"action"`
	ResourceType string `query:"resource_type"`
	StartDate    string `query:"start_date"`
	EndDate      string `query:"end_date"`
	Limit        int    `query:"limit"`
	Offset       int    `query:"offset"`
}

// GetAuditLogsResponse represents the response for audit logs
type GetAuditLogsResponse struct {
	Logs    []AuditLogEntry `json:"logs"`
	Total   int             `json:"total"`
	Limit   int             `json:"limit"`
	Offset  int             `json:"offset"`
	HasMore bool            `json:"has_more"`
}

// GetUserAuditLogs returns audit logs for the authenticated user
// @Summary Get user's own audit logs
// @Description Retrieve audit logs for the authenticated user
// @Tags Audit Logs
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param limit query int false "Limit" default(50)
// @Param offset query int false "Offset" default(0)
// @Success 200 {object} GetAuditLogsResponse
// @Failure 401 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /audit-logs [get]
func (h *AuditLogHandler) GetUserAuditLogs(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	limitStr := c.Query("limit", "50")
	offsetStr := c.Query("offset", "0")

	limit, _ := strconv.Atoi(limitStr)
	offset, _ := strconv.Atoi(offsetStr)

	if limit <= 0 || limit > 1000 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}

	ctx := context.Background()

	// Get total count
	var total int
	countQuery := "SELECT COUNT(*) FROM audit_log WHERE user_id = $1"
	err := h.db.QueryRow(ctx, countQuery, userID).Scan(&total)
	if err != nil {
		utils.LogRequestError(c, "GetUserAuditLogs: failed to count audit logs", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to count audit logs",
		})
	}

	// Fetch logs
	query := `
		SELECT
			id,
			user_id,
			action,
			resource_type,
			resource_id,
			metadata,
			created_at
		FROM audit_log
		WHERE user_id = $1
		ORDER BY created_at DESC
		LIMIT $2 OFFSET $3
	`

	rows, err := h.db.Query(ctx, query, userID, limit, offset)
	if err != nil {
		utils.LogRequestError(c, "GetUserAuditLogs: failed to fetch audit logs", err)
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{
			"error": "Failed to fetch audit logs",
		})
	}
	defer rows.Close()

	logs := []AuditLogEntry{}
	for rows.Next() {
		var log AuditLogEntry
		var userIDUUID, resourceID *uuid.UUID
		var resourceType *string // TEXT ("auth", "user", ...), not a UUID
		var metadataJSON []byte

		err := rows.Scan(
			&log.ID,
			&userIDUUID,
			&log.Action,
			&resourceType,
			&resourceID,
			&metadataJSON,
			&log.CreatedAt,
		)
		if err != nil {
			continue
		}

		if userIDUUID != nil {
			uid := userIDUUID.String()
			log.UserID = &uid
		}
		log.ResourceType = resourceType
		if resourceID != nil {
			rid := resourceID.String()
			log.ResourceID = &rid
		}

		if metadataJSON != nil {
			var metadata map[string]interface{}
			if err := json.Unmarshal(metadataJSON, &metadata); err == nil {
				log.Metadata = metadata
			}
		}

		logs = append(logs, log)
	}

	return c.JSON(GetAuditLogsResponse{
		Logs:    logs,
		Total:   total,
		Limit:   limit,
		Offset:  offset,
		HasMore: offset+limit < total,
	})
}
