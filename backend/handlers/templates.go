package handlers

import (
	"context"
	"database/sql"
	"log"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"leaflock/crypto"
	"leaflock/database"
	"leaflock/utils"
)

// Templates Handler
type TemplatesHandler struct {
	db     database.Database
	crypto *crypto.CryptoService
}

// NewTemplatesHandler constructs a TemplatesHandler instance.
func NewTemplatesHandler(db database.Database, cryptoService *crypto.CryptoService) *TemplatesHandler {
	return &TemplatesHandler{db: db, crypto: cryptoService}
}

type CreateTemplateRequest struct {
	Name        string   `json:"name" validate:"required"`
	Description string   `json:"description,omitempty"`
	Content     string   `json:"content" validate:"required"`
	Tags        []string `json:"tags,omitempty"`
	Icon        string   `json:"icon,omitempty"`
	IsPublic    bool     `json:"is_public,omitempty"`
}

type UpdateTemplateRequest struct {
	Name        string   `json:"name" validate:"required"`
	Description string   `json:"description,omitempty"`
	Content     string   `json:"content" validate:"required"`
	Tags        []string `json:"tags,omitempty"`
	Icon        string   `json:"icon,omitempty"`
	IsPublic    bool     `json:"is_public,omitempty"`
}

type UseTemplateRequest struct {
	Title    string  `json:"title,omitempty"`
	FolderID *string `json:"folder_id,omitempty"`
}

// GetTemplates lists the user's templates and all public ones, without content.
//
// @Summary List templates
// @Description The user's templates and every public template, newest first, without content. Fields are decrypted on the server. templates is null when there are none.
// @Tags Templates
// @Produce json
// @Security BearerAuth
// @Success 200 {object} object{templates=[]object{id=string,user_id=string,name=string,description=string,tags=[]string,icon=string,is_public=bool,usage_count=int,created_at=string,updated_at=string}} "The templates"
// @Failure 500 {object} map[string]string "Database error"
// @Router /templates [get]
func (h *TemplatesHandler) GetTemplates(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	ctx := context.Background()

	rows, err := h.db.Query(ctx, `
		SELECT id, user_id, name_encrypted, description_encrypted, content_encrypted, tags, icon, is_public, usage_count, created_at, updated_at
		FROM templates
		WHERE user_id = $1 OR is_public = true
		ORDER BY created_at DESC
	`, userID)
	if err != nil {
		utils.LogRequestError(c, "GetTemplates: failed to fetch templates", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to fetch templates"})
	}
	defer rows.Close()

	var templates []map[string]interface{}
	for rows.Next() {
		var id uuid.UUID
		var nameEncrypted, descriptionEncrypted, contentEncrypted []byte
		var ownerID sql.NullString
		var tags []string
		var icon string
		var isPublic bool
		var usageCount int
		var createdAt, updatedAt time.Time

		err := rows.Scan(&id, &ownerID, &nameEncrypted, &descriptionEncrypted, &contentEncrypted, &tags, &icon, &isPublic, &usageCount, &createdAt, &updatedAt)
		if err != nil {
			continue
		}

		// Decrypt template data
		nameBytes, err := h.crypto.Decrypt(nameEncrypted)
		if err != nil {
			continue
		}
		name := string(nameBytes)

		var description string
		if len(descriptionEncrypted) > 0 {
			descBytes, err := h.crypto.Decrypt(descriptionEncrypted)
			if err == nil {
				description = string(descBytes)
			}
		}

		// Don't decrypt content for listing (performance)
		template := map[string]interface{}{
			"id":          id,
			"name":        name,
			"description": description,
			"tags":        tags,
			"icon":        icon,
			"is_public":   isPublic,
			"usage_count": usageCount,
			"created_at":  createdAt,
			"updated_at":  updatedAt,
		}

		if ownerID.Valid {
			template["user_id"] = ownerID.String
		} else {
			template["user_id"] = nil
		}

		templates = append(templates, template)
	}

	return c.JSON(fiber.Map{"templates": templates})
}

// GetTemplate returns one template with its content.
//
// @Summary Get a template
// @Description One of the user's templates, or a public one, with its content.
// @Tags Templates
// @Produce json
// @Security BearerAuth
// @Param id path string true "Template ID"
// @Success 200 {object} object{id=string,user_id=string,name=string,description=string,content=string,tags=[]string,icon=string,is_public=bool,usage_count=int,created_at=string,updated_at=string} "The template"
// @Failure 400 {object} map[string]string "Invalid template ID"
// @Failure 404 {object} map[string]string "Template not found"
// @Failure 500 {object} map[string]string "Decryption failed"
// @Router /templates/{id} [get]
func (h *TemplatesHandler) GetTemplate(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	templateID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid template ID"})
	}

	ctx := context.Background()
	var nameEncrypted, descriptionEncrypted, contentEncrypted []byte
	var ownerID sql.NullString
	var tags []string
	var icon string
	var isPublic bool
	var usageCount int
	var createdAt, updatedAt time.Time

	err = h.db.QueryRow(ctx, `
		SELECT user_id, name_encrypted, description_encrypted, content_encrypted, tags, icon, is_public, usage_count, created_at, updated_at
		FROM templates
		WHERE id = $1 AND (user_id = $2 OR is_public = true)
	`, templateID, userID).Scan(&ownerID, &nameEncrypted, &descriptionEncrypted, &contentEncrypted, &tags, &icon, &isPublic, &usageCount, &createdAt, &updatedAt)
	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Template not found"})
	}

	// Decrypt template data
	nameBytes, err := h.crypto.Decrypt(nameEncrypted)
	if err != nil {
		utils.LogRequestError(c, "GetTemplate: failed to decrypt template name", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to decrypt template name"})
	}
	name := string(nameBytes)

	var description string
	if len(descriptionEncrypted) > 0 {
		descBytes, err := h.crypto.Decrypt(descriptionEncrypted)
		if err == nil {
			description = string(descBytes)
		}
	}

	contentBytes, err := h.crypto.Decrypt(contentEncrypted)
	if err != nil {
		utils.LogRequestError(c, "GetTemplate: failed to decrypt template content", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to decrypt template content"})
	}
	content := string(contentBytes)

	template := map[string]interface{}{
		"id":          templateID,
		"name":        name,
		"description": description,
		"content":     content,
		"tags":        tags,
		"icon":        icon,
		"is_public":   isPublic,
		"usage_count": usageCount,
		"created_at":  createdAt,
		"updated_at":  updatedAt,
	}

	if ownerID.Valid {
		template["user_id"] = ownerID.String
	} else {
		template["user_id"] = nil
	}

	return c.JSON(template)
}

// CreateTemplate creates a template.
//
// @Summary Create a template
// @Description Creates a template. Name, description and content are encrypted with the server key, not end-to-end. icon defaults to 📝.
// @Tags Templates
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body CreateTemplateRequest true "The template"
// @Success 201 {object} object{id=string,user_id=string,name=string,description=string,content=string,tags=[]string,icon=string,is_public=bool,usage_count=int,created_at=string,updated_at=string} "The new template"
// @Failure 400 {object} map[string]string "Invalid body"
// @Failure 500 {object} map[string]string "Encryption or database error"
// @Router /templates [post]
func (h *TemplatesHandler) CreateTemplate(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	var req CreateTemplateRequest

	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	// Encrypt template data
	nameEncrypted, err := h.crypto.Encrypt([]byte(req.Name))
	if err != nil {
		utils.LogRequestError(c, "CreateTemplate: failed to encrypt template name", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to encrypt template name"})
	}

	var descriptionEncrypted []byte
	if req.Description != "" {
		descriptionEncrypted, err = h.crypto.Encrypt([]byte(req.Description))
		if err != nil {
			utils.LogRequestError(c, "CreateTemplate: failed to encrypt template description", err)
			return c.Status(500).JSON(fiber.Map{"error": "Failed to encrypt template description"})
		}
	}

	contentEncrypted, err := h.crypto.Encrypt([]byte(req.Content))
	if err != nil {
		utils.LogRequestError(c, "CreateTemplate: failed to encrypt template content", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to encrypt template content"})
	}

	// Default icon if not provided
	icon := req.Icon
	if icon == "" {
		icon = "📝"
	}

	ctx := context.Background()
	var templateID uuid.UUID
	var createdAt time.Time
	var updatedAt time.Time
	var usageCount int
	err = h.db.QueryRow(ctx, `
		INSERT INTO templates (user_id, name_encrypted, description_encrypted, content_encrypted, tags, icon, is_public)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING id, created_at, updated_at, usage_count
	`, userID, nameEncrypted, descriptionEncrypted, contentEncrypted, req.Tags, icon, req.IsPublic).Scan(&templateID, &createdAt, &updatedAt, &usageCount)
	if err != nil {
		utils.LogRequestError(c, "CreateTemplate: failed to create template", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to create template"})
	}

	return c.Status(201).JSON(fiber.Map{
		"id":          templateID,
		"name":        req.Name,
		"description": req.Description,
		"content":     req.Content,
		"tags":        req.Tags,
		"icon":        icon,
		"is_public":   req.IsPublic,
		"usage_count": usageCount,
		"user_id":     userID.String(),
		"created_at":  createdAt,
		"updated_at":  updatedAt,
	})
}

// UpdateTemplate replaces one of the user's templates.
//
// @Summary Update a template
// @Description Replaces every field of one of the user's templates. icon defaults to 📝.
// @Tags Templates
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Template ID"
// @Param request body UpdateTemplateRequest true "The template"
// @Success 200 {object} object{id=string,user_id=string,name=string,description=string,content=string,tags=[]string,icon=string,is_public=bool,usage_count=int,created_at=string,updated_at=string} "The updated template"
// @Failure 400 {object} map[string]string "Invalid body or template ID"
// @Failure 404 {object} map[string]string "The user has no template with this ID"
// @Failure 500 {object} map[string]string "Encryption or database error"
// @Router /templates/{id} [put]
func (h *TemplatesHandler) UpdateTemplate(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	templateID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid template ID"})
	}

	var req UpdateTemplateRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	// Encrypt template data
	nameEncrypted, err := h.crypto.Encrypt([]byte(req.Name))
	if err != nil {
		utils.LogRequestError(c, "UpdateTemplate: failed to encrypt template name", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to encrypt template name"})
	}

	var descriptionEncrypted []byte
	if req.Description != "" {
		descriptionEncrypted, err = h.crypto.Encrypt([]byte(req.Description))
		if err != nil {
			utils.LogRequestError(c, "UpdateTemplate: failed to encrypt template description", err)
			return c.Status(500).JSON(fiber.Map{"error": "Failed to encrypt template description"})
		}
	}

	contentEncrypted, err := h.crypto.Encrypt([]byte(req.Content))
	if err != nil {
		utils.LogRequestError(c, "UpdateTemplate: failed to encrypt template content", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to encrypt template content"})
	}

	// Default icon if not provided
	icon := req.Icon
	if icon == "" {
		icon = "📝"
	}

	ctx := context.Background()
	result, err := h.db.Exec(ctx, `
		UPDATE templates
		SET name_encrypted = $3, description_encrypted = $4, content_encrypted = $5, tags = $6, icon = $7, is_public = $8, updated_at = NOW()
		WHERE id = $1 AND user_id = $2
	`, templateID, userID, nameEncrypted, descriptionEncrypted, contentEncrypted, req.Tags, icon, req.IsPublic)
	if err != nil {
		utils.LogRequestError(c, "UpdateTemplate: failed to update template", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to update template"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Template not found or access denied"})
	}

	var usageCount int
	var createdAt, updatedAt time.Time
	err = h.db.QueryRow(ctx, `
		SELECT usage_count, created_at, updated_at
		FROM templates
		WHERE id = $1
	`, templateID).Scan(&usageCount, &createdAt, &updatedAt)
	if err != nil {
		utils.LogRequestError(c, "UpdateTemplate: failed to load updated template", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to load updated template"})
	}

	return c.JSON(fiber.Map{
		"id":          templateID,
		"name":        req.Name,
		"description": req.Description,
		"content":     req.Content,
		"tags":        req.Tags,
		"icon":        icon,
		"is_public":   req.IsPublic,
		"usage_count": usageCount,
		"user_id":     userID.String(),
		"created_at":  createdAt,
		"updated_at":  updatedAt,
	})
}

// DeleteTemplate deletes one of the user's templates.
//
// @Summary Delete a template
// @Tags Templates
// @Produce json
// @Security BearerAuth
// @Param id path string true "Template ID"
// @Success 200 {object} object{message=string} "Template deleted"
// @Failure 400 {object} map[string]string "Invalid template ID"
// @Failure 404 {object} map[string]string "The user has no template with this ID"
// @Failure 500 {object} map[string]string "Database error"
// @Router /templates/{id} [delete]
func (h *TemplatesHandler) DeleteTemplate(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	templateID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid template ID"})
	}

	ctx := context.Background()
	result, err := h.db.Exec(ctx, `DELETE FROM templates WHERE id = $1 AND user_id = $2`, templateID, userID)
	if err != nil {
		utils.LogRequestError(c, "DeleteTemplate: failed to delete template", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to delete template"})
	}

	if result.RowsAffected() == 0 {
		return c.Status(404).JSON(fiber.Map{"error": "Template not found or access denied"})
	}

	return c.JSON(fiber.Map{"message": "Template deleted successfully"})
}

// UseTemplate returns a template's content with its variables filled in, for
// the browser to encrypt into a new note.
//
// @Summary Use a template
// @Description Returns the template's content with variables such as ${date} and ${email} filled in, and adds one to usage_count. It creates no note: the browser encrypts the content into a new note. The body must be JSON, but its fields are not used; send {}. tags is always empty.
// @Tags Templates
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param id path string true "Template ID"
// @Param request body UseTemplateRequest true "Send {}: the fields are not used"
// @Success 200 {object} object{content=string,tags=[]string} "The filled-in content"
// @Failure 400 {object} map[string]string "Invalid body or template ID"
// @Failure 404 {object} map[string]string "Template not found"
// @Failure 500 {object} map[string]string "Decryption failed"
// @Router /templates/{id}/use [post]
func (h *TemplatesHandler) UseTemplate(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)
	templateID, err := uuid.Parse(c.Params("id"))
	if err != nil {
		return c.Status(400).JSON(fiber.Map{"error": "Invalid template ID"})
	}

	var req UseTemplateRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(400).JSON(fiber.Map{"error": utils.ErrInvalidBody})
	}

	ctx := context.Background()

	// Get template content
	var contentEncrypted []byte
	err = h.db.QueryRow(ctx, `
		SELECT content_encrypted
		FROM templates
		WHERE id = $1 AND (user_id = $2 OR is_public = true)
	`, templateID, userID).Scan(&contentEncrypted)
	if err != nil {
		return c.Status(404).JSON(fiber.Map{"error": "Template not found"})
	}

	// Decrypt template content
	contentBytes, err := h.crypto.Decrypt(contentEncrypted)
	if err != nil {
		utils.LogRequestError(c, "UseTemplate: failed to decrypt template content", err)
		return c.Status(500).JSON(fiber.Map{"error": "Failed to decrypt template content"})
	}
	content := string(contentBytes)

	// Get user email for variable substitution
	var userEmail string
	err = h.db.QueryRow(ctx, `SELECT email_plaintext FROM users WHERE id = $1`, userID).Scan(&userEmail)
	if err != nil {
		// Don't fail if we can't get user email, just skip substitution
		log.Printf("Failed to get user email for template variables: %v", err)
		userEmail = ""
	}

	// Substitute template variables
	content = substituteTemplateVariables(content, userEmail)

	// Increment template usage count
	_, err = h.db.Exec(ctx, `
		UPDATE templates SET usage_count = usage_count + 1 WHERE id = $1
	`, templateID)
	if err != nil {
		// Log error but don't fail the request
		log.Printf("Failed to increment template usage count: %v", err)
	}

	// Return decrypted template content for client-side E2E encryption
	// The frontend will create the note with proper E2E encryption
	return c.JSON(fiber.Map{
		"content": content,
		"tags":    []string{},
	})
}

// substituteTemplateVariables replaces template variables with actual values
func substituteTemplateVariables(content string, userEmail string) string {
	now := time.Now()

	// Date variables
	content = strings.ReplaceAll(content, "${date}", now.Format("2006-01-02"))
	content = strings.ReplaceAll(content, "${datetime}", now.Format("2006-01-02 15:04"))
	content = strings.ReplaceAll(content, "${time}", now.Format("15:04"))
	content = strings.ReplaceAll(content, "${year}", now.Format("2006"))
	content = strings.ReplaceAll(content, "${month}", now.Format("January"))
	content = strings.ReplaceAll(content, "${day}", now.Format("Monday"))

	// User variables
	if userEmail != "" {
		content = strings.ReplaceAll(content, "${person}", userEmail)
		content = strings.ReplaceAll(content, "${user}", userEmail)
		content = strings.ReplaceAll(content, "${email}", userEmail)
		content = strings.ReplaceAll(content, "${author}", userEmail)
		content = strings.ReplaceAll(content, "${developer}", userEmail)
		content = strings.ReplaceAll(content, "${reviewer}", userEmail)
	}

	return content
}
