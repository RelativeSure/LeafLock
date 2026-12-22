package services

import (
	"context"
	"errors"
	"fmt"
	"html"
	"strings"

	"leaflock/database"
)

// NotificationService handles email notifications based on database templates
type NotificationService struct {
	db           database.Database
	emailService *EmailService
}

// NewNotificationService creates a new notification service
func NewNotificationService(db database.Database, emailService *EmailService) *NotificationService {
	return &NotificationService{
		db:           db,
		emailService: emailService,
	}
}

// EmailTemplate represents an email template from the database
type EmailTemplate struct {
	Name      string
	Subject   string
	BodyHTML  string
	BodyText  string
	Variables []string
}

// GetTemplate retrieves an email template from the database
func (s *NotificationService) GetTemplate(ctx context.Context, name string) (*EmailTemplate, error) {
	var template EmailTemplate
	err := s.db.QueryRow(ctx, `
		SELECT name, subject, body_html, body_text
		FROM email_templates
		WHERE name = $1`,
		name).Scan(&template.Name, &template.Subject, &template.BodyHTML, &template.BodyText)

	if err != nil {
		return nil, err
	}

	return &template, nil
}

// RenderTemplate fills the {{name}} placeholders. Values are HTML-escaped in
// the HTML body: some, like sender_name, are text another user chose.
func (s *NotificationService) RenderTemplate(template *EmailTemplate, variables map[string]string) (subject, htmlBody, textBody string) {
	subject = template.Subject
	htmlBody = template.BodyHTML
	textBody = template.BodyText

	for key, value := range variables {
		placeholder := "{{" + key + "}}"
		subject = strings.ReplaceAll(subject, placeholder, value)
		htmlBody = strings.ReplaceAll(htmlBody, placeholder, html.EscapeString(value))
		textBody = strings.ReplaceAll(textBody, placeholder, value)
	}

	return subject, htmlBody, textBody
}

// SendNotificationEmail sends a notification email using a template
func (s *NotificationService) SendNotificationEmail(ctx context.Context, to, templateName string, variables map[string]string) error {
	// Get template from database
	template, err := s.GetTemplate(ctx, templateName)
	if err != nil {
		return err
	}

	// Render template with variables
	subject, htmlBody, textBody := s.RenderTemplate(template, variables)

	// Send email
	return s.emailService.SendEmail(to, subject, htmlBody, textBody)
}

// SendNoteSharedNotification emails recipientEmail that senderName shared a
// note with them. It carries no title: titles are encrypted in the browser,
// so the server can't read them (#920).
func (s *NotificationService) SendNoteSharedNotification(ctx context.Context, recipientEmail, recipientName, senderName, permission string) error {
	appURL := ""
	if s.emailService != nil && s.emailService.config != nil {
		appURL = s.emailService.config.FrontendURL
	}
	variables := map[string]string{
		"recipient_name": recipientName,
		"sender_name":    senderName,
		"permission":     permission,
		"app_url":        appURL,
	}
	return s.SendNotificationEmail(ctx, recipientEmail, "note_shared", variables)
}

// SendAccessLostEmails tells owners who lost access to their notes by resetting
// their password (#1001): one email for each owner and person. It takes every
// row of lost_access not handled yet, and handles each only once, so an email
// that fails is not sent again. Owners who turned emails off get none.
func (s *NotificationService) SendAccessLostEmails(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `
		WITH new AS (
			UPDATE lost_access SET owner_notified = true
			WHERE NOT owner_notified
			RETURNING note_id, user_id
		)
		SELECT o.email_plaintext, COALESCE(o.display_name, o.email_plaintext), p.email_plaintext, COUNT(*)
		FROM new
		JOIN notes n ON n.id = new.note_id AND n.deleted_at IS NULL
		JOIN workspaces w ON w.id = n.workspace_id
		JOIN users o ON o.id = w.owner_id AND COALESCE(o.email_on_note_shared, true)
		JOIN users p ON p.id = new.user_id
		GROUP BY o.id, p.id`)
	if err != nil {
		return err
	}
	type message struct {
		to, ownerName, person string
		count                 int
	}
	var messages []message
	for rows.Next() {
		var m message
		if err := rows.Scan(&m.to, &m.ownerName, &m.person, &m.count); err != nil {
			rows.Close()
			return err
		}
		messages = append(messages, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var failed error
	for _, m := range messages {
		count := "1 note"
		if m.count > 1 {
			count = fmt.Sprintf("%d notes", m.count)
		}
		failed = errors.Join(failed, s.SendNotificationEmail(ctx, m.to, "access_lost", map[string]string{
			"owner_name": m.ownerName,
			"person":     m.person,
			"count":      count,
			"app_url":    s.emailService.config.FrontendURL,
		}))
	}
	return failed
}

// SendPasswordResetEmail sends a password reset email
func (s *NotificationService) SendPasswordResetEmail(ctx context.Context, userEmail, userName, resetURL string) error {
	variables := map[string]string{
		"user_name": userName,
		"reset_url": resetURL,
	}
	return s.SendNotificationEmail(ctx, userEmail, "password_reset", variables)
}

// CheckUserEmailPreference reports whether userID wants emails of
// preferenceType. "note_shared" is the Email Notifications switch in Settings.
func (s *NotificationService) CheckUserEmailPreference(ctx context.Context, userID, preferenceType string) (bool, error) {
	var enabled bool
	var query string
	switch preferenceType {
	case "note_shared":
		query = `SELECT COALESCE(email_on_note_shared, true) FROM users WHERE id = $1`
	case "collaboration":
		query = `SELECT COALESCE(email_on_collaboration, true) FROM users WHERE id = $1`
	case "mention":
		query = `SELECT COALESCE(email_on_mention, true) FROM users WHERE id = $1`
	default:
		return false, fmt.Errorf("unknown email preference %q", preferenceType)
	}

	err := s.db.QueryRow(ctx, query, userID).Scan(&enabled)
	if err != nil {
		return false, err
	}

	return enabled, nil
}
