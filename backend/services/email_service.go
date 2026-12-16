package services

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"html/template"
	"log"
	"net/smtp"
	"path/filepath"
	"strings"
	"time"

	"github.com/jordan-wright/email"
	"leaflock/config"
)

// EmailService handles email sending operations
type EmailService struct {
	config *config.Config
}

// NewEmailService creates a new email service
func NewEmailService(cfg *config.Config) *EmailService {
	return &EmailService{
		config: cfg,
	}
}

// EmailData represents data for email templates
type EmailData struct {
	Subject       string
	RecipientName string
	AppName       string
	AppURL        string
	Year          int
	// Additional template-specific fields
	Data map[string]interface{}
}

// SendEmail sends over SMTP and tries three times, waiting 1s and then 2s.
// With SMTP disabled it only logs the subject.
func (s *EmailService) SendEmail(to string, subject string, htmlBody string, textBody string) error {
	if !s.config.SMTPEnabled {
		// Development mode: Log what would be sent without actually sending
		// This prevents accidental emails during development/testing while
		// providing visibility into email generation for debugging
		log.Printf("[EMAIL-DISABLED] Would send email, subject: %s", subject)
		log.Printf("[EMAIL-PREVIEW] HTML Length: %d bytes, Text Length: %d bytes", len(htmlBody), len(textBody))
		return nil
	}

	e := email.NewEmail()
	e.From = s.config.SMTPFrom
	e.To = []string{to}
	e.Subject = subject
	e.HTML = []byte(htmlBody)
	e.Text = []byte(textBody)

	// SMTP_INSECURE skips certificate checks, for local SMTP servers only
	var tlsConfig *tls.Config
	if s.config.SMTPInsecure {
		tlsConfig = &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         s.config.SMTPHost,
		}
	} else {
		tlsConfig = &tls.Config{
			ServerName: s.config.SMTPHost,
		}
	}

	// Three tries for transient SMTP failures, waiting 1s and then 2s
	var lastErr error
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(time.Duration(i) * time.Second) // 1s, then 2s
		}

		var err error
		if s.config.SMTPUseTLS {
			// TLS connection with authentication
			auth := smtp.PlainAuth("", s.config.SMTPUser, s.config.SMTPPassword, s.config.SMTPHost)
			addr := fmt.Sprintf("%s:%d", s.config.SMTPHost, s.config.SMTPPort)
			err = e.SendWithTLS(addr, auth, tlsConfig)
		} else {
			// Plain text connection (development/internal SMTP)
			addr := fmt.Sprintf("%s:%d", s.config.SMTPHost, s.config.SMTPPort)
			err = e.Send(addr, nil)
		}

		if err == nil {
			log.Printf("Email sent, subject: %s", subject)
			return nil
		}
		lastErr = err
		log.Printf("[WARN] Email send attempt %d failed: %v", i+1, err)
	}

	log.Printf("Failed to send email after 3 attempts: %v", lastErr)
	return fmt.Errorf("failed to send email: %w", lastErr)
}

// SendTemplateEmail renders templates/emails/<name>.html with data and sends it,
// with a text part made by stripHTMLTags.
func (s *EmailService) SendTemplateEmail(to string, templateName string, data EmailData) error {
	// Set default values
	if data.AppName == "" {
		data.AppName = "LeafLock"
	}
	if data.AppURL == "" {
		data.AppURL = "https://leaflock.app" // Update with your actual URL
	}
	if data.Year == 0 {
		data.Year = time.Now().Year()
	}

	// Load and parse template
	// Templates follow the convention: templates/emails/{name}.html
	// This allows easy organization and discovery of email templates.
	// Read on every send; templates are small and emails are rare.
	htmlPath := filepath.Join("templates", "emails", templateName+".html")
	htmlTmpl, err := template.ParseFiles(htmlPath)
	if err != nil {
		return fmt.Errorf("failed to load email template %s: %w", templateName, err)
	}

	// Render HTML
	var htmlBuffer bytes.Buffer
	if err := htmlTmpl.Execute(&htmlBuffer, data); err != nil {
		return fmt.Errorf("failed to render email template %s: %w", templateName, err)
	}

	// The text part is made from the HTML, so templates exist only as HTML
	textBody := stripHTMLTags(htmlBuffer.String())

	return s.SendEmail(to, data.Subject, htmlBuffer.String(), textBody)
}

// stripHTMLTags turns an HTML email into its text part: line breaks for <br>,
// </p>, </div> and </li>, then every tag removed.
func stripHTMLTags(html string) string {
	// Remove HTML tags using simple string replacement
	text := html
	text = strings.ReplaceAll(text, "<br>", "\n")
	text = strings.ReplaceAll(text, "<br/>", "\n")
	text = strings.ReplaceAll(text, "<br />", "\n")
	text = strings.ReplaceAll(text, "</p>", "\n\n")
	text = strings.ReplaceAll(text, "</div>", "\n")
	text = strings.ReplaceAll(text, "</li>", "\n")

	// Remove all remaining HTML tags
	var result strings.Builder
	inTag := false
	for _, char := range text {
		if char == '<' {
			inTag = true
		} else if char == '>' {
			inTag = false
		} else if !inTag {
			result.WriteRune(char)
		}
	}

	// Clean up multiple newlines
	cleaned := strings.ReplaceAll(result.String(), "\n\n\n", "\n\n")
	cleaned = strings.TrimSpace(cleaned)

	return cleaned
}

// SendWelcomeEmail sends the welcome template. Nothing calls it yet.
func (s *EmailService) SendWelcomeEmail(toEmail string, userName string) error {
	data := EmailData{
		Subject:       "Welcome to LeafLock! 🔒",
		RecipientName: userName,
		Data: map[string]interface{}{
			"getting_started_url": "https://docs.leaflock.app/getting-started",
			"docs_url":            "https://docs.leaflock.app",
		},
	}
	return s.SendTemplateEmail(toEmail, "welcome", data)
}

// SendPasswordResetEmail sends the password_reset template with the link, its
// 15-minute expiry, and the requesting IP and time.
func (s *EmailService) SendPasswordResetEmail(toEmail string, resetToken string, ipAddress string) error {
	resetURL := fmt.Sprintf("%s/reset-password?token=%s", s.config.FrontendURL, resetToken)

	data := EmailData{
		Subject: "LeafLock Password Reset Request",
		Data: map[string]interface{}{
			"reset_url":    resetURL,
			"expires_in":   "15 minutes",
			"ip_address":   ipAddress,
			"request_time": time.Now().Format("2006-01-02 15:04:05 MST"),
		},
	}
	return s.SendTemplateEmail(toEmail, "password_reset", data)
}

// SendPasswordChangedEmail sends the password_changed template with the time
// and IP of the change. Nothing calls it yet.
func (s *EmailService) SendPasswordChangedEmail(toEmail string, ipAddress string) error {
	data := EmailData{
		Subject: "Your LeafLock Password Was Changed",
		Data: map[string]interface{}{
			"change_time": time.Now().Format("2006-01-02 15:04:05 MST"),
			"ip_address":  ipAddress,
		},
	}
	return s.SendTemplateEmail(toEmail, "password_changed", data)
}
