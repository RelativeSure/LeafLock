package services

import (
	"context"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"leaflock/config"
	"leaflock/database"
)

func TestRenderTemplateEscapesValuesInHTMLOnly(t *testing.T) {
	tmpl := &EmailTemplate{Subject: "{{n}}", BodyHTML: "<p>{{n}}</p>", BodyText: "{{n}}"}
	subject, htmlBody, textBody := (&NotificationService{}).RenderTemplate(tmpl, map[string]string{"n": `<a href="x">Bob</a>`})

	require.Equal(t, `<p>&lt;a href=&#34;x&#34;&gt;Bob&lt;/a&gt;</p>`, htmlBody)
	require.Equal(t, `<a href="x">Bob</a>`, textBody)
	require.Equal(t, `<a href="x">Bob</a>`, subject)
}

// The seeded note_shared template must not ask for a note title (#920), and
// every placeholder must be filled by what SendNoteSharedNotification passes.
func TestNoteSharedTemplateHasNoTitleAndNoLeftoverPlaceholders(t *testing.T) {
	if testing.Short() {
		t.Skip("needs the test database (make test-db-up)")
	}
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = "postgres://test:test@localhost:5433/leaflock_test?sslmode=disable" // secretlint-disable-line
	}
	pool, err := database.SetupDatabase(url)
	if err != nil {
		t.Skipf("needs the test database (make test-db-up): %v", err)
	}
	t.Cleanup(pool.Close)

	svc := NewNotificationService(pool, nil)
	tmpl, err := svc.GetTemplate(context.Background(), "note_shared")
	require.NoError(t, err)
	require.NotContains(t, tmpl.BodyHTML+tmpl.BodyText+tmpl.Subject, "note_title")

	subject, htmlBody, textBody := svc.RenderTemplate(tmpl, map[string]string{
		"recipient_name": "Ann", "sender_name": "Bob", "permission": "read", "app_url": "https://notes.example",
	})
	for _, part := range []string{subject, htmlBody, textBody} {
		require.NotContains(t, part, "{{")
	}
	require.Contains(t, textBody, "Bob shared a note with you")
	require.Contains(t, htmlBody, `href="https://notes.example"`)

	// The real send path: template from the DB, app URL from FRONTEND_URL.
	// With SMTP off, EmailService logs the subject and returns nil.
	sender := NewNotificationService(pool, NewEmailService(&config.Config{FrontendURL: "https://notes.example"}))
	require.NoError(t, sender.SendNoteSharedNotification(context.Background(), "ann@example.invalid", "Ann", "Bob", "read"))
}
