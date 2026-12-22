package services

import (
	"testing"

	"github.com/stretchr/testify/require"

	"leaflock/config"
)

// The reset email read its template from the working directory, where the
// Docker image had none, so it was never sent.
func TestPasswordResetEmailIsSentFromAnyDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	port, received := startSMTP(t)
	svc := NewEmailService(&config.Config{
		SMTPEnabled: true, SMTPHost: "127.0.0.1", SMTPPort: port,
		SMTPFrom: "LeafLock <noreply@example.com>", FrontendURL: "https://notes.example",
	})
	require.NoError(t, svc.SendPasswordResetEmail("ann@example.com", "the-token", "203.0.113.7"))
	messages := received()
	require.Len(t, messages, 1)
	require.Contains(t, messages[0], "the-token")
}
