package services

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"leaflock/config"
	"leaflock/database"
)

// startSMTP accepts mail on a local port and returns every message it gets.
func startSMTP(t *testing.T) (port int, received func() []string) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	messages := make(chan string, 20)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				in := bufio.NewReader(conn)
				say := func(line string) { _, _ = fmt.Fprint(conn, line+"\r\n") }
				say("220 test")
				var body strings.Builder
				for inData := false; ; {
					line, err := in.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case inData && line == ".\r\n":
						messages <- body.String()
						inData = false
						say("250 ok")
					case inData:
						body.WriteString(line)
					case strings.HasPrefix(line, "DATA"):
						inData = true
						say("354 go on")
					case strings.HasPrefix(line, "QUIT"):
						say("221 bye")
						return
					default:
						say("250 ok")
					}
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port, func() (all []string) {
		for {
			select {
			case m := <-messages:
				all = append(all, m)
			default:
				return all
			}
		}
	}
}

func TestSendAccessLostEmails(t *testing.T) {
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
	ctx := context.Background()

	newUser := func(wantsEmail bool) (id uuid.UUID, email string) {
		email = fmt.Sprintf("lost-%s@example.com", uuid.NewString())
		require.NoError(t, pool.QueryRow(ctx, `
			INSERT INTO users (email_plaintext, email_hash, password_hash, salt, email_on_note_shared)
			VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt', $2) RETURNING id`, email, wantsEmail).Scan(&id))
		t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id) })
		return id, email
	}
	person, personEmail := newUser(true)
	loseNotes := func(owner uuid.UUID, count int) {
		var workspace uuid.UUID
		require.NoError(t, pool.QueryRow(ctx, `INSERT INTO workspaces (owner_id) VALUES ($1) RETURNING id`, owner).Scan(&workspace))
		_, err := pool.Exec(ctx, `
			WITH n AS (
				INSERT INTO notes (workspace_id, title_encrypted, content_encrypted, content_hash, created_by)
				SELECT $1, 't', 'c', 'h', $2 FROM generate_series(1, $4::int) RETURNING id
			)
			INSERT INTO lost_access (note_id, user_id, permission) SELECT id, $3, 'read' FROM n`,
			workspace, owner, person, count)
		require.NoError(t, err)
	}
	owner, ownerEmail := newUser(true)
	quiet, quietEmail := newUser(false)
	loseNotes(owner, 2)
	loseNotes(quiet, 1)

	port, received := startSMTP(t)
	svc := NewNotificationService(pool, NewEmailService(&config.Config{
		SMTPEnabled: true, SMTPHost: "127.0.0.1", SMTPPort: port,
		SMTPFrom: "LeafLock <noreply@example.com>", FrontendURL: "https://notes.example",
	}))
	require.NoError(t, svc.SendAccessLostEmails(ctx))
	require.NoError(t, svc.SendAccessLostEmails(ctx), "a second run has nothing to send")

	// Other packages' tests may have left rows of their own
	var ours []string
	for _, message := range received() {
		require.NotContains(t, message, quietEmail)
		if strings.Contains(message, "To: <"+ownerEmail+">") {
			ours = append(ours, strings.ReplaceAll(message, "=\r\n", ""))
		}
	}
	require.Len(t, ours, 1)
	require.Contains(t, ours[0], personEmail)
	require.Contains(t, ours[0], "2 notes")
	require.Contains(t, ours[0], "https://notes.example")
	require.NotContains(t, ours[0], "{{")
	require.NotContains(t, ours[0], `\n`)
}
