package auth

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"leaflock/database"
)

// A reset leaves no key that the new password can't open: the account key, the
// key pair, and the notes others shared for that key pair (#837).
func TestPasswordResetDropsKeysAndSharedNotes(t *testing.T) {
	pool, cleanup := setupAuthTestDB(t)
	defer cleanup()
	ctx := context.Background()

	newUser := func() (id, noteID uuid.UUID) {
		var workspaceID uuid.UUID
		require.NoError(t, pool.QueryRow(ctx, `
			INSERT INTO users (email_plaintext, email_hash, password_hash, salt, account_key_encrypted, public_key, private_key_encrypted)
			VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt', 'a', 'p', 'k') RETURNING id`,
			fmt.Sprintf("reset-%s@example.com", uuid.NewString())).Scan(&id))
		t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id) })
		require.NoError(t, pool.QueryRow(ctx, `INSERT INTO workspaces (owner_id) VALUES ($1) RETURNING id`, id).Scan(&workspaceID))
		require.NoError(t, pool.QueryRow(ctx, `
			INSERT INTO notes (workspace_id, title_encrypted, content_encrypted, content_hash, created_by)
			VALUES ($1, 't', 'c', 'h', $2) RETURNING id`, workspaceID, id).Scan(&noteID))
		return id, noteID
	}
	owner, sharedNote := newUser()
	user, ownNote := newUser()
	_, err := pool.Exec(ctx, `
		INSERT INTO note_keys (note_id, user_id, key_encrypted, sender_public_key)
		VALUES ($1, $2, 'k', NULL), ($1, $3, 'k', 'p'), ($4, $3, 'k', NULL)`, sharedNote, owner, user, ownNote)
	require.NoError(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO collaborations (note_id, user_id, permission) VALUES ($1, $2, 'write')`, sharedNote, user)
	require.NoError(t, err)

	_, err = pool.Exec(ctx, `
		INSERT INTO contact_keys (user_id, contact_id, public_key_encrypted)
		VALUES ($1, $2, 'c'), ($2, $1, 'c')`, owner, user)
	require.NoError(t, err)

	pm := NewPasswordManager(pool)
	token, err := pm.CreateResetToken(ctx, user, "", "")
	require.NoError(t, err)
	require.NoError(t, pm.CompletePasswordReset(ctx, token, "NewSecureP@ssw0rd123!"))

	var keysGone bool
	var collaborations, ownKeys, sharedKeys int
	require.NoError(t, pool.QueryRow(ctx, `
		SELECT account_key_encrypted IS NULL AND public_key IS NULL AND private_key_encrypted IS NULL,
		       (SELECT COUNT(*) FROM collaborations WHERE user_id = $1),
		       (SELECT COUNT(*) FROM note_keys WHERE user_id = $1 AND note_id = $2),
		       (SELECT COUNT(*) FROM note_keys WHERE note_id = $3)
		FROM users WHERE id = $1`, user, ownNote, sharedNote).Scan(&keysGone, &collaborations, &ownKeys, &sharedKeys))
	require.True(t, keysGone)
	require.Zero(t, collaborations)
	require.Equal(t, 1, ownKeys)
	require.Equal(t, 1, sharedKeys, "the owner keeps theirs")

	var lostNote uuid.UUID
	var permission string
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT note_id, permission FROM lost_access WHERE user_id = $1`, user).Scan(&lostNote, &permission))
	require.Equal(t, sharedNote, lostNote)
	require.Equal(t, "write", permission)

	// The owner still remembers the old key, so their browser notices the new one
	var rememberedBy uuid.UUID
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT user_id FROM contact_keys WHERE user_id IN ($1, $2)`, owner, user).Scan(&rememberedBy))
	require.Equal(t, owner, rememberedBy)
	var rows int
	require.NoError(t, pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM contact_keys WHERE user_id IN ($1, $2)`, owner, user).Scan(&rows))
	require.Equal(t, 1, rows)
}

// meetAtBeginDB lets no transaction start until all of them want to.
type meetAtBeginDB struct {
	database.Database
	all *sync.WaitGroup
}

func (d meetAtBeginDB) Begin(ctx context.Context) (pgx.Tx, error) {
	d.all.Done()
	d.all.Wait()
	return d.Database.Begin(ctx)
}

// Both resets have checked their token before either transaction starts (#1069).
func TestOnlyOneOfTwoResetsAtTheSameTimeSucceeds(t *testing.T) {
	pool, cleanup := setupAuthTestDB(t)
	defer cleanup()
	ctx := context.Background()

	for name, tokenCount := range map[string]int{"one token": 1, "two tokens of one user": 2} {
		t.Run(name, func(t *testing.T) {
			var id uuid.UUID
			require.NoError(t, pool.QueryRow(ctx, `
				INSERT INTO users (email_plaintext, email_hash, password_hash, salt)
				VALUES ($1, sha256(convert_to($1, 'UTF8')), 'x', 'salt') RETURNING id`,
				fmt.Sprintf("two-resets-%s@example.com", uuid.NewString())).Scan(&id))
			t.Cleanup(func() {
				_, _ = pool.Exec(ctx, `DELETE FROM audit_log WHERE user_id = $1`, id)
				_, _ = pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
			})
			var tokens []string
			for range tokenCount {
				token, err := NewPasswordManager(pool).CreateResetToken(ctx, id, "", "")
				require.NoError(t, err)
				tokens = append(tokens, token)
			}

			var atBegin, done sync.WaitGroup
			atBegin.Add(2)
			pm := NewPasswordManager(meetAtBeginDB{Database: pool, all: &atBegin})
			passwords := []string{"FirstSecureP@ssw0rd1!", "SecondSecureP@ssw0rd2!"}
			errs := make([]error, 2)
			for i := range errs {
				done.Go(func() { errs[i] = pm.CompletePasswordReset(ctx, tokens[i%tokenCount], passwords[i]) })
			}
			done.Wait()

			winner := 0
			if errs[0] != nil {
				winner = 1
			}
			require.NoError(t, errs[winner])
			require.ErrorIs(t, errs[1-winner], errResetTokenUsed)

			var hash string
			var salt []byte
			var epoch int
			require.NoError(t, pool.QueryRow(ctx,
				`SELECT password_hash, salt, session_epoch FROM users WHERE id = $1`, id).Scan(&hash, &salt, &epoch))
			require.True(t, pm.VerifyPassword(passwords[winner], hash, salt), "the password of the reset that succeeded")
			require.Equal(t, 2, epoch, "changed once")
			for _, token := range tokens {
				_, err := pm.VerifyResetToken(ctx, token)
				require.ErrorIs(t, err, errResetTokenUsed)
			}
		})
	}
}
