package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	appcrypto "leaflock/crypto"
)

const (
	// Session durations
	SessionDuration    = 24 * time.Hour
	MFASessionDuration = 5 * time.Minute

	// Redis key prefixes
	sessionPrefix    = "session:"
	mfaSessionPrefix = "mfa_session:"
)

// ErrSessionEnded means the token opens no valid session. Any other error means
// the session could not be checked.
var ErrSessionEnded = errors.New("session ended")

// SessionManager handles session operations
type SessionManager struct {
	redis  *redis.Client
	crypto *appcrypto.CryptoService // Derived from system secret, not server encryption key
}

// NewSessionManager stores sessions in Redis, encrypted with crypto (keyed
// from AUTH_SECRET in NewService).
func NewSessionManager(rdb *redis.Client, crypto *appcrypto.CryptoService) *SessionManager {
	return &SessionManager{
		redis:  rdb,
		crypto: crypto,
	}
}

// CreateSession creates a new authenticated session. sessionEpoch must come
// from the query that read the password hash: a value read later would let a
// login that races with a password reset keep a valid session.
func (sm *SessionManager) CreateSession(ctx context.Context, userID uuid.UUID, ipAddress, userAgent string, mfaVerified bool, sessionEpoch int) (*Session, string, error) {
	// Generate secure session token (32 bytes = 256 bits)
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, "", fmt.Errorf("failed to generate session token: %w", err)
	}
	token := base64.URLEncoding.EncodeToString(tokenBytes)

	// Create session
	session := &Session{
		UserID:       userID,
		Token:        token,
		IPAddress:    ipAddress,
		UserAgent:    userAgent,
		CreatedAt:    time.Now().UTC(),
		ExpiresAt:    time.Now().UTC().Add(SessionDuration),
		MFAVerified:  mfaVerified,
		IsHalfAuthed: false,
		SessionEpoch: sessionEpoch,
	}

	// The Redis key holds the SHA-256 of the token, never the token itself
	tokenHash := sm.hashToken(token)
	redisKey := sessionPrefix + tokenHash

	// Serialize session
	sessionData, err := json.Marshal(session)
	if err != nil {
		return nil, "", fmt.Errorf("failed to marshal session: %w", err)
	}

	// Encrypt session data
	encryptedData, err := sm.crypto.EncryptBytes(sessionData)
	if err != nil {
		return nil, "", fmt.Errorf("failed to encrypt session: %w", err)
	}

	// Store in Redis with expiration
	if err := sm.redis.Set(ctx, redisKey, encryptedData, SessionDuration).Err(); err != nil {
		return nil, "", fmt.Errorf("failed to store session: %w", err)
	}

	return session, token, nil
}

// GetSession retrieves a session by token. The error is ErrSessionEnded unless
// Redis failed.
func (sm *SessionManager) GetSession(ctx context.Context, token string) (*Session, error) {
	tokenHash := sm.hashToken(token)
	redisKey := sessionPrefix + tokenHash

	// Get encrypted session from Redis
	encryptedData, err := sm.redis.Get(ctx, redisKey).Bytes()
	if err == redis.Nil {
		return nil, fmt.Errorf("%w: session not found or expired", ErrSessionEnded)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get session: %w", err)
	}

	// Decrypt session
	sessionData, err := sm.crypto.DecryptBytes(encryptedData)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to decrypt session: %w", ErrSessionEnded, err)
	}

	// Unmarshal session
	var session Session
	if err := json.Unmarshal(sessionData, &session); err != nil {
		return nil, fmt.Errorf("%w: failed to unmarshal session: %w", ErrSessionEnded, err)
	}

	// Check expiration
	if time.Now().UTC().After(session.ExpiresAt) {
		_ = sm.DeleteSession(ctx, token) // Clean up expired session
		return nil, fmt.Errorf("%w: session expired", ErrSessionEnded)
	}

	return &session, nil
}

// DeleteSession removes a session
func (sm *SessionManager) DeleteSession(ctx context.Context, token string) error {
	tokenHash := sm.hashToken(token)
	redisKey := sessionPrefix + tokenHash

	if err := sm.redis.Del(ctx, redisKey).Err(); err != nil {
		return fmt.Errorf("failed to delete session: %w", err)
	}

	return nil
}

// CreateMFASession creates a temporary MFA verification session. sessionEpoch
// follows the same rule as in CreateSession.
func (sm *SessionManager) CreateMFASession(ctx context.Context, userID uuid.UUID, email, ipAddress, userAgent string, mfaEnabled bool, sessionEpoch int) (string, error) {
	// Generate MFA session token
	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		return "", fmt.Errorf("failed to generate MFA session token: %w", err)
	}
	token := base64.URLEncoding.EncodeToString(tokenBytes)

	// Create MFA session
	mfaSession := &MFASession{
		UserID:           userID,
		Email:            email,
		IPAddress:        ipAddress,
		UserAgent:        userAgent,
		CreatedAt:        time.Now().UTC(),
		ExpiresAt:        time.Now().UTC().Add(MFASessionDuration),
		MFAEnabled:       mfaEnabled,
		PasswordVerified: true,
		SessionEpoch:     sessionEpoch,
	}

	// Hash token for Redis key
	tokenHash := sm.hashToken(token)
	redisKey := mfaSessionPrefix + tokenHash

	// Serialize and encrypt
	sessionData, err := json.Marshal(mfaSession)
	if err != nil {
		return "", fmt.Errorf("failed to marshal MFA session: %w", err)
	}

	encryptedData, err := sm.crypto.EncryptBytes(sessionData)
	if err != nil {
		return "", fmt.Errorf("failed to encrypt MFA session: %w", err)
	}

	// Store in Redis with expiration
	if err := sm.redis.Set(ctx, redisKey, encryptedData, MFASessionDuration).Err(); err != nil {
		return "", fmt.Errorf("failed to store MFA session: %w", err)
	}

	return token, nil
}

// GetMFASession retrieves an MFA session
func (sm *SessionManager) GetMFASession(ctx context.Context, token string) (*MFASession, error) {
	tokenHash := sm.hashToken(token)
	redisKey := mfaSessionPrefix + tokenHash

	// Get encrypted session from Redis
	encryptedData, err := sm.redis.Get(ctx, redisKey).Bytes()
	if err == redis.Nil {
		return nil, fmt.Errorf("MFA session not found or expired")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get MFA session: %w", err)
	}

	// Decrypt session
	sessionData, err := sm.crypto.DecryptBytes(encryptedData)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt MFA session: %w", err)
	}

	// Unmarshal session
	var mfaSession MFASession
	if err := json.Unmarshal(sessionData, &mfaSession); err != nil {
		return nil, fmt.Errorf("failed to unmarshal MFA session: %w", err)
	}

	// Check expiration
	if time.Now().UTC().After(mfaSession.ExpiresAt) {
		_ = sm.DeleteMFASession(ctx, token) // Clean up expired session
		return nil, fmt.Errorf("MFA session expired")
	}

	return &mfaSession, nil
}

// DeleteMFASession removes an MFA session
func (sm *SessionManager) DeleteMFASession(ctx context.Context, token string) error {
	tokenHash := sm.hashToken(token)
	redisKey := mfaSessionPrefix + tokenHash

	if err := sm.redis.Del(ctx, redisKey).Err(); err != nil {
		return fmt.Errorf("failed to delete MFA session: %w", err)
	}

	return nil
}

// DeleteUserSessions removes a user's sessions and pending MFA logins from
// Redis. Nothing indexes them by user, so it reads every session: fine for
// deleting an account, too slow for anything frequent.
func (sm *SessionManager) DeleteUserSessions(ctx context.Context, userID uuid.UUID) error {
	// Two scans: a pattern matches the whole key, so session:* skips mfa_session:*
	for _, prefix := range []string{sessionPrefix, mfaSessionPrefix} {
		var owned []string
		var cursor uint64
		for {
			keys, next, err := sm.redis.Scan(ctx, cursor, prefix+"*", 500).Result()
			if err != nil {
				return fmt.Errorf("failed to scan sessions: %w", err)
			}
			page, err := sm.ownedBy(ctx, userID, keys)
			if err != nil {
				return err
			}
			owned = append(owned, page...)
			if next == 0 {
				break
			}
			cursor = next
		}
		if len(owned) == 0 {
			continue
		}
		if err := sm.redis.Del(ctx, owned...).Err(); err != nil {
			return fmt.Errorf("failed to delete sessions: %w", err)
		}
	}
	return nil
}

// ownedBy returns the keys whose session belongs to userID. It skips entries
// that expired since the scan or don't decrypt with the current key.
func (sm *SessionManager) ownedBy(ctx context.Context, userID uuid.UUID, keys []string) ([]string, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	values, err := sm.redis.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, fmt.Errorf("failed to read sessions: %w", err)
	}

	var owned []string
	for i, value := range values {
		encrypted, ok := value.(string)
		if !ok {
			continue
		}
		data, err := sm.crypto.DecryptBytes([]byte(encrypted))
		if err != nil {
			continue
		}
		var session struct {
			UserID uuid.UUID `json:"user_id"`
		}
		if json.Unmarshal(data, &session) == nil && session.UserID == userID {
			owned = append(owned, keys[i])
		}
	}
	return owned, nil
}

// hashToken derives the Redis key for a session token. Tokens are 256 bits
// from crypto/rand, so they can't be brute-forced and a fast hash is enough.
// A slow hash (Argon2) here let unauthenticated requests with junk tokens
// cost 32 MiB each.
func (sm *SessionManager) hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "v2:" + base64.URLEncoding.EncodeToString(sum[:])
}

// RefreshSession extends the session expiration
func (sm *SessionManager) RefreshSession(ctx context.Context, token string) error {
	session, err := sm.GetSession(ctx, token)
	if err != nil {
		return err
	}

	// Update expiration
	session.ExpiresAt = time.Now().UTC().Add(SessionDuration)

	// Re-save session
	tokenHash := sm.hashToken(token)
	redisKey := sessionPrefix + tokenHash

	sessionData, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("failed to marshal session: %w", err)
	}

	encryptedData, err := sm.crypto.EncryptBytes(sessionData)
	if err != nil {
		return fmt.Errorf("failed to encrypt session: %w", err)
	}

	if err := sm.redis.Set(ctx, redisKey, encryptedData, SessionDuration).Err(); err != nil {
		return fmt.Errorf("failed to refresh session: %w", err)
	}

	return nil
}
