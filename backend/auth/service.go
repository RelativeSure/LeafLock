package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	appcrypto "leaflock/crypto"
	"leaflock/database"
	"leaflock/utils"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
)

var ErrEmailAlreadyExists = errors.New("email already exists")

type registerOptionKey string

const skipAutoLoginKey registerOptionKey = "skip_auto_login"

func WithSkipAutoLogin(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipAutoLoginKey, true)
}

func shouldSkipAutoLogin(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	value, _ := ctx.Value(skipAutoLoginKey).(bool)
	return value
}

// Service coordinates all auth operations
type Service struct {
	db       database.Database
	session  sessionManager
	password *PasswordManager
	mfa      *MFAManager
}

type sessionManager interface {
	CreateSession(ctx context.Context, userID uuid.UUID, ipAddress, userAgent string, mfaVerified bool, sessionEpoch int) (*Session, string, error)
	CreateMFASession(ctx context.Context, userID uuid.UUID, email, ipAddress, userAgent string, mfaEnabled bool, sessionEpoch int) (string, error)
	GetMFASession(ctx context.Context, token string) (*MFASession, error)
	DeleteMFASession(ctx context.Context, token string) error
	DeleteSession(ctx context.Context, token string) error
	GetSession(ctx context.Context, token string) (*Session, error)
	DeleteUserSessions(ctx context.Context, userID uuid.UUID) error
	CreateLiveTicket(ctx context.Context, sessionToken string, noteID uuid.UUID) (string, error)
	TakeLiveTicket(ctx context.Context, ticket string) (*LiveTicket, error)
}

const defaultEncryptionVersion = 2

// NewService creates the auth service. MFA secrets and sessions are encrypted
// with keys derived from systemSecret (AUTH_SECRET).
func NewService(db database.Database, rdb *redis.Client, systemSecret string) *Service {
	// Derive MFA encryption key from system secret (deterministic, per-deployment)
	mfaKey := sha256.Sum256(append([]byte(systemSecret), []byte("-mfa-encryption")...))
	mfaCrypto := appcrypto.NewCryptoService(mfaKey[:])

	// Derive session encryption key from system secret (deterministic, per-deployment)
	sessionKey := sha256.Sum256(append([]byte(systemSecret), []byte("-session-encryption")...))
	sessionCrypto := appcrypto.NewCryptoService(sessionKey[:])

	return &Service{
		db:       db,
		session:  NewSessionManager(rdb, sessionCrypto),
		password: NewPasswordManager(db),
		mfa:      NewMFAManager(db, mfaCrypto),
	}
}

// Register registers a new user
func (s *Service) Register(ctx context.Context, email, password string) (*AuthResponse, error) {
	// Validate password strength
	if err := s.password.ValidatePasswordStrength(password); err != nil {
		return nil, err
	}

	// Generate salt
	salt, err := s.password.GenerateSalt()
	if err != nil {
		return nil, err
	}

	// Hash password
	passwordHash := s.password.HashPassword(password, salt)

	// Create email hashes
	emailBytes := []byte(strings.ToLower(strings.TrimSpace(email)))
	emailHash := sha256.Sum256(emailBytes)

	// Email is stored in plain text: password reset and notifications need it
	// Sensitive user content (notes) remains encrypted with password-derived keys

	// Create deterministic search hash for login
	searchHash := sha256.Sum256(append(emailBytes, []byte("search-salt")...))

	// Begin transaction
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx)
	}()

	// Insert user
	userID := uuid.Must(uuid.NewV7())
	var sessionEpoch int
	insertUserQuery := `
		INSERT INTO users (
			id, email_hash, email_plaintext, email_search_hash,
			password_hash, salt,
			created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, NOW(), NOW())
		RETURNING id, session_epoch
	`

	err = tx.QueryRow(ctx, insertUserQuery,
		userID, emailHash[:], email, searchHash[:],
		passwordHash, salt,
	).Scan(&userID, &sessionEpoch)
	if err != nil {
		if strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "unique") {
			return nil, ErrEmailAlreadyExists
		}
		return nil, fmt.Errorf("failed to create user: %w", err)
	}

	// Create GDPR deletion key
	deletionKey := make([]byte, 32)
	if _, err := rand.Read(deletionKey); err != nil {
		return nil, fmt.Errorf("failed to generate deletion key: %w", err)
	}

	insertGDPRQuery := `
		INSERT INTO gdpr_keys (email_hash, deletion_key)
		VALUES ($1, $2)
	`
	_, err = tx.Exec(ctx, insertGDPRQuery, emailHash[:], deletionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create GDPR key: %w", err)
	}

	// Create default workspace
	workspaceID := uuid.Must(uuid.NewV7())

	insertWorkspaceQuery := `
		INSERT INTO workspaces (id, owner_id)
		VALUES ($1, $2)
	`
	_, err = tx.Exec(ctx, insertWorkspaceQuery, workspaceID, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to create workspace: %w", err)
	}

	// Assign user role
	assignRoleQuery := `
		INSERT INTO user_roles (user_id, role_id)
		SELECT $1, id FROM roles WHERE name = 'user'
	`
	_, err = tx.Exec(ctx, assignRoleQuery, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to assign role: %w", err)
	}

	// Commit transaction
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %w", err)
	}

	// No email in the metadata: audit_log is plain JSON and user_id already
	// says who registered
	s.auditLog(ctx, userID, "user_registered", map[string]interface{}{
		"workspace_id": workspaceID.String(),
	})

	if shouldSkipAutoLogin(ctx) {
		return &AuthResponse{
			UserID:            userID.String(),
			WorkspaceID:       workspaceID.String(),
			IsAdmin:           false,
			EncryptionSalt:    base64.StdEncoding.EncodeToString(salt),
			EncryptionVersion: defaultEncryptionVersion,
		}, nil
	}

	ipAddress := utils.GetClientIPFromContext(ctx)
	userAgent := utils.GetUserAgentFromContext(ctx)

	session, _, err := s.session.CreateSession(ctx, userID, ipAddress, userAgent, false, sessionEpoch)
	if err != nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}

	return &AuthResponse{
		UserID:      userID.String(),
		WorkspaceID: workspaceID.String(),
		IsAdmin:     false,
		ExpiresAt:   session.ExpiresAt,
		EncryptionSalt: func() string {
			if len(salt) == 0 {
				return ""
			}
			return base64.StdEncoding.EncodeToString(salt)
		}(),
		EncryptionVersion: defaultEncryptionVersion,
	}, nil
}

// Login authenticates a user
func (s *Service) Login(ctx context.Context, email, password, mfaCode string) (*AuthResponse, error) {
	// Create deterministic search hash
	emailBytes := []byte(strings.ToLower(strings.TrimSpace(email)))
	searchHash := sha256.Sum256(append(emailBytes, []byte("search-salt")...))

	// Look up user. session_epoch must come from the same read as password_hash:
	// if a reset commits after it, the new session has the old epoch.
	query := `
		SELECT id, password_hash, salt, mfa_enabled, mfa_secret_encrypted,
		       failed_attempts, locked_until, is_admin, session_epoch
		FROM users
		WHERE email_search_hash = $1 AND deleted_at IS NULL
	`

	var userID uuid.UUID
	var passwordHash string
	var salt []byte
	var mfaEnabled bool
	var mfaSecretEncrypted []byte
	var failedAttempts int
	var lockedUntil *time.Time
	var isAdmin bool
	var sessionEpoch int

	err := s.db.QueryRow(ctx, query, searchHash[:]).Scan(
		&userID, &passwordHash, &salt, &mfaEnabled, &mfaSecretEncrypted,
		&failedAttempts, &lockedUntil, &isAdmin, &sessionEpoch,
	)
	if err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	// Check account lock
	if lockedUntil != nil && time.Now().UTC().Before(*lockedUntil) {
		return nil, fmt.Errorf("account locked until %s", lockedUntil.Format(time.RFC3339))
	}

	// Verify password
	if !s.password.VerifyPassword(password, passwordHash, salt) {
		// Increment failed attempts
		s.incrementFailedAttempts(ctx, userID, failedAttempts)

		// Log failed login attempt
		s.auditLog(ctx, userID, "login_failed", map[string]interface{}{
			"reason":   "invalid_password",
			"attempts": failedAttempts + 1,
		})

		return nil, fmt.Errorf("invalid credentials")
	}

	// Reset failed attempts on successful password verification
	s.resetFailedAttempts(ctx, userID)

	// Check if MFA is enabled
	if mfaEnabled {
		// If MFA code provided, verify it
		if mfaCode != "" {
			// Decrypt MFA secret using MFA manager's crypto
			secretBytes, err := s.mfa.crypto.DecryptBytes(mfaSecretEncrypted)
			if err != nil {
				return nil, fmt.Errorf("failed to decrypt MFA secret: %w", err)
			}

			// Verify TOTP code
			valid := s.mfa.VerifyTOTP(string(secretBytes), mfaCode)
			if !valid {
				// Try as backup code
				valid, err := s.mfa.VerifyBackupCode(ctx, userID, mfaCode)
				if err != nil || !valid {
					return nil, fmt.Errorf("invalid MFA code")
				}
			}

			// MFA verified, create full session
			return s.createAuthResponse(ctx, userID, isAdmin, true, sessionEpoch)
		}

		// MFA required but code not provided, create MFA session
		ipAddress := utils.GetClientIPFromContext(ctx)
		userAgent := utils.GetUserAgentFromContext(ctx)

		sessionToken, err := s.session.CreateMFASession(ctx, userID, email, ipAddress, userAgent, true, sessionEpoch)
		if err != nil {
			return nil, fmt.Errorf("failed to create MFA session: %w", err)
		}

		saltEncoded := base64.StdEncoding.EncodeToString(salt)
		return &AuthResponse{
			MFARequired:       true,
			SessionToken:      sessionToken,
			UserID:            userID.String(),
			EncryptionSalt:    saltEncoded,
			EncryptionVersion: defaultEncryptionVersion,
		}, nil
	}

	// No MFA, create full session
	response, err := s.createAuthResponse(ctx, userID, isAdmin, false, sessionEpoch)
	if err != nil {
		return nil, err
	}

	// Log successful login
	s.auditLog(ctx, userID, "login_success", map[string]interface{}{
		"mfa_required": false,
		"is_admin":     isAdmin,
	})

	return response, nil
}

// VerifyMFA verifies an MFA code during login
func (s *Service) VerifyMFA(ctx context.Context, sessionToken, code string) (*AuthResponse, error) {
	// Get MFA session
	mfaSession, err := s.session.GetMFASession(ctx, sessionToken)
	if err != nil {
		return nil, fmt.Errorf("invalid or expired MFA session")
	}

	// Get user's MFA secret. A password reset since the password was checked
	// changed session_epoch; stop here, before a backup code is used up.
	var mfaSecretEncrypted []byte
	var isAdmin, epochMatches bool
	query := `
		SELECT mfa_secret_encrypted, is_admin, session_epoch = $2
		FROM users
		WHERE id = $1 AND mfa_enabled = true
	`

	err = s.db.QueryRow(ctx, query, mfaSession.UserID, mfaSession.SessionEpoch).
		Scan(&mfaSecretEncrypted, &isAdmin, &epochMatches)
	if err != nil {
		return nil, fmt.Errorf("MFA not enabled")
	}
	if !epochMatches {
		return nil, fmt.Errorf("invalid or expired MFA session")
	}

	// Decrypt secret using MFA manager's crypto
	secretBytes, err := s.mfa.crypto.DecryptBytes(mfaSecretEncrypted)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt MFA secret: %w", err)
	}

	// Verify code
	valid := s.mfa.VerifyTOTP(string(secretBytes), code)
	if !valid {
		// Try as backup code
		valid, err := s.mfa.VerifyBackupCode(ctx, mfaSession.UserID, code)
		if err != nil || !valid {
			return nil, fmt.Errorf("invalid MFA code")
		}
	}

	// Delete MFA session
	_ = s.session.DeleteMFASession(ctx, sessionToken)

	// Create full session with the pending login's epoch, not a fresh one: a
	// reset may have committed since the check above
	response, err := s.createAuthResponse(ctx, mfaSession.UserID, isAdmin, true, mfaSession.SessionEpoch)
	if err != nil {
		return nil, err
	}

	// Log successful MFA verification
	s.auditLog(ctx, mfaSession.UserID, "mfa_verified", map[string]interface{}{
		"is_admin": isAdmin,
	})

	return response, nil
}

// Logout deletes the user's session
func (s *Service) Logout(ctx context.Context, token string) error {
	if err := s.session.DeleteSession(ctx, token); err != nil {
		return fmt.Errorf("failed to delete session: %w", err)
	}

	return nil
}

// DeleteUserSessions removes a user's sessions and pending MFA logins from Redis.
func (s *Service) DeleteUserSessions(ctx context.Context, userID uuid.UUID) error {
	return s.session.DeleteUserSessions(ctx, userID)
}

// Helper functions

func (s *Service) createAuthResponse(ctx context.Context, userID uuid.UUID, isAdmin, mfaVerified bool, sessionEpoch int) (*AuthResponse, error) {
	// Get workspace ID
	var workspaceID uuid.UUID
	workspaceQuery := `
		SELECT id FROM workspaces WHERE owner_id = $1 LIMIT 1
	`
	err := s.db.QueryRow(ctx, workspaceQuery, userID).Scan(&workspaceID)
	if err != nil {
		workspaceID = uuid.Nil // No workspace found
	}

	// Update last login
	updateQuery := `
		UPDATE users SET last_login = NOW() WHERE id = $1
	`
	_, _ = s.db.Exec(ctx, updateQuery, userID)

	// Create session
	ipAddress := utils.GetClientIPFromContext(ctx)
	userAgent := utils.GetUserAgentFromContext(ctx)

	session, sessionToken, err := s.session.CreateSession(ctx, userID, ipAddress, userAgent, mfaVerified, sessionEpoch)
	if err != nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}

	response := &AuthResponse{
		UserID:    userID.String(),
		IsAdmin:   isAdmin,
		ExpiresAt: session.ExpiresAt,
	}

	if workspaceID != uuid.Nil {
		response.WorkspaceID = workspaceID.String()
	}

	// Store token in response
	response.Token = sessionToken

	var saltBytes []byte
	if err := s.db.QueryRow(ctx, `SELECT salt FROM users WHERE id = $1`, userID).Scan(&saltBytes); err == nil {
		response.EncryptionSalt = base64.StdEncoding.EncodeToString(saltBytes)
		response.EncryptionVersion = defaultEncryptionVersion
	}

	return response, nil
}

func (s *Service) incrementFailedAttempts(ctx context.Context, userID uuid.UUID, currentAttempts int) {
	newAttempts := currentAttempts + 1
	var lockedUntil *time.Time

	// Lock account after 5 failed attempts (15 minutes)
	if newAttempts >= 5 {
		lockTime := time.Now().UTC().Add(15 * time.Minute)
		lockedUntil = &lockTime
	}

	query := `
		UPDATE users
		SET failed_attempts = $1, locked_until = $2
		WHERE id = $3
	`
	_, _ = s.db.Exec(ctx, query, newAttempts, lockedUntil, userID)
}

func (s *Service) resetFailedAttempts(ctx context.Context, userID uuid.UUID) {
	query := `
		UPDATE users
		SET failed_attempts = 0, locked_until = NULL
		WHERE id = $1
	`
	_, _ = s.db.Exec(ctx, query, userID)
}

// auditLog logs an audit event for security tracking
func (s *Service) auditLog(ctx context.Context, userID uuid.UUID, action string, metadata map[string]interface{}) {
	// Get client info from context
	ipAddress := utils.GetClientIPFromContext(ctx)
	userAgent := utils.GetUserAgentFromContext(ctx)

	// Store only the SHA-256 of IP and user agent
	var ipHash, uaHash []byte
	if ipAddress != "" {
		hash := sha256.Sum256([]byte(ipAddress))
		ipHash = hash[:]
	}
	if userAgent != "" {
		hash := sha256.Sum256([]byte(userAgent))
		uaHash = hash[:]
	}

	// Insert audit log (metadata as plaintext JSONB)
	query := `
		INSERT INTO audit_log (user_id, action, resource_type, ip_address_hash, user_agent_hash, metadata)
		VALUES ($1, $2, $3, $4, $5, $6)
	`
	_, _ = s.db.Exec(ctx, query, userID, action, "auth", ipHash, uaHash, metadata)
}
