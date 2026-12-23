package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"log"
	"strings"

	"leaflock/config"
	"leaflock/utils"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// EmailService interface for sending emails
type EmailService interface {
	SendPasswordResetEmail(toEmail string, resetToken string, ipAddress string) error
}

// Handler provides HTTP handlers for auth endpoints
type Handler struct {
	service      *Service
	emailService EmailService
	config       *Config
	// Called in the background after a password reset
	afterPasswordReset func()
}

// AfterPasswordReset sets a function to run in the background after each password reset.
func (h *Handler) AfterPasswordReset(fn func()) { h.afterPasswordReset = fn }

// NewHandler creates a new auth handler
func NewHandler(service *Service, emailService EmailService, config *Config) *Handler {
	return &Handler{
		service:      service,
		emailService: emailService,
		config:       config,
	}
}

// Register creates an account. It returns 403 when sign-up is off (it needs both
// the environment switch and the registration_enabled setting), and otherwise
// always 202 with the same message, so it can't be used to find existing emails.
//
// @Summary Register a new user
// @Description Create a new user account
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body RegisterRequest true "Registration details"
// @Success 201 {object} AuthResponse
// @Failure 400 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse
// @Router /auth/register [post]
func (h *Handler) Register(c *fiber.Ctx) error {
	var req RegisterRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: utils.ErrInvalidBody,
			Code:  ErrCodeValidationFailed,
		})
	}

	// Check if registration is enabled - requires BOTH env var AND database setting
	// Environment variable is the master switch (security override)
	if config.RegEnabled.Load() == 0 {
		return c.Status(fiber.StatusForbidden).JSON(ErrorResponse{
			Error: "User registration is currently disabled",
			Code:  ErrCodeRegistrationDisabled,
		})
	}

	// Check database setting (runtime toggle from admin panel)
	var dbEnabled bool
	query := `
		SELECT COALESCE(
			(SELECT value::boolean FROM app_settings WHERE key = 'registration_enabled'),
			true
		) as enabled
	`
	err := h.service.db.QueryRow(c.Context(), query).Scan(&dbEnabled)
	if err != nil || !dbEnabled {
		return c.Status(fiber.StatusForbidden).JSON(ErrorResponse{
			Error: "User registration is currently disabled",
			Code:  ErrCodeRegistrationDisabled,
		})
	}

	// Validate email
	if req.Email == "" || !strings.Contains(req.Email, "@") {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: "Invalid email address",
			Code:  ErrCodeValidationFailed,
		})
	}

	// Add client info to context
	ctx := context.WithValue(c.Context(), utils.ContextKeyClientIP, utils.ClientIP(c))
	ctx = context.WithValue(ctx, utils.ContextKeyUserAgent, c.Get("User-Agent"))
	ctx = WithSkipAutoLogin(ctx)

	_, err = h.service.Register(ctx, req.Email, req.Password)
	if err != nil {
		if errors.Is(err, ErrEmailAlreadyExists) {
			return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
				"message": "If an account with this email can be created, you'll receive further instructions shortly.",
			})
		}
		if strings.Contains(err.Error(), "password") {
			return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
				Error: err.Error(),
				Code:  ErrCodeValidationFailed,
			})
		}
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to register user",
			Code:  ErrCodeInternalError,
		})
	}

	return c.Status(fiber.StatusAccepted).JSON(fiber.Map{
		"message": "If an account with this email can be created, you'll receive further instructions shortly.",
	})
}

// Login checks the password (Argon2id). After MAX_LOGIN_ATTEMPTS failures
// (default 5) the account locks for LOCKOUT_MINUTES (default 15). With MFA on it
// returns a 5-minute MFA session; otherwise a 24-hour opaque session token.
//
// @Summary Login
// @Description Authenticate a user with email and password
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body AuthRequest true "Login credentials"
// @Success 200 {object} AuthResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 423 {object} ErrorResponse
// @Router /auth/login [post]
func (h *Handler) Login(c *fiber.Ctx) error {
	var req AuthRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: utils.ErrInvalidBody,
			Code:  ErrCodeValidationFailed,
		})
	}

	// Add client info to context
	ctx := context.WithValue(c.Context(), utils.ContextKeyClientIP, utils.ClientIP(c))
	ctx = context.WithValue(ctx, utils.ContextKeyUserAgent, c.Get("User-Agent"))

	response, err := h.service.Login(ctx, req.Email, req.Password, req.MFACode)
	if err != nil {
		if strings.Contains(err.Error(), "locked") {
			return c.Status(fiber.StatusForbidden).JSON(ErrorResponse{
				Error: err.Error(),
				Code:  ErrCodeAccountLocked,
			})
		}
		if strings.Contains(err.Error(), "MFA code") {
			return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
				Error: err.Error(),
				Code:  ErrCodeInvalidMFACode,
			})
		}
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error: "Invalid credentials",
			Code:  ErrCodeInvalidCredentials,
		})
	}

	return c.JSON(response)
}

// VerifyMFA handles MFA verification during login
// @Summary Verify MFA code
// @Description Complete login by verifying MFA code
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body MFAVerifyRequest true "MFA code and session token"
// @Success 200 {object} AuthResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Router /auth/mfa/verify [post]
func (h *Handler) VerifyMFA(c *fiber.Ctx) error {
	var req MFAVerifyRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: utils.ErrInvalidBody,
			Code:  ErrCodeValidationFailed,
		})
	}

	ctx := c.Context()
	response, err := h.service.VerifyMFA(ctx, req.SessionToken, req.Code)
	if err != nil {
		if strings.Contains(err.Error(), "expired") {
			return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
				Error: err.Error(),
				Code:  ErrCodeExpiredToken,
			})
		}
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error: "Invalid MFA code",
			Code:  ErrCodeInvalidMFACode,
		})
	}

	return c.JSON(response)
}

// Logout handles user logout
// @Summary Logout
// @Description End user session
// @Tags Authentication
// @Security BearerAuth
// @Produce json
// @Success 200 {object} map[string]string
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/logout [post]
func (h *Handler) Logout(c *fiber.Ctx) error {
	tokenValue := c.Locals("token")
	var token string

	if tokenStr, ok := tokenValue.(string); ok && strings.TrimSpace(tokenStr) != "" {
		token = tokenStr
	} else {
		authHeader := c.Get("Authorization")
		if authHeader == "" {
			return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
				Error: "No authorization token provided",
				Code:  ErrCodeInvalidToken,
			})
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || parts[0] != "Bearer" {
			return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
				Error: "Invalid authorization format",
				Code:  ErrCodeInvalidToken,
			})
		}

		token = parts[1]
	}

	ctx := c.Context()

	if err := h.service.Logout(ctx, token); err != nil {
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to logout",
			Code:  ErrCodeInternalError,
		})
	}

	return c.JSON(fiber.Map{
		"message": "Logged out successfully",
	})
}

// GetMFAStatus returns MFA status for the current user
// @Summary Get MFA status
// @Description Check if MFA is enabled and how many backup codes remain
// @Tags Authentication
// @Security BearerAuth
// @Produce json
// @Success 200 {object} map[string]interface{}
// @Failure 500 {object} ErrorResponse
// @Router /auth/mfa/status [get]
func (h *Handler) GetMFAStatus(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	enabled, remainingCodes, err := h.service.mfa.GetMFAStatus(c.Context(), userID)
	if err != nil {
		utils.LogRequestError(c, "GetMFAStatus: failed to get MFA status", err)
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to get MFA status",
			Code:  ErrCodeInternalError,
		})
	}

	return c.JSON(fiber.Map{
		"mfa_enabled":            enabled,
		"backup_codes_remaining": remainingCodes,
	})
}

// BeginMFASetup starts MFA setup process
// @Summary Begin MFA setup
// @Description Generate TOTP secret for MFA setup
// @Tags Authentication
// @Security BearerAuth
// @Produce json
// @Success 200 {object} MFASetupResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/mfa/setup [post]
func (h *Handler) BeginMFASetup(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	// The email is stored in plain text
	var email string
	query := `SELECT email_plaintext FROM users WHERE id = $1`
	err := h.service.db.QueryRow(c.Context(), query, userID).Scan(&email)
	if err != nil {
		utils.LogRequestError(c, "BeginMFASetup: failed to get user info", err)
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to get user info",
			Code:  ErrCodeInternalError,
		})
	}

	// Generate TOTP secret
	key, err := h.service.mfa.GenerateTOTPSecret(email)
	if err != nil {
		utils.LogRequestError(c, "BeginMFASetup: failed to generate TOTP secret", err)
		return c.Status(fiber.StatusInternalServerError).JSON(ErrorResponse{
			Error: "Failed to generate TOTP secret",
			Code:  ErrCodeInternalError,
		})
	}

	return c.JSON(MFASetupResponse{
		Secret:    key.Secret(),
		QRCodeURL: key.URL(),
	})
}

// EnableMFA enables MFA for a user after verifying the password and the code
// @Summary Enable MFA
// @Description Enable MFA after verifying the account password and a TOTP code
// @Tags Authentication
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body MFAEnableRequest true "Secret from /auth/mfa/setup, a code for it, and the account password"
// @Success 200 {object} MFASetupResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse "Wrong password"
// @Failure 409 {object} ErrorResponse "MFA is already enabled"
// @Failure 500 {object} ErrorResponse
// @Router /auth/mfa/enable [post]
func (h *Handler) EnableMFA(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	var req MFAEnableRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: utils.ErrInvalidBody,
			Code:  ErrCodeValidationFailed,
		})
	}

	backupCodes, err := h.service.mfa.EnableMFA(c.Context(), userID, req.Password, req.Secret, req.Code)
	if err != nil {
		return mfaError(c, "EnableMFA", err)
	}

	return c.JSON(MFASetupResponse{
		BackupCodes: backupCodes,
	})
}

// DisableMFA disables MFA for a user
// @Summary Disable MFA
// @Description Disable MFA after verifying code
// @Tags Authentication
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body MFAVerifyRequest true "TOTP code or backup code"
// @Success 200 {object} map[string]string
// @Failure 400 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/mfa/disable [post]
func (h *Handler) DisableMFA(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	var req MFAVerifyRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: utils.ErrInvalidBody,
			Code:  ErrCodeValidationFailed,
		})
	}

	if err := h.service.mfa.DisableMFA(c.Context(), userID, req.Code); err != nil {
		return mfaError(c, "DisableMFA", err)
	}

	return c.JSON(fiber.Map{
		"message": "MFA disabled successfully",
	})
}

// RegenerateBackupCodes generates new backup codes
// @Summary Regenerate backup codes
// @Description Generate new MFA backup codes
// @Tags Authentication
// @Security BearerAuth
// @Accept json
// @Produce json
// @Param request body map[string]string true "Password for verification"
// @Success 200 {object} MFASetupResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse "Wrong password"
// @Failure 500 {object} ErrorResponse
// @Router /auth/mfa/backup-codes/regenerate [post]
func (h *Handler) RegenerateBackupCodes(c *fiber.Ctx) error {
	userID := c.Locals("user_id").(uuid.UUID)

	var req struct {
		Password string `json:"password"`
	}
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: utils.ErrInvalidBody,
			Code:  ErrCodeValidationFailed,
		})
	}

	backupCodes, err := h.service.mfa.RegenerateBackupCodes(c.Context(), userID, req.Password)
	if err != nil {
		return mfaError(c, "RegenerateBackupCodes", err)
	}

	return c.JSON(MFASetupResponse{
		BackupCodes: backupCodes,
	})
}

// mfaError answers an MFA management error. Expected failures get their own
// status and code; anything else is logged and answered with a generic 500.
func mfaError(c *fiber.Ctx, op string, err error) error {
	status, code := fiber.StatusInternalServerError, ErrCodeInternalError
	switch {
	case errors.Is(err, ErrInvalidMFACode):
		status, code = fiber.StatusBadRequest, ErrCodeInvalidMFACode
	case errors.Is(err, ErrInvalidPassword):
		status, code = fiber.StatusUnauthorized, ErrCodeInvalidCredentials
	case errors.Is(err, ErrMFAAlreadyEnabled):
		status, code = fiber.StatusConflict, ErrCodeMFAAlreadyEnabled
	case errors.Is(err, ErrMFANotEnabled):
		status, code = fiber.StatusBadRequest, ErrCodeMFANotEnabled
	default:
		utils.LogRequestError(c, op+": failed", err)
		return c.Status(status).JSON(ErrorResponse{Error: "MFA request failed", Code: code})
	}
	return c.Status(status).JSON(ErrorResponse{Error: err.Error(), Code: code})
}

// RequestPasswordReset always returns the same message. For a known email it
// stores the SHA-256 of a random token (valid 15 minutes, single use) and
// emails the reset link.
//
// @Summary Request password reset
// @Description Send password reset email
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body PasswordResetRequest true "Email address"
// @Success 200 {object} map[string]string
// @Failure 400 {object} ErrorResponse
// @Router /auth/password/reset-request [post]
func (h *Handler) RequestPasswordReset(c *fiber.Ctx) error {
	var req PasswordResetRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: utils.ErrInvalidBody,
			Code:  ErrCodeValidationFailed,
		})
	}

	// Validate email is provided
	if req.Email == "" || strings.TrimSpace(req.Email) == "" {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: "Email is required",
			Code:  ErrCodeValidationFailed,
		})
	}

	// Look up user by email (same logic as login)
	emailBytes := []byte(strings.ToLower(strings.TrimSpace(req.Email)))
	searchHash := sha256.Sum256(append(emailBytes, []byte("search-salt")...))

	// Check if user exists
	var userID uuid.UUID
	query := `
		SELECT id FROM users
		WHERE email_search_hash = $1 AND deleted_at IS NULL
	`
	err := h.service.db.QueryRow(c.Context(), query, searchHash[:]).Scan(&userID)
	if err != nil {
		// User not found - return success to prevent email enumeration
		return c.JSON(fiber.Map{
			"message": "If the email exists, a password reset link has been sent",
		})
	}

	// Get client info for security tracking
	ipAddress := utils.ClientIP(c)
	userAgent := c.Get("User-Agent")

	// Create reset token
	token, err := h.service.password.CreateResetToken(c.Context(), userID, ipAddress, userAgent)
	if err != nil {
		// Log error but don't expose it to prevent information disclosure
		log.Printf("Failed to create reset token for user %s: %v", userID.String(), err)
		return c.JSON(fiber.Map{
			"message": "If the email exists, a password reset link has been sent",
		})
	}

	// Send password reset email
	if err := h.emailService.SendPasswordResetEmail(req.Email, token, ipAddress); err != nil {
		// Log error but don't expose it to prevent information disclosure
		log.Printf("Failed to send password reset email: %v", err)
		// Still return success to prevent email enumeration
	} else {
		log.Printf("Password reset email sent")
	}

	return c.JSON(fiber.Map{
		"message": "If the email exists, a password reset link has been sent",
	})
}

// VerifyResetToken verifies a password reset token
// @Summary Verify reset token
// @Description Check if password reset token is valid
// @Tags Authentication
// @Accept json
// @Produce json
// @Param token query string true "Reset token"
// @Success 200 {object} map[string]bool
// @Failure 400 {object} ErrorResponse
// @Router /auth/password/reset-verify [get]
func (h *Handler) VerifyResetToken(c *fiber.Ctx) error {
	token := c.Query("token")
	if token == "" {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: "Token is required",
			Code:  ErrCodeValidationFailed,
		})
	}

	_, err := h.service.password.VerifyResetToken(c.Context(), token)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"valid": false,
			"error": err.Error(),
		})
	}

	return c.JSON(fiber.Map{
		"valid": true,
	})
}

// ConfirmPasswordReset completes password reset
// @Summary Confirm password reset
// @Description Set new password using reset token
// @Tags Authentication
// @Accept json
// @Produce json
// @Param request body PasswordResetConfirm true "Reset token and new password"
// @Success 200 {object} map[string]string
// @Failure 400 {object} ErrorResponse
// @Router /auth/password/reset-confirm [post]
func (h *Handler) ConfirmPasswordReset(c *fiber.Ctx) error {
	var req PasswordResetConfirm
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: utils.ErrInvalidBody,
			Code:  ErrCodeValidationFailed,
		})
	}

	if err := h.service.password.CompletePasswordReset(c.Context(), req.Token, req.NewPassword); err != nil {
		if strings.Contains(err.Error(), "password") {
			return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
				Error: err.Error(),
				Code:  ErrCodeValidationFailed,
			})
		}
		return c.Status(fiber.StatusBadRequest).JSON(ErrorResponse{
			Error: err.Error(),
			Code:  ErrCodeInvalidToken,
		})
	}

	if h.afterPasswordReset != nil {
		go h.afterPasswordReset()
	}

	return c.JSON(fiber.Map{
		"message": "Password reset successfully",
	})
}

// GetRegistrationStatus checks if registration is enabled
// @Summary Get registration status
// @Description Check if new user registration is allowed (requires both env var and database setting)
// @Tags Authentication
// @Produce json
// @Success 200 {object} map[string]bool
// @Router /auth/registration [get]
func (h *Handler) GetRegistrationStatus(c *fiber.Ctx) error {
	// Registration requires BOTH env var AND database setting to be enabled
	envEnabled := config.RegEnabled.Load() == 1

	// Check database setting
	var dbEnabled bool
	query := `
		SELECT COALESCE(
			(SELECT value::boolean FROM app_settings WHERE key = 'registration_enabled'),
			true
		) as enabled
	`
	err := h.service.db.QueryRow(c.Context(), query).Scan(&dbEnabled)
	if err != nil {
		// Default to true if error reading database
		dbEnabled = true
	}

	// Both must be enabled
	enabled := envEnabled && dbEnabled

	return c.JSON(fiber.Map{
		"enabled": enabled,
	})
}
