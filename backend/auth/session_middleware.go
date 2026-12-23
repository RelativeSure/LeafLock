package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
)

// bearerToken returns the token from an "Authorization: Bearer <token>" header.
func bearerToken(c *fiber.Ctx) string {
	header := strings.TrimSpace(c.Get("Authorization"))
	if len(header) < 7 || !strings.EqualFold(header[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(header[7:])
}

// authenticate resolves a session token to the session of an active user, and
// whether that user is an admin.
func (h *Handler) authenticate(c *fiber.Ctx, token string) (*Session, bool, error) {
	session, err := h.service.session.GetSession(c.Context(), token)
	if err != nil {
		return nil, false, err
	}

	// Re-check the user on every request so deleted accounts, password resets
	// (session_epoch) and admin changes take effect immediately instead of at
	// session expiry.
	var isAdmin bool
	err = h.service.db.QueryRow(c.Context(),
		`SELECT COALESCE(is_admin, false) FROM users WHERE id = $1 AND deleted_at IS NULL AND session_epoch = $2`,
		session.UserID, session.SessionEpoch).Scan(&isAdmin)
	if err != nil {
		return nil, false, err
	}
	return session, isAdmin, nil
}

func setAuthLocals(c *fiber.Ctx, session *Session, isAdmin bool, token string) {
	c.Locals("user_id", session.UserID)
	c.Locals("session_epoch", session.SessionEpoch)
	c.Locals("is_admin", isAdmin)
	c.Locals("token", token)
}

// RequireSession rejects requests without a valid LeafLock session token and
// stores user_id (uuid.UUID), session_epoch (int), is_admin and token in the
// request locals. It refuses API keys (RequireSessionOrAPIKey accepts them).
func (h *Handler) RequireSession(c *fiber.Ctx) error {
	token := bearerToken(c)
	if token == "" {
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error: "No authorization token provided",
			Code:  ErrCodeInvalidToken,
		})
	}
	if isAPIKey(token) {
		return c.Status(fiber.StatusForbidden).JSON(ErrorResponse{
			Error: "This endpoint doesn't accept API keys",
			Code:  ErrCodeAPIKeyNotAllowed,
		})
	}

	session, isAdmin, err := h.authenticate(c, token)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error: "Invalid or expired session",
			Code:  ErrCodeInvalidToken,
		})
	}

	setAuthLocals(c, session, isAdmin, token)
	return c.Next()
}

// OptionalSession sets the auth locals when a valid token is present and
// otherwise lets the request through anonymously.
func (h *Handler) OptionalSession(c *fiber.Ctx) error {
	if token := bearerToken(c); token != "" {
		if session, isAdmin, err := h.authenticate(c, token); err == nil {
			setAuthLocals(c, session, isAdmin, token)
		}
	}
	return c.Next()
}

// ValidateSessionToken resolves a session token to a user ID, for the
// WebSocket, which can't send headers. The error is ErrSessionEnded unless
// Redis or the database failed.
func (s *Service) ValidateSessionToken(ctx context.Context, token string) (uuid.UUID, error) {
	session, err := s.session.GetSession(ctx, token)
	if err != nil {
		return uuid.Nil, err
	}
	var valid bool
	if err := s.db.QueryRow(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL AND session_epoch = $2)`,
		session.UserID, session.SessionEpoch).Scan(&valid); err != nil {
		return uuid.Nil, fmt.Errorf("failed to check the session's user: %w", err)
	}
	if !valid {
		return uuid.Nil, ErrSessionEnded
	}
	return session.UserID, nil
}

// SessionActive reports whether the token still opens a session. An error
// means Redis or the database failed, so the answer is unknown.
func (s *Service) SessionActive(ctx context.Context, token string) (bool, error) {
	_, err := s.ValidateSessionToken(ctx, token)
	if errors.Is(err, ErrSessionEnded) {
		return false, nil
	}
	return err == nil, err
}
