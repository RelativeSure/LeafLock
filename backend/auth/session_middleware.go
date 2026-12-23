package auth

import (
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

// authenticate resolves a session token to an active user.
func (h *Handler) authenticate(c *fiber.Ctx, token string) (uuid.UUID, bool, error) {
	session, err := h.service.session.GetSession(c.Context(), token)
	if err != nil {
		return uuid.Nil, false, err
	}

	// Re-check the user on every request so deleted accounts, password resets
	// (session_epoch) and admin changes take effect immediately instead of at
	// session expiry.
	var isAdmin bool
	err = h.service.db.QueryRow(c.Context(),
		`SELECT COALESCE(is_admin, false) FROM users WHERE id = $1 AND deleted_at IS NULL AND session_epoch = $2`,
		session.UserID, session.SessionEpoch).Scan(&isAdmin)
	if err != nil {
		return uuid.Nil, false, err
	}
	return session.UserID, isAdmin, nil
}

func setAuthLocals(c *fiber.Ctx, userID uuid.UUID, isAdmin bool, token string) {
	c.Locals("user_id", userID)
	c.Locals("is_admin", isAdmin)
	c.Locals("token", token)
}

// RequireSession rejects requests without a valid LeafLock session token and
// stores user_id (uuid.UUID), is_admin and token in the request locals.
func (h *Handler) RequireSession(c *fiber.Ctx) error {
	token := bearerToken(c)
	if token == "" {
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error: "No authorization token provided",
			Code:  ErrCodeInvalidToken,
		})
	}

	userID, isAdmin, err := h.authenticate(c, token)
	if err != nil {
		return c.Status(fiber.StatusUnauthorized).JSON(ErrorResponse{
			Error: "Invalid or expired session",
			Code:  ErrCodeInvalidToken,
		})
	}

	setAuthLocals(c, userID, isAdmin, token)
	return c.Next()
}

// OptionalSession sets the auth locals when a valid token is present and
// otherwise lets the request through anonymously.
func (h *Handler) OptionalSession(c *fiber.Ctx) error {
	if token := bearerToken(c); token != "" {
		if userID, isAdmin, err := h.authenticate(c, token); err == nil {
			setAuthLocals(c, userID, isAdmin, token)
		}
	}
	return c.Next()
}

// ValidateSessionToken resolves a session token to a user ID. Used by
// transports that cannot send headers, such as the WebSocket upgrade.
func (s *Service) ValidateSessionToken(c *fiber.Ctx, token string) (uuid.UUID, error) {
	session, err := s.session.GetSession(c.Context(), token)
	if err != nil {
		return uuid.Nil, err
	}
	var exists bool
	if err := s.db.QueryRow(c.Context(),
		`SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND deleted_at IS NULL AND session_epoch = $2)`,
		session.UserID, session.SessionEpoch).Scan(&exists); err != nil || !exists {
		return uuid.Nil, fiber.ErrUnauthorized
	}
	return session.UserID, nil
}
