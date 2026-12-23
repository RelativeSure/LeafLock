// Package middleware provides HTTP middleware components for request processing.
// Includes rate limiting, authentication, security headers, and request validation.
package middleware

import (
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	redisstorage "github.com/gofiber/storage/redis/v3"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"leaflock/utils"

	"leaflock/config"
)

// RateLimitConfig holds one limiter per tier. Which routes use which tier is in
// routes.go. Every tier has its own counter in Redis.
type RateLimitConfig struct {
	// Before anyone is signed in: counted per IP. A whole office can share one
	// address, so the strict limits count only failed attempts. The limits on
	// all attempts are there because each password check costs an Argon2 hash.
	LoginLimiter            fiber.Handler
	LoginFailureLimiter     fiber.Handler
	MFAVerifyLimiter        fiber.Handler
	MFAVerifyFailureLimiter fiber.Handler
	ShareViewLimiter        fiber.Handler
	ShareViewFailureLimiter fiber.Handler
	// These always answer the same, so every request counts
	PasswordResetLimiter fiber.Handler
	RegisterLimiter      fiber.Handler

	// Signed in: counted per user, on every network together
	AuthLimiter            fiber.Handler
	ShareLinkCreateLimiter fiber.Handler
	ImportExportLimiter    fiber.Handler
	StandardCRUDLimiter    fiber.Handler
	CollaborationLimiter   fiber.Handler
	LightweightLimiter     fiber.Handler

	// AuthFailureLimiter runs before session validation on protected routes
	// and counts only failed requests per IP, so junk tokens are throttled
	// without counting normal traffic.
	AuthFailureLimiter fiber.Handler
}

// ipKey counts per tier and client address. Without the tier in the key all
// tiers would share one counter.
func ipKey(tier string) func(*fiber.Ctx) string {
	return func(c *fiber.Ctx) string {
		return "rl:" + tier + ":" + utils.ClientIP(c)
	}
}

// userKey counts per tier and user. RequireSession must run first; without a
// user it falls back to the address.
func userKey(tier string) func(*fiber.Ctx) string {
	byIP := ipKey(tier)
	return func(c *fiber.Ctx) string {
		if userID, ok := c.Locals("user_id").(uuid.UUID); ok {
			return "rl:" + tier + ":user:" + userID.String()
		}
		return byIP(c)
	}
}

// RelaxedLimitFactor multiplies every limit in config.RateLimitModeRelaxed.
const RelaxedLimitFactor = 10

// NewRateLimitConfig creates all rate limiters using Redis storage.
// mode is config.RateLimitModeStandard or config.RateLimitModeRelaxed.
func NewRateLimitConfig(rdb *redis.Client, mode string) *RateLimitConfig {
	storage := redisstorage.NewFromConnection(rdb)

	factor := 1
	if mode == config.RateLimitModeRelaxed {
		factor = RelaxedLimitFactor
	}

	newLimiter := func(limit int, window time.Duration, key func(*fiber.Ctx) string, message string, onlyFailures bool) fiber.Handler {
		return limiter.New(limiter.Config{
			Max:                    limit * factor,
			Expiration:             window,
			KeyGenerator:           key,
			Storage:                storage,
			SkipSuccessfulRequests: onlyFailures,
			LimitReached: func(c *fiber.Ctx) error {
				return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
					"error": message + " Please try again later.",
				})
			},
		})
	}
	all := func(limit int, window time.Duration, key func(*fiber.Ctx) string, message string) fiber.Handler {
		return newLimiter(limit, window, key, message, false)
	}
	failures := func(limit int, window time.Duration, key func(*fiber.Ctx) string, message string) fiber.Handler {
		return newLimiter(limit, window, key, message, true)
	}

	const (
		authMessage  = "Too many authentication attempts."
		mfaMessage   = "Too many MFA verification attempts."
		shareMessage = "Too many share link requests."
	)
	return &RateLimitConfig{
		LoginLimiter:            all(60, 5*time.Minute, ipKey("login"), authMessage),
		LoginFailureLimiter:     failures(10, 5*time.Minute, ipKey("loginFailure"), authMessage),
		MFAVerifyLimiter:        all(60, 5*time.Minute, ipKey("mfaVerify"), mfaMessage),
		MFAVerifyFailureLimiter: failures(10, 5*time.Minute, ipKey("mfaVerifyFailure"), mfaMessage),
		ShareViewLimiter:        all(200, 5*time.Minute, ipKey("shareView"), shareMessage),
		ShareViewFailureLimiter: failures(20, 5*time.Minute, ipKey("shareViewFailure"), shareMessage),
		PasswordResetLimiter:    all(10, 5*time.Minute, ipKey("passwordReset"), authMessage),
		RegisterLimiter:         all(5, 15*time.Minute, ipKey("register"), "Too many registration attempts."),

		AuthLimiter:            all(10, 5*time.Minute, userKey("auth"), authMessage),
		ShareLinkCreateLimiter: all(10, 15*time.Minute, userKey("shareLinkCreate"), "Too many share link creation requests."),
		ImportExportLimiter:    all(10, 5*time.Minute, userKey("importExport"), "Too many import/export requests."),
		// One tab saves at most 60 times a minute (AUTOSAVE_DELAY_MS in the
		// editor); everything else in the app adds a few requests (#853)
		StandardCRUDLimiter:  all(100, time.Minute, userKey("standardCRUD"), "Too many requests."),
		CollaborationLimiter: all(50, time.Minute, userKey("collaboration"), "Too many collaboration requests."),
		LightweightLimiter:   all(200, time.Minute, userKey("lightweight"), "Too many requests."),

		// 60 failures a minute is far above what a real client produces
		AuthFailureLimiter: failures(60, time.Minute, ipKey("authFailure"), "Too many failed requests."),
	}
}
