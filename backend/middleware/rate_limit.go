// Package middleware provides HTTP middleware components for request processing.
// Includes rate limiting, authentication, security headers, and request validation.
package middleware

import (
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/limiter"
	redisstorage "github.com/gofiber/storage/redis/v3"
	"github.com/redis/go-redis/v9"

	"leaflock/utils"

	"leaflock/config"
)

// RateLimitConfig manages multiple rate limiting strategies for different endpoint categories
// Provides granular control over request throttling based on operation sensitivity and resource usage
// Thread-safe configuration for high-concurrency environments
type RateLimitConfig struct {
	AuthLimiter             fiber.Handler
	RegisterLimiter         fiber.Handler
	MFAVerifyLimiter        fiber.Handler
	AdminRecoveryLimiter    fiber.Handler
	ShareLinkPublicLimiter  fiber.Handler
	ShareLinkCreateLimiter  fiber.Handler
	SearchLimiter           fiber.Handler
	ImportExportLimiter     fiber.Handler
	BulkImportLimiter       fiber.Handler
	AttachmentUploadLimiter fiber.Handler
	StandardCRUDLimiter     fiber.Handler
	CollaborationLimiter    fiber.Handler
	LightweightLimiter      fiber.Handler
	// AuthFailureLimiter runs before session validation on protected routes
	// and counts only failed requests, so junk tokens are throttled per IP
	// without counting normal traffic.
	AuthFailureLimiter fiber.Handler
}

// tierKey namespaces the per-IP counter by tier. Without a prefix every tier
// shares one Redis key per IP, so ordinary CRUD traffic exhausts the auth limit.
func tierKey(tier string) func(*fiber.Ctx) string {
	return func(c *fiber.Ctx) string {
		return "rl:" + tier + ":" + utils.ClientIP(c)
	}
}

// RelaxedLimitFactor multiplies every limit in config.RateLimitModeRelaxed.
const RelaxedLimitFactor = 10

// NewRateLimitConfig creates all rate limiters using Redis storage.
// mode is config.RateLimitModeStandard or config.RateLimitModeRelaxed.
func NewRateLimitConfig(rdb *redis.Client, mode string) *RateLimitConfig {
	// Create Redis storage instance for distributed rate limiting from existing client
	storage := redisstorage.NewFromConnection(rdb)

	factor := 1
	if mode == config.RateLimitModeRelaxed {
		factor = RelaxedLimitFactor
	}
	limit := func(n int) int { return n * factor }

	// Tier 1: Auth Endpoints (Strictest - Prevent brute force)
	authLimiter := limiter.New(limiter.Config{
		Max:          limit(10),
		Expiration:   5 * time.Minute,
		KeyGenerator: tierKey("auth"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many authentication attempts. Please try again later.",
			})
		},
	})

	registerLimiter := limiter.New(limiter.Config{
		Max:          limit(5),
		Expiration:   15 * time.Minute,
		KeyGenerator: tierKey("register"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many registration attempts. Please try again later.",
			})
		},
	})

	mfaVerifyLimiter := limiter.New(limiter.Config{
		Max:          limit(10),
		Expiration:   5 * time.Minute,
		KeyGenerator: tierKey("mfaVerify"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many MFA verification attempts. Please try again later.",
			})
		},
	})

	adminRecoveryLimiter := limiter.New(limiter.Config{
		Max:          limit(3),
		Expiration:   15 * time.Minute,
		KeyGenerator: tierKey("adminRecovery"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many admin recovery attempts. Please try again later.",
			})
		},
	})

	// Tier 2: Public Share Links (Aggressive - Prevent abuse)
	shareLinkPublicLimiter := limiter.New(limiter.Config{
		Max:          limit(20),
		Expiration:   5 * time.Minute,
		KeyGenerator: tierKey("shareLinkPublic"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many share link requests. Please try again later.",
			})
		},
	})

	shareLinkCreateLimiter := limiter.New(limiter.Config{
		Max:          limit(10),
		Expiration:   15 * time.Minute,
		KeyGenerator: tierKey("shareLinkCreate"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many share link creation requests. Please try again later.",
			})
		},
	})

	// Tier 3: Heavy Operations (Resource intensive)
	searchLimiter := limiter.New(limiter.Config{
		Max:          limit(30),
		Expiration:   time.Minute,
		KeyGenerator: tierKey("search"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many search requests. Please try again later.",
			})
		},
	})

	importExportLimiter := limiter.New(limiter.Config{
		Max:          limit(10),
		Expiration:   5 * time.Minute,
		KeyGenerator: tierKey("importExport"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many import/export requests. Please try again later.",
			})
		},
	})

	bulkImportLimiter := limiter.New(limiter.Config{
		Max:          limit(5),
		Expiration:   15 * time.Minute,
		KeyGenerator: tierKey("bulkImport"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many bulk import requests. Please try again later.",
			})
		},
	})

	attachmentUploadLimiter := limiter.New(limiter.Config{
		Max:          limit(20),
		Expiration:   5 * time.Minute,
		KeyGenerator: tierKey("attachmentUpload"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many attachment upload requests. Please try again later.",
			})
		},
	})

	// Tier 4: Standard CRUD (Normal usage)
	standardCRUDLimiter := limiter.New(limiter.Config{
		Max:          limit(100),
		Expiration:   time.Minute,
		KeyGenerator: tierKey("standardCRUD"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many requests. Please try again later.",
			})
		},
	})

	collaborationLimiter := limiter.New(limiter.Config{
		Max:          limit(50),
		Expiration:   time.Minute,
		KeyGenerator: tierKey("collaboration"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many collaboration requests. Please try again later.",
			})
		},
	})

	// Tier 5: Read-Only/Lightweight (Liberal)
	lightweightLimiter := limiter.New(limiter.Config{
		Max:          limit(200),
		Expiration:   time.Minute,
		KeyGenerator: tierKey("lightweight"),
		Storage:      storage,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many requests. Please try again later.",
			})
		},
	})

	// Counts only failed responses (>= 400). 60 failures/min per IP is far
	// above what a real client produces, but stops junk-token floods.
	authFailureLimiter := limiter.New(limiter.Config{
		Max:                    limit(60),
		Expiration:             time.Minute,
		KeyGenerator:           tierKey("authFailure"),
		Storage:                storage,
		SkipSuccessfulRequests: true,
		LimitReached: func(c *fiber.Ctx) error {
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "Too many failed requests. Please try again later.",
			})
		},
	})

	return &RateLimitConfig{
		AuthFailureLimiter:      authFailureLimiter,
		AuthLimiter:             authLimiter,
		RegisterLimiter:         registerLimiter,
		MFAVerifyLimiter:        mfaVerifyLimiter,
		AdminRecoveryLimiter:    adminRecoveryLimiter,
		ShareLinkPublicLimiter:  shareLinkPublicLimiter,
		ShareLinkCreateLimiter:  shareLinkCreateLimiter,
		SearchLimiter:           searchLimiter,
		ImportExportLimiter:     importExportLimiter,
		BulkImportLimiter:       bulkImportLimiter,
		AttachmentUploadLimiter: attachmentUploadLimiter,
		StandardCRUDLimiter:     standardCRUDLimiter,
		CollaborationLimiter:    collaborationLimiter,
		LightweightLimiter:      lightweightLimiter,
	}
}
