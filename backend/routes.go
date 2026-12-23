package main

import (
	"context"
	"crypto/sha256"
	"log"
	"regexp"
	"strings"
	"time"

	fiberws "github.com/gofiber/contrib/websocket"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/cors"
	"github.com/gofiber/fiber/v2/middleware/csrf"
	"github.com/gofiber/fiber/v2/middleware/helmet"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"leaflock/auth"
	appconfig "leaflock/config"
	appcrypto "leaflock/crypto"
	"leaflock/handlers"
	"leaflock/metrics"
	"leaflock/middleware"
	appserver "leaflock/server"
	"leaflock/services"
	websocketpkg "leaflock/websocket"
)

// setupRoutes configures all API routes and middleware for the application
func setupRoutes(app *fiber.App, db *pgxpool.Pool, rdb *redis.Client, config *appconfig.Config, startTime time.Time, readyState *appserver.ReadyState) {
	// Request ID middleware - adds unique ID to each request for tracing
	app.Use(middleware.RequestIDMiddleware())

	// Security middleware
	app.Use(helmet.New(helmet.Config{
		XSSProtection:      "1; mode=block",
		ContentTypeNosniff: "nosniff",
		XFrameOptions:      "DENY",
		HSTSMaxAge: func() int {
			if appconfig.GetEnvOrDefault("APP_ENV", "development") == "production" {
				return 31536000
			}
			return 0
		}(),
		HSTSPreloadEnabled: appconfig.GetEnvOrDefault("APP_ENV", "development") == "production",
		ContentSecurityPolicy: "default-src 'self'; " +
			"script-src 'self'; " +
			"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
			"font-src 'self' https://fonts.gstatic.com data:; " +
			"img-src 'self' data: https: blob:; " +
			"connect-src 'self' ws: wss:; " +
			"media-src 'self' blob:; " +
			"worker-src 'self' blob:; " +
			"child-src 'self' blob:; " +
			"object-src 'none'; " +
			"frame-ancestors 'none'; " +
			"base-uri 'self'; " +
			"form-action 'self'; " +
			"upgrade-insecure-requests; " +
			"block-all-mixed-content",
		ReferrerPolicy: "strict-origin-when-cross-origin",
	}))

	// CSRF protection
	app.Use(csrf.New(csrf.Config{
		KeyLookup:  "header:X-CSRF-Token",
		CookieName: "csrf_token",
		CookieSameSite: func() string {
			if appconfig.GetEnvOrDefault("APP_ENV", "development") == "production" {
				return "Strict"
			}
			return "Lax"
		}(),
		CookieSecure:   appconfig.GetEnvOrDefault("APP_ENV", "development") != "development",
		CookieHTTPOnly: true,
		Expiration:     time.Hour,
		KeyGenerator:   uuid.NewString,
		ContextKey:     "csrf",
		Next: func(c *fiber.Ctx) bool {
			method := c.Method()
			path := c.Path()
			return method == fiber.MethodGet || method == fiber.MethodHead || method == fiber.MethodOptions ||
				strings.HasPrefix(path, "/api/v1/health") ||
				strings.HasPrefix(path, "/api/v1/ready") ||
				strings.HasPrefix(path, "/api/v1/auth/") ||
				strings.HasPrefix(path, "/api/v1/") // API auth is a Bearer header, never a cookie, so it is not CSRF-exposed
		},
	}))

	// CORS configuration with development/production mode support
	app.Use(cors.New(cors.Config{
		AllowOriginsFunc: func(origin string) bool {
			// Development mode: allow all origins
			if len(config.AllowedOrigins) == 1 && config.AllowedOrigins[0] == "*" {
				return true
			}

			// Production mode: check each configured origin
			for _, allowedOrigin := range config.AllowedOrigins {
				// Exact match
				if allowedOrigin == origin {
					return true
				}
				// Wildcard pattern matching (e.g., https://*.leaflock.app)
				if strings.Contains(allowedOrigin, "*") {
					pattern := strings.ReplaceAll(allowedOrigin, "*", ".*")
					matched, err := regexp.MatchString("^"+pattern+"$", origin)
					if err == nil && matched {
						return true
					}
				}
			}
			return false
		},
		AllowCredentials: true,
		AllowHeaders:     "Origin, Content-Type, Accept, Authorization, X-CSRF-Token",
		AllowMethods:     "GET, POST, PUT, DELETE, OPTIONS",
		ExposeHeaders:    "X-CSRF-Token",
	}))

	// Optional Prometheus metrics
	if appconfig.GetEnvAsBool("ENABLE_METRICS", false) {
		app.Use(metrics.PrometheusMiddleware())
	}

	// Initialize rate limiters
	rateLimits := middleware.NewRateLimitConfig(rdb, config.RateLimitMode)

	// Initialize email service
	emailService := services.NewEmailService(config)
	notificationService := services.NewNotificationService(db, emailService)

	// Server-managed encryption (share links, templates) is keyed
	// from AUTH_SECRET. User notes remain E2E encrypted with password-derived keys.
	handlerKey := sha256.Sum256(append([]byte(config.AuthSecret), []byte("-handler-encryption")...))
	handlerCrypto := appcrypto.NewCryptoService(handlerKey[:])

	authService := auth.NewService(db, rdb, config.AuthSecret)
	authConfig := auth.LoadConfig()
	authHandler := auth.NewHandler(authService, emailService, authConfig)
	authHandler.AfterPasswordReset(func() {
		if err := notificationService.SendAccessLostEmails(context.Background()); err != nil {
			log.Printf("Failed to email owners about lost access: %v", err)
		}
	})

	// Initialize other handlers
	accountHandler := handlers.NewAccountHandler(db, authService, config)
	notesHandler := handlers.NewNotesHandler(db, handlerCrypto)
	tagsHandler := handlers.NewTagsHandler(db, handlerCrypto)
	foldersHandler := handlers.NewFoldersHandler(db, handlerCrypto)
	templatesHandler := handlers.NewTemplatesHandler(db, handlerCrypto)
	settingsHandler := handlers.NewSettingsHandler(db)
	collabHandler := handlers.NewCollaborationHandler(db, notificationService)
	shareLinksHandler := handlers.NewShareLinksHandler(db, handlerCrypto, rdb)

	auditLogHandler := handlers.NewAuditLogHandler(db)
	profileHandler := handlers.NewProfileHandler(db)

	// WebSocket hub, used by /ws below
	hub := websocketpkg.NewSharedHub(rdb)
	go hub.Run()
	notesHandler.OnNoteChanged(hub.NoteChanged)
	collabHandler.OnNoteChanged(hub.NoteChanged)
	shareLinksHandler.OnNoteChanged(hub.NoteChanged)

	// API group
	api := app.Group("/api/v1")

	// Swagger documentation endpoints
	api.Get("/docs", swaggerUIHandler)
	api.Get("/docs/openapi.json", swaggerJSONHandler)
	api.Get("/docs/assets/:file", swaggerAssetHandler)
	app.Get("/swagger", func(c *fiber.Ctx) error { return c.Redirect("/api/v1/docs") })
	app.Get("/swagger/openapi.json", swaggerJSONHandler)

	// Authentication routes (public)
	api.Post("/auth/register", rateLimits.RegisterLimiter, authHandler.Register)
	api.Post("/auth/login", rateLimits.LoginLimiter, rateLimits.LoginFailureLimiter, authHandler.Login)
	api.Post("/auth/logout", authHandler.RequireSession, authHandler.Logout)
	api.Get("/auth/registration", rateLimits.LightweightLimiter, authHandler.GetRegistrationStatus)

	// Password reset routes (public)
	api.Post("/auth/password/reset-request", rateLimits.PasswordResetLimiter, authHandler.RequestPasswordReset)
	api.Get("/auth/password/reset-verify", rateLimits.PasswordResetLimiter, authHandler.VerifyResetToken)
	api.Post("/auth/password/reset-confirm", rateLimits.PasswordResetLimiter, authHandler.ConfirmPasswordReset)

	// Protected routes: the session check is attached per route. A Group with an
	// empty prefix would register it as Use() on all of /api/v1, which also
	// blocks public routes registered later (e.g. /share/:token) and turns
	// unknown paths into 401 instead of 404.
	protected := authedRouter{r: api, auth: []fiber.Handler{rateLimits.AuthFailureLimiter, authHandler.RequireSession}}
	// Routes that also accept an API key (#1074). A key must never reach the
	// account, its keys, MFA or sharing, empty the trash or delete versions.
	// TestAPIKeyRoutes has the list.
	keyOrSession := authedRouter{r: api, auth: []fiber.Handler{rateLimits.AuthFailureLimiter, authHandler.RequireSessionOrAPIKey}}

	// API keys, managed with a session only
	protected.Get("/api-keys", rateLimits.LightweightLimiter, authHandler.ListAPIKeys)
	protected.Post("/api-keys", rateLimits.AuthLimiter, authHandler.CreateAPIKey) // checks the password
	protected.Delete("/api-keys/:id", rateLimits.StandardCRUDLimiter, authHandler.RevokeAPIKey)

	// MFA routes
	protected.Get("/auth/mfa/status", rateLimits.LightweightLimiter, authHandler.GetMFAStatus)
	protected.Post("/auth/mfa/setup", rateLimits.AuthLimiter, authHandler.BeginMFASetup)
	protected.Post("/auth/mfa/enable", rateLimits.AuthLimiter, authHandler.EnableMFA)
	protected.Post("/auth/mfa/disable", rateLimits.AuthLimiter, authHandler.DisableMFA)
	protected.Post("/auth/mfa/backup-codes/regenerate", rateLimits.AuthLimiter, authHandler.RegenerateBackupCodes)
	api.Post("/auth/mfa/verify", rateLimits.MFAVerifyLimiter, rateLimits.MFAVerifyFailureLimiter, authHandler.VerifyMFA) // Public endpoint

	// Notes routes
	// Note: Specific routes MUST come before generic /:id routes to avoid route shadowing
	keyOrSession.Get("/notes", rateLimits.StandardCRUDLimiter, notesHandler.GetNotes)
	keyOrSession.Get("/notes/trash", rateLimits.StandardCRUDLimiter, notesHandler.GetTrash)
	keyOrSession.Post("/notes/bulk/delete", rateLimits.StandardCRUDLimiter, notesHandler.BulkDeleteNotes)
	keyOrSession.Post("/notes/bulk/restore", rateLimits.StandardCRUDLimiter, notesHandler.BulkRestoreNotes)
	protected.Post("/notes/bulk/permanent-delete", rateLimits.StandardCRUDLimiter, notesHandler.BulkPermanentlyDeleteNotes)
	// Registered before /notes/:id/folder and /notes/:id/tags, which would match "bulk" as an id
	keyOrSession.Post("/notes/bulk/folder", rateLimits.StandardCRUDLimiter, foldersHandler.BulkMoveNotesToFolder)
	keyOrSession.Post("/notes/bulk/tags", rateLimits.StandardCRUDLimiter, tagsHandler.BulkUpdateNoteTags)
	keyOrSession.Post("/notes", rateLimits.StandardCRUDLimiter, notesHandler.CreateNote)
	protected.Get("/notes/lost-access", rateLimits.LightweightLimiter, collabHandler.GetLostAccess) // before /notes/:id
	keyOrSession.Get("/notes/:id", rateLimits.StandardCRUDLimiter, notesHandler.GetNote)
	keyOrSession.Put("/notes/:id", rateLimits.StandardCRUDLimiter, notesHandler.UpdateNote)
	keyOrSession.Delete("/notes/:id", rateLimits.StandardCRUDLimiter, notesHandler.DeleteNote)
	keyOrSession.Post("/notes/:id/restore", rateLimits.StandardCRUDLimiter, notesHandler.RestoreNote)
	keyOrSession.Get("/notes/:id/versions", rateLimits.StandardCRUDLimiter, notesHandler.GetNoteVersions)
	keyOrSession.Get("/notes/:id/versions/:version", rateLimits.StandardCRUDLimiter, notesHandler.GetNoteVersion)
	protected.Delete("/notes/:id/versions/:versionId", rateLimits.StandardCRUDLimiter, notesHandler.DeleteNoteVersion)
	keyOrSession.Post("/notes/:id/versions/:version", rateLimits.StandardCRUDLimiter, notesHandler.RestoreNoteVersion)
	protected.Put("/notes/:id/retention", rateLimits.StandardCRUDLimiter, notesHandler.UpdateRetentionPolicy)
	protected.Delete("/notes/:id/permanent", rateLimits.StandardCRUDLimiter, notesHandler.PermanentlyDeleteNote)
	keyOrSession.Post("/notes/:id/pin", rateLimits.StandardCRUDLimiter, notesHandler.TogglePin)

	// Tags routes
	keyOrSession.Get("/tags", rateLimits.StandardCRUDLimiter, tagsHandler.GetTags)
	keyOrSession.Post("/tags", rateLimits.StandardCRUDLimiter, tagsHandler.CreateTag)
	keyOrSession.Delete("/tags/:id", rateLimits.StandardCRUDLimiter, tagsHandler.DeleteTag)
	keyOrSession.Post("/notes/:id/tags", rateLimits.StandardCRUDLimiter, tagsHandler.AssignTagToNote)
	keyOrSession.Delete("/notes/:id/tags/:tag_id", rateLimits.StandardCRUDLimiter, tagsHandler.RemoveTagFromNote)

	// Folders routes
	keyOrSession.Get("/folders", rateLimits.StandardCRUDLimiter, foldersHandler.GetFolders)
	keyOrSession.Post("/folders", rateLimits.StandardCRUDLimiter, foldersHandler.CreateFolder)
	keyOrSession.Delete("/folders/:id", rateLimits.StandardCRUDLimiter, foldersHandler.DeleteFolder)
	keyOrSession.Post("/notes/:id/folder", rateLimits.StandardCRUDLimiter, foldersHandler.MoveNoteToFolder)

	// Templates routes
	keyOrSession.Get("/templates", rateLimits.StandardCRUDLimiter, templatesHandler.GetTemplates)
	keyOrSession.Get("/templates/:id", rateLimits.StandardCRUDLimiter, templatesHandler.GetTemplate)
	keyOrSession.Post("/templates", rateLimits.StandardCRUDLimiter, templatesHandler.CreateTemplate)
	keyOrSession.Put("/templates/:id", rateLimits.StandardCRUDLimiter, templatesHandler.UpdateTemplate)
	keyOrSession.Delete("/templates/:id", rateLimits.StandardCRUDLimiter, templatesHandler.DeleteTemplate)
	keyOrSession.Post("/templates/:id/use", rateLimits.StandardCRUDLimiter, templatesHandler.UseTemplate)

	// Collaboration routes
	protected.Post("/notes/:id/share", rateLimits.CollaborationLimiter, collabHandler.ShareNote)
	protected.Post("/notes/:id/live", rateLimits.LightweightLimiter, websocketpkg.TicketHandler(db, authService))
	protected.Get("/notes/:id/collaborators", rateLimits.CollaborationLimiter, collabHandler.GetCollaborators)
	protected.Post("/notes/:id/share/recipient", rateLimits.CollaborationLimiter, collabHandler.FindRecipient)
	protected.Put("/notes/:id/collaborators/:userId", rateLimits.CollaborationLimiter, collabHandler.UpdateCollaborator)
	protected.Post("/notes/:id/collaborators/:userId/remove", rateLimits.CollaborationLimiter, collabHandler.RemoveCollaborator)
	protected.Delete("/notes/:id/lost-access/:userId", rateLimits.CollaborationLimiter, collabHandler.DismissLostAccess)
	protected.Get("/collaborations", rateLimits.CollaborationLimiter, collabHandler.GetSharedNotes)

	// Share link routes (protected)
	protected.Post("/notes/:id/share-links", rateLimits.ShareLinkCreateLimiter, shareLinksHandler.CreateShareLink)
	protected.Get("/notes/:id/share-links", rateLimits.StandardCRUDLimiter, shareLinksHandler.GetNoteShareLinks)
	protected.Post("/share-links/:id/revoke", rateLimits.StandardCRUDLimiter, shareLinksHandler.RevokeShareLink)

	// Public share link route (no authentication required)
	shareLinkAccess := middleware.ShareLinkMiddleware(db, handlerCrypto, rdb)
	api.Get("/share/:token", rateLimits.ShareViewLimiter, rateLimits.ShareViewFailureLimiter, shareLinkAccess, shareLinksHandler.GetSharedNote)
	// POST carries the password of a protected link in its body
	api.Post("/share/:token", rateLimits.ShareViewLimiter, rateLimits.ShareViewFailureLimiter, shareLinkAccess, shareLinksHandler.GetSharedNote)

	// Settings routes
	keyOrSession.Get("/settings", rateLimits.LightweightLimiter, settingsHandler.GetSettings)
	keyOrSession.Put("/settings", rateLimits.StandardCRUDLimiter, settingsHandler.UpdateSettings)

	// Profile routes
	keyOrSession.Get("/profile", rateLimits.LightweightLimiter, profileHandler.GetProfile)

	// Account management routes
	protected.Delete("/account", rateLimits.ImportExportLimiter, accountHandler.DeleteAccount)
	protected.Get("/account/keys", rateLimits.LightweightLimiter, accountHandler.GetKeys)
	protected.Put("/account/keys", rateLimits.StandardCRUDLimiter, accountHandler.SetKeys)
	protected.Put("/account/key-pair", rateLimits.StandardCRUDLimiter, accountHandler.SetKeyPair)
	protected.Get("/account/export", rateLimits.ImportExportLimiter, accountHandler.ExportData)

	// Audit log routes
	protected.Get("/audit-logs", rateLimits.LightweightLimiter, auditLogHandler.GetUserAuditLogs)

	// WebSocket for live editing. The ticket comes from POST /notes/:id/live.
	// HandleWebSocket checks the session behind it again while the connection is
	// open.
	app.Use("/ws", rateLimits.AuthFailureLimiter, func(c *fiber.Ctx) error {
		if !fiberws.IsWebSocketUpgrade(c) {
			return fiber.ErrUpgradeRequired
		}
		ticket, err := authService.RedeemLiveTicket(c.Context(), c.Query("ticket"))
		if err != nil {
			return fiber.ErrUnauthorized
		}
		c.Locals("user_id", ticket.UserID)
		c.Locals("note_id", ticket.NoteID)
		c.Locals("token", ticket.SessionToken)
		return c.Next()
	})

	app.Get("/ws", fiberws.New(func(conn *fiberws.Conn) {
		token, _ := conn.Locals("token").(string)
		websocketpkg.HandleWebSocket(conn, hub, db, func(ctx context.Context) (bool, error) {
			return authService.SessionActive(ctx, token)
		})
	}))
}

// authedRouter registers routes with the session middleware prepended.
type authedRouter struct {
	r    fiber.Router
	auth []fiber.Handler // run in order before the route's own handlers
}

func (a authedRouter) with(h []fiber.Handler) []fiber.Handler {
	return append(append([]fiber.Handler{}, a.auth...), h...)
}

func (a authedRouter) Get(path string, h ...fiber.Handler) fiber.Router {
	return a.r.Get(path, a.with(h)...)
}

func (a authedRouter) Post(path string, h ...fiber.Handler) fiber.Router {
	return a.r.Post(path, a.with(h)...)
}

func (a authedRouter) Put(path string, h ...fiber.Handler) fiber.Router {
	return a.r.Put(path, a.with(h)...)
}

func (a authedRouter) Delete(path string, h ...fiber.Handler) fiber.Router {
	return a.r.Delete(path, a.with(h)...)
}
