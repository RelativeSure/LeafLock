// LeafLock API
//
// LeafLock is a notes application with end-to-end encryption: the browser
// encrypts note titles and content, and this server stores ciphertext.
//
// @title LeafLock API
// @description A secure notes application with end-to-end encryption and collaboration features
// @version 1.0
// @BasePath /api/v1
//
// @securityDefinitions.apikey BearerAuth
// @in header
// @name Authorization
// @description The session token returned by /auth/login, or an API key (accepted by some endpoints). Outside Swagger UI, send it as "Bearer <token>".
package main

import (
	"context"
	"crypto/sha256"
	"log"
	"os"
	"strings"
	"time"

	appconfig "leaflock/config"
	appcrypto "leaflock/crypto"
	appdb "leaflock/database"
	_ "leaflock/docs"     // Import docs for Swagger
	_ "leaflock/handlers" // Import handlers for Swagger
	"leaflock/metrics"
	appserver "leaflock/server"
	"leaflock/services"
	"leaflock/utils"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

// AUTOMATIC DATABASE SETUP - Runs migrations on startup
// Database is an alias for the shared database interface
type Database = appdb.Database

// setupRoutes is defined in routes.go
// This keeps main.go focused on initialization and startup logic

func main() {
	// Track startup timing
	startupStart := time.Now()
	log.Printf("Starting LeafLock backend (PID: %d)...", os.Getpid())

	// Initialize logging
	utils.InitLogging()
	log.Printf("Logging initialized in %v", time.Since(startupStart))

	// Load configuration
	configStart := time.Now()
	config := appconfig.LoadConfig()
	utils.TrustProxyHeaders.Store(config.TrustProxyHeaders)
	if err := utils.ConfigureClientIP(config.TrustedProxies, config.TrustProxyHeaders, config.ClientIPHeader); err != nil {
		log.Fatalf("Invalid TRUSTED_PROXIES: %v", err)
	}
	log.Printf("Configuration loaded in %v", time.Since(configStart))

	// Track application start time for uptime calculation
	startTime := time.Now()

	// Initialize runtime toggle from env (default false for security)
	envRegRaw, envRegExplicit := os.LookupEnv("ENABLE_REGISTRATION")
	envRegValue := strings.ToLower(strings.TrimSpace(envRegRaw))
	if !envRegExplicit || envRegValue == "" {
		envRegValue = "false"
	}
	if envRegValue == "true" {
		appconfig.RegEnabled.Store(1)
	} else {
		appconfig.RegEnabled.Store(0)
	}

	// Parse startup optimization flags
	skipMigrationCheck := os.Getenv("SKIP_MIGRATION_CHECK") == "true" // Default: false (always run migrations)

	// Setup database with conditional migrations
	dbStart := time.Now()
	var db *pgxpool.Pool
	var err error
	if skipMigrationCheck {
		log.Println("Skipping migration check for faster startup")
		db, err = appdb.SetupDatabaseFast(config.DatabaseURL)
	} else {
		db, err = appdb.SetupDatabase(config.DatabaseURL)
	}
	if err != nil {
		log.Fatal("Database setup failed:", err)
	}
	defer db.Close()
	log.Printf("Database setup completed in %v", time.Since(dbStart))

	// Setup Redis with connection pool pre-warming
	redisStart := time.Now()
	rdb := redis.NewClient(&redis.Options{
		Addr:     config.RedisURL,
		Password: config.RedisPassword,
		DB:       0, // use default DB
		// Optimize connection pool for faster startup
		PoolSize:     10,
		MinIdleConns: 2,
		MaxRetries:   3,
		PoolTimeout:  5 * time.Second,
	})
	defer func() {
		_ = rdb.Close() // Best effort cleanup
	}()
	metricsEnabled := appconfig.GetEnvAsBool("ENABLE_METRICS", false)
	if metricsEnabled {
		// Before anything else uses the client: AddHook isn't safe while
		// commands are in flight.
		rdb.AddHook(metrics.RedisHook{})
	}
	log.Printf("Redis client initialized in %v", time.Since(redisStart))

	// Handler crypto for templates and other server-managed encrypted data.
	// Must match the key derived in setupRoutes.
	handlerKey := sha256.Sum256(append([]byte(config.AuthSecret), []byte("-handler-encryption")...))
	handlerCrypto := appcrypto.NewCryptoService(handlerKey[:])

	// Initialize readiness state
	readyState := appserver.NewReadyState(db, config, rdb)

	// Create Fiber app first to enable health endpoints
	appStart := time.Now()
	app := appserver.CreateFiberApp(startTime, readyState)
	log.Printf("Fiber app created in %v", time.Since(appStart))

	// Setup routes
	routeStart := time.Now()
	setupRoutes(app, db, rdb, config, startTime, readyState)
	log.Printf("Routes setup completed in %v", time.Since(routeStart))

	// Start server in background to handle health checks immediately
	port := config.Port
	go func() {
		if err := appserver.ListenWithIPv6Fallback(app, port, startupStart); err != nil {
			log.Fatal("Server failed to start:", err)
		}
	}()

	// Wait a moment for server to start accepting connections
	time.Sleep(100 * time.Millisecond)
	log.Printf("Server is live and accepting health checks")

	// Begin async initialization of non-critical components
	initStart := time.Now()

	// Initialize templates
	templateStart := time.Now()
	if err := services.SeedDefaultTemplates(db, handlerCrypto); err != nil {
		log.Printf("Warning: Failed to seed default templates: %v", err)
	}
	log.Printf("Template seeding completed in %v", time.Since(templateStart))
	readyState.MarkTemplatesReady()

	readyState.MarkAllowlistReady()

	// Pre-warm Redis connection pool in background
	go func() {
		prewarmStart := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := rdb.Ping(ctx).Err(); err != nil {
			log.Printf("[WARN] Redis prewarm ping failed: %v", err)
		} else {
			log.Printf("Redis connection pool pre-warmed in %v", time.Since(prewarmStart))
		}
		readyState.MarkRedisReady()
	}()

	// Share-link cache keys used to contain the raw token (#874): delete them
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		n, err := services.NewShareLinkService(rdb).PurgeLegacyCacheKeys(ctx)
		if err != nil {
			log.Printf("Warning: removing legacy share link cache keys failed: %v", err)
		} else if n > 0 {
			log.Printf("Removed %d legacy share link cache keys", n)
		}
	}()

	// Prometheus metrics on their own port (see metrics.Serve)
	if metricsEnabled {
		metrics.RegisterPools(prometheus.DefaultRegisterer, db, rdb)
		addr := appconfig.GetEnvOrDefault("METRICS_ADDR", ":9090")
		go func() {
			log.Printf("Serving metrics on %s/metrics", addr)
			if err := metrics.Serve(addr); err != nil {
				log.Printf("[ERROR] metrics listener on %s stopped: %v", addr, err)
			}
		}()
	}

	services.StartCleanupService(db)

	log.Printf("Async initialization tasks started in %v", time.Since(initStart))
	log.Printf("Basic startup completed in %v - server is live!", time.Since(startupStart))

	// Wait for server to exit (blocks here)
	select {}
}
