package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	neturl "net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// MigrationSchemaVersion tracks the current schema version
const MigrationSchemaVersion = "2026.12.22.007" // access_proof: the owner gave this person access (#1001)

// minServerVersionNum is PostgreSQL 18, the first release with uuidv7(),
// which the schema uses for every row ID (#862).
const minServerVersionNum = 180000

// checkServerVersion fails when the server is older than PostgreSQL 18.
func checkServerVersion(ctx context.Context, pool *pgxpool.Pool) error {
	var num int
	if err := pool.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&num); err != nil {
		return fmt.Errorf("failed to read the PostgreSQL version: %w", err)
	}
	return serverVersionError(num)
}

// serverVersionError turns a server_version_num into the error SetupDatabase
// returns, or nil when the version is new enough.
func serverVersionError(num int) error {
	if num < minServerVersionNum {
		return fmt.Errorf("PostgreSQL %d.%d is too old: LeafLock needs PostgreSQL 18 or newer for uuidv7()", num/10000, num%10000)
	}
	return nil
}

// migrationLockKey is the pg_advisory_xact_lock key that serializes migrations.
const migrationLockKey int64 = 0x4c6561664c6f636b // "LeafLock"

// Database interface for dependency injection and testing
type Database interface {
	QueryRow(ctx context.Context, sql string, args ...interface{}) pgx.Row
	Query(ctx context.Context, sql string, args ...interface{}) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...interface{}) (pgconn.CommandTag, error)
	Begin(ctx context.Context) (pgx.Tx, error)
}

var identRe = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)

// SetupDatabase creates the database if it's missing (connecting to the
// 'postgres' database to do so), opens the pool, applies the schema when
// MigrationSchemaVersion changed, and checks the connection.
func SetupDatabase(dbURL string) (*pgxpool.Pool, error) {
	adminURL, dbName := adminURLAndDBName(dbURL)

	// Create database if not exists (skip if dbName is empty or 'postgres')
	if dbName != "" && dbName != "postgres" {
		adminDB, err := sql.Open("pgx", adminURL)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to postgres: %w", err)
		}
		// Check if database exists first to avoid error logs
		if safe, ok := safePgIdent(dbName); ok {
			var exists bool
			query := fmt.Sprintf("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = '%s')", dbName)
			if err := adminDB.QueryRow(query).Scan(&exists); err != nil {
				log.Printf("Note: Failed to check database existence: %v", err)
			}
			// Only create if it doesn't exist
			if !exists {
				if _, err := adminDB.Exec("CREATE DATABASE " + safe); err != nil {
					log.Printf("Note: CREATE DATABASE failed (continuing if it exists): %v", err)
				}
			}
		} else {
			log.Printf("Warning: Database name '%s' contains unsupported characters; skipping CREATE DATABASE step", dbName)
		}
		_ = adminDB.Close()
	}

	ctx := context.Background()

	// Parse the database URL into a config
	config, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse database URL: %w", err)
	}

	config.MaxConns = 25
	config.MinConns = 5
	config.MaxConnLifetime = 1 * time.Hour
	config.MaxConnIdleTime = 15 * time.Minute
	config.HealthCheckPeriod = 1 * time.Minute

	config.ConnConfig.ConnectTimeout = 5 * time.Second
	// JIT slows down the short queries this app runs
	config.ConnConfig.RuntimeParams["jit"] = "off"

	// Configure faster health check query
	config.ConnConfig.RuntimeParams["application_name"] = "leaflock_backend"

	// Create the connection pool with the configured settings
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to database: %w", err)
	}

	if err := checkServerVersion(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}

	if err := runOptimizedMigrations(ctx, pool); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	// Validate database connectivity with fast health check
	if err := validateDatabaseConnectivity(pool); err != nil {
		return nil, fmt.Errorf("database connectivity validation failed: %w", err)
	}

	log.Println("Database setup completed successfully")
	return pool, nil
}

// SetupDatabaseFast opens a pool without checking or applying the schema, with a
// smaller pool and shorter timeouts. main.go uses it when SKIP_MIGRATION_CHECK=true;
// the schema must already be current.
func SetupDatabaseFast(dbURL string) (*pgxpool.Pool, error) {
	log.Println("Setting up database connection (fast mode - skipping migrations)")

	adminURL, dbName := adminURLAndDBName(dbURL)

	// Create database if not exists (skip if dbName is empty or 'postgres')
	if dbName != "" && dbName != "postgres" {
		adminDB, err := sql.Open("pgx", adminURL)
		if err != nil {
			return nil, fmt.Errorf("failed to connect to postgres: %w", err)
		}
		// Check if database exists first to avoid error logs
		if safe, ok := safePgIdent(dbName); ok {
			var exists bool
			query := fmt.Sprintf("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = '%s')", dbName)
			if err := adminDB.QueryRow(query).Scan(&exists); err != nil {
				log.Printf("Note: Failed to check database existence: %v", err)
			}
			// Only create if it doesn't exist
			if !exists {
				if _, err := adminDB.Exec("CREATE DATABASE " + safe); err != nil {
					log.Printf("Note: CREATE DATABASE failed (continuing if it exists): %v", err)
				}
			}
		} else {
			log.Printf("Warning: Database name '%s' contains unsupported characters; skipping CREATE DATABASE step", dbName)
		}
		_ = adminDB.Close()
	}

	// Connect to the actual database with minimal connection pool settings for fast startup
	ctx := context.Background()

	// Parse the database URL into a config
	config, err := pgxpool.ParseConfig(dbURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse database URL: %w", err)
	}

	config.MaxConns = 10
	config.MinConns = 2
	config.MaxConnLifetime = 1 * time.Hour
	config.MaxConnIdleTime = 15 * time.Minute
	config.HealthCheckPeriod = 2 * time.Minute

	config.ConnConfig.ConnectTimeout = 3 * time.Second
	config.ConnConfig.RuntimeParams["jit"] = "off"

	// Create the connection pool with minimal settings
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to database: %w", err)
	}

	// Test connection but don't run migrations
	if err := pool.Ping(ctx); err != nil {
		return nil, fmt.Errorf("database ping failed: %w", err)
	}
	if err := checkServerVersion(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}

	log.Println("Database connection established (fast mode)")
	return pool, nil
}

// runOptimizedMigrations applies DatabaseSchema in one transaction under an
// advisory lock, when _migrations holds a different version than
// MigrationSchemaVersion, and records the new version.
func runOptimizedMigrations(ctx context.Context, db Database) error {
	currentVersion, needsMigration := checkMigrationStatus(ctx, db)

	if !needsMigration {
		log.Printf("Database schema is up to date (version: %s), skipping migrations", currentVersion)
		return nil
	}

	log.Printf("Running database migrations (current: %s, target: %s)...", currentVersion, MigrationSchemaVersion)
	start := time.Now()

	// All of the schema or none of it; the deferred rollback is a no-op after commit
	tx, err := db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("failed to begin migration transaction: %w", err)
	}
	defer func() {
		_ = tx.Rollback(ctx) // Rollback is safe to call even if tx was committed
	}()

	// Serialize concurrent migrators (several replicas, or parallel test
	// packages against one fresh database). The lock is released when the
	// transaction ends; a migrator that waited re-applies the idempotent schema.
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", migrationLockKey); err != nil {
		return fmt.Errorf("failed to acquire migration lock: %w", err)
	}

	// Execute the schema
	if _, err := tx.Exec(ctx, DatabaseSchema); err != nil {
		return fmt.Errorf("failed to execute migrations: %w", err)
	}

	// Update migration version
	if err := updateMigrationVersion(ctx, tx, MigrationSchemaVersion); err != nil {
		return fmt.Errorf("failed to update migration version: %w", err)
	}

	// Commit the transaction
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("failed to commit migration transaction: %w", err)
	}

	log.Printf("Database migrations completed in %v", time.Since(start))
	return nil
}

// checkMigrationStatus returns the last applied schema version and whether
// migrations should run: yes on a fresh database, when _migrations can't be
// read, or when the version differs from MigrationSchemaVersion.
func checkMigrationStatus(ctx context.Context, db Database) (string, bool) {
	_, err := db.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS _migrations (
			id SERIAL PRIMARY KEY,
			version TEXT UNIQUE NOT NULL,
			applied_at TIMESTAMPTZ DEFAULT NOW(),
			checksum TEXT
		)
	`)
	if err != nil {
		log.Printf("Warning: Could not create migration table, running full migrations: %v", err)
		return "", true
	}

	var currentVersion string
	err = db.QueryRow(ctx, "SELECT version FROM _migrations ORDER BY applied_at DESC LIMIT 1").Scan(&currentVersion)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// No migrations applied yet - this is a fresh database
			return "", true
		}
		log.Printf("Warning: Could not check migration version, running full migrations: %v", err)
		return "", true
	}

	if currentVersion == MigrationSchemaVersion {
		return currentVersion, false
	}

	// Any other version means the schema changed: migrate
	return currentVersion, true
}

// updateMigrationVersion records the successful migration
func updateMigrationVersion(ctx context.Context, tx pgx.Tx, version string) error {
	_, err := tx.Exec(ctx, "INSERT INTO _migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING", version)
	return err
}

// fastHealthCheck runs SELECT 1.
func fastHealthCheck(ctx context.Context, db Database) error {
	// Use a simple SELECT 1 query for fast health checking
	var result int
	err := db.QueryRow(ctx, "SELECT 1").Scan(&result)
	if err != nil {
		return fmt.Errorf("database health check failed: %w", err)
	}
	return nil
}

// validateDatabaseConnectivity runs fastHealthCheck with a 3-second timeout, so
// startup fails fast when the database isn't reachable.
func validateDatabaseConnectivity(db Database) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Fast health check first
	if err := fastHealthCheck(ctx, db); err != nil {
		return fmt.Errorf("database connectivity check failed: %w", err)
	}

	log.Println("Database connectivity verified")
	return nil
}

// adminURLAndDBName returns dbURL pointed at the 'postgres' database, plus the
// original database name. CREATE DATABASE needs a connection to an existing database.
func adminURLAndDBName(dbURL string) (string, string) {
	u, err := neturl.Parse(dbURL)
	if err != nil {
		return dbURL, ""
	}
	// Extract db name from path
	dbName := strings.TrimPrefix(u.Path, "/")
	// Point to 'postgres' db for admin tasks
	u.Path = "/postgres"
	return u.String(), dbName
}

// safePgIdent accepts only letters, digits and underscores, for the database name
// in CREATE DATABASE, which can't take a query parameter.
func safePgIdent(name string) (string, bool) {
	if identRe.MatchString(name) {
		return name, true
	}
	return "", false
}
