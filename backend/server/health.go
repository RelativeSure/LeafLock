// Package server provides HTTP server functionality and middleware adapters.
// It includes health check systems, server lifecycle management, and initialization tracking.
package server

import (
	"sync/atomic"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"leaflock/config"
)

// ReadyState tracks initialization state for health checks
// Manages atomic boolean flags for critical service dependencies
// Ensures graceful startup by tracking admin, templates, allowlist, and Redis readiness
type ReadyState struct {
	db             *pgxpool.Pool
	config         *config.Config
	rdb            *redis.Client
	adminReady     atomic.Bool
	templatesReady atomic.Bool
	allowlistReady atomic.Bool
	redisReady     atomic.Bool
}

// NewReadyState creates a new ReadyState instance
func NewReadyState(db *pgxpool.Pool, cfg *config.Config, rdb *redis.Client) *ReadyState {
	return &ReadyState{
		db:     db,
		config: cfg,
		rdb:    rdb,
	}
}

// MarkAdminReady marks the admin initialization as complete
func (r *ReadyState) MarkAdminReady() {
	r.adminReady.Store(true)
}

// MarkTemplatesReady marks the templates initialization as complete
func (r *ReadyState) MarkTemplatesReady() {
	r.templatesReady.Store(true)
}

// MarkAllowlistReady marks the allowlist initialization as complete
func (r *ReadyState) MarkAllowlistReady() {
	r.allowlistReady.Store(true)
}

// MarkRedisReady marks the Redis initialization as complete
func (r *ReadyState) MarkRedisReady() {
	r.redisReady.Store(true)
}

// IsFullyReady returns true if all initialization steps are complete
func (r *ReadyState) IsFullyReady() bool {
	// Admin bootstrapping no longer exists, so adminReady is not required.
	return r.templatesReady.Load() &&
		r.allowlistReady.Load() &&
		r.redisReady.Load()
}

// GetDB returns the database connection pool
func (r *ReadyState) GetDB() *pgxpool.Pool {
	return r.db
}

// GetRedis returns the Redis client
func (r *ReadyState) GetRedis() *redis.Client {
	return r.rdb
}

// GetConfig returns the application configuration
func (r *ReadyState) GetConfig() *config.Config {
	return r.config
}

// IsAdminReady returns true if admin initialization is complete
func (r *ReadyState) IsAdminReady() bool {
	return r.adminReady.Load()
}

// IsTemplatesReady returns true if templates initialization is complete
func (r *ReadyState) IsTemplatesReady() bool {
	return r.templatesReady.Load()
}

// IsAllowlistReady returns true if allowlist initialization is complete
func (r *ReadyState) IsAllowlistReady() bool {
	return r.allowlistReady.Load()
}

// IsRedisReady returns true if Redis initialization is complete
func (r *ReadyState) IsRedisReady() bool {
	return r.redisReady.Load()
}
