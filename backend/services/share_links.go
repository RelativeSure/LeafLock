package services

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// Cache keys hold the SHA-256 of the token, never the token (#874). Older
// versions used "share_link:<token>"; PurgeLegacyCacheKeys removes those.
const (
	cacheKeyPrefix       = "share_link_hash:"
	legacyCacheKeyPrefix = "share_link:"
)

func cacheKey(tokenHash string) string { return cacheKeyPrefix + tokenHash }

// HashToken returns the hex SHA-256 of a share-link token: what Postgres and
// Redis store. SHA-256 is enough for 32 random bytes, and it runs on every
// request to /share/:token, so it must stay fast.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// ShareLinkCache represents cached share link data in Redis
type ShareLinkCache struct {
	NoteID      string    `json:"note_id"`
	Permission  string    `json:"permission"` // "read" or "write"
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	MaxUses     int       `json:"max_uses,omitempty"`
	UseCount    int       `json:"use_count"`
	HasPassword bool      `json:"has_password"`
}

// ShareLinkService handles Redis caching for share links
type ShareLinkService struct {
	rdb *redis.Client
}

// NewShareLinkService creates a new share link service
func NewShareLinkService(rdb *redis.Client) *ShareLinkService {
	return &ShareLinkService{rdb: rdb}
}

// GenerateToken returns 32 random bytes as URL-safe base64.
func GenerateToken() (string, error) {
	// Generate 32 random bytes (256 bits)
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate random bytes: %w", err)
	}

	// Encode to URL-safe base64
	token := base64.URLEncoding.EncodeToString(bytes)
	return token, nil
}

// CacheShareLink stores link metadata under the token's hash, until the link
// expires or for 30 days if it never does.
func (s *ShareLinkService) CacheShareLink(ctx context.Context, tokenHash string, data ShareLinkCache) error {
	key := cacheKey(tokenHash)

	// Serialize data to JSON
	jsonData, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("failed to marshal share link data: %w", err)
	}

	// Until expiry; links that never expire get 30 days, renewed on access (RefreshTTL)
	var ttl time.Duration
	if !data.ExpiresAt.IsZero() {
		ttl = time.Until(data.ExpiresAt)
		if ttl <= 0 {
			return fmt.Errorf("share link already expired")
		}
	} else {
		// Default TTL for never-expiring links (30 days, refreshed on access)
		ttl = 30 * 24 * time.Hour
	}

	// Store in Redis
	if err := s.rdb.Set(ctx, key, jsonData, ttl).Err(); err != nil {
		return fmt.Errorf("failed to cache share link: %w", err)
	}

	return nil
}

// GetShareLink returns the cached metadata, or nil on a miss. An expired entry
// is deleted and reported as a miss.
func (s *ShareLinkService) GetShareLink(ctx context.Context, tokenHash string) (*ShareLinkCache, error) {
	key := cacheKey(tokenHash)

	// Retrieve from Redis
	jsonData, err := s.rdb.Get(ctx, key).Result()
	if err == redis.Nil {
		return nil, nil // Not found in cache
	} else if err != nil {
		return nil, fmt.Errorf("failed to get share link from cache: %w", err)
	}

	// Deserialize JSON data
	var data ShareLinkCache
	if err := json.Unmarshal([]byte(jsonData), &data); err != nil {
		return nil, fmt.Errorf("failed to unmarshal share link data: %w", err)
	}

	// Expired entries are deleted when read; nothing else sweeps them
	if !data.ExpiresAt.IsZero() && time.Now().After(data.ExpiresAt) {
		// Delete expired link from cache
		_ = s.InvalidateShareLink(ctx, tokenHash)
		return nil, nil
	}

	return &data, nil
}

// InvalidateShareLink removes share link from Redis cache
func (s *ShareLinkService) InvalidateShareLink(ctx context.Context, tokenHash string) error {
	key := cacheKey(tokenHash)

	if err := s.rdb.Del(ctx, key).Err(); err != nil {
		return fmt.Errorf("failed to invalidate share link: %w", err)
	}

	return nil
}

// IncrementUseCount adds one to the cached use count. Postgres holds the count
// the middleware enforces.
func (s *ShareLinkService) IncrementUseCount(ctx context.Context, tokenHash string) error {
	// Get current data
	data, err := s.GetShareLink(ctx, tokenHash)
	if err != nil {
		return err
	}
	if data == nil {
		return fmt.Errorf("share link not found in cache")
	}

	// Increment use count
	data.UseCount++

	// Update cache
	return s.CacheShareLink(ctx, tokenHash, *data)
}

// InvalidateNoteShareLinks deletes the cached entries of every link to a note.
// It scans all share_link_hash:* keys.
func (s *ShareLinkService) InvalidateNoteShareLinks(ctx context.Context, noteID string) error {
	// SCAN, not KEYS: KEYS blocks Redis while it runs
	pattern := cacheKeyPrefix + "*"
	var cursor uint64
	var keys []string

	for {
		var scanKeys []string
		var err error
		scanKeys, cursor, err = s.rdb.Scan(ctx, cursor, pattern, 100).Result()
		if err != nil {
			return fmt.Errorf("failed to scan share link keys: %w", err)
		}

		// Check each key to see if it matches the note ID
		for _, key := range scanKeys {
			jsonData, err := s.rdb.Get(ctx, key).Result()
			if err != nil {
				continue
			}

			var data ShareLinkCache
			if err := json.Unmarshal([]byte(jsonData), &data); err != nil {
				continue
			}

			if data.NoteID == noteID {
				keys = append(keys, key)
			}
		}

		if cursor == 0 {
			break
		}
	}

	// Delete matching keys
	if len(keys) > 0 {
		if err := s.rdb.Del(ctx, keys...).Err(); err != nil {
			return fmt.Errorf("failed to delete share link keys: %w", err)
		}
	}

	return nil
}

// RefreshTTL extends a never-expiring link's cache entry to another 30 days.
func (s *ShareLinkService) RefreshTTL(ctx context.Context, tokenHash string) error {
	key := cacheKey(tokenHash)

	// Get current data to check if it has expiration
	data, err := s.GetShareLink(ctx, tokenHash)
	if err != nil {
		return err
	}
	if data == nil {
		return fmt.Errorf("share link not found")
	}

	// Links with an expiry keep it; only never-expiring ones are renewed
	if data.ExpiresAt.IsZero() {
		ttl := 30 * 24 * time.Hour
		if err := s.rdb.Expire(ctx, key, ttl).Err(); err != nil {
			return fmt.Errorf("failed to refresh TTL: %w", err)
		}
	}

	return nil
}

// PurgeLegacyCacheKeys deletes cache entries written before #874, whose keys
// contain the raw token. Run once at startup; a miss falls back to Postgres.
func (s *ShareLinkService) PurgeLegacyCacheKeys(ctx context.Context) (int, error) {
	var cursor uint64
	deleted := 0
	for {
		keys, next, err := s.rdb.Scan(ctx, cursor, legacyCacheKeyPrefix+"*", 200).Result()
		if err != nil {
			return deleted, fmt.Errorf("scan legacy share link keys: %w", err)
		}
		if len(keys) > 0 {
			n, err := s.rdb.Del(ctx, keys...).Result()
			if err != nil {
				return deleted, fmt.Errorf("delete legacy share link keys: %w", err)
			}
			deleted += int(n)
		}
		if next == 0 {
			return deleted, nil
		}
		cursor = next
	}
}
