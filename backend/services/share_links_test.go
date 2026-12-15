package services

import (
	"context"
	"testing"
	"time"

	miniredis "github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func newTestShareLinkService(t *testing.T) (*ShareLinkService, *miniredis.Miniredis) {
	minidb := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: minidb.Addr()})
	return NewShareLinkService(client), minidb
}

func TestGenerateToken(t *testing.T) {
	seen := make(map[string]struct{})
	for i := 0; i < 5; i++ {
		token, err := GenerateToken()
		if err != nil {
			t.Fatalf("GenerateToken returned error: %v", err)
		}
		if len(token) == 0 {
			t.Fatalf("expected non-empty token")
		}
		if _, exists := seen[token]; exists {
			t.Fatalf("token should be unique, saw duplicate %q", token)
		}
		seen[token] = struct{}{}
	}
}

func TestShareLinkCacheLifecycle(t *testing.T) {
	service, minidb := newTestShareLinkService(t)
	ctx := context.Background()
	token := "abc123"
	cache := ShareLinkCache{
		NoteID:     "note-1",
		Permission: "read",
		ExpiresAt:  time.Now().Add(time.Hour),
		MaxUses:    5,
	}

	if err := service.CacheShareLink(ctx, token, cache); err != nil {
		t.Fatalf("CacheShareLink returned error: %v", err)
	}

	stored, err := service.GetShareLink(ctx, token)
	if err != nil {
		t.Fatalf("GetShareLink returned error: %v", err)
	}
	if stored == nil || stored.NoteID != cache.NoteID {
		t.Fatalf("expected cached note to be returned")
	}

	if err := service.IncrementUseCount(ctx, token); err != nil {
		t.Fatalf("IncrementUseCount returned error: %v", err)
	}

	updated, err := service.GetShareLink(ctx, token)
	if err != nil {
		t.Fatalf("GetShareLink after increment returned error: %v", err)
	}
	if updated.UseCount != 1 {
		t.Fatalf("expected use count 1, got %d", updated.UseCount)
	}

	if err := service.InvalidateShareLink(ctx, token); err != nil {
		t.Fatalf("InvalidateShareLink returned error: %v", err)
	}

	result, err := service.GetShareLink(ctx, token)
	if err != nil {
		t.Fatalf("GetShareLink after invalidate returned error: %v", err)
	}
	if result != nil {
		t.Fatalf("expected share link to be removed after invalidate")
	}

	if _, err := minidb.Get(cacheKeyPrefix + token); err == nil {
		t.Fatalf("expected key to be deleted from redis")
	}
}

func TestInvalidateNoteShareLinks(t *testing.T) {
	service, minidb := newTestShareLinkService(t)
	ctx := context.Background()

	entries := map[string]ShareLinkCache{
		"token1": {NoteID: "note-a", Permission: "read"},
		"token2": {NoteID: "note-b", Permission: "write"},
		"token3": {NoteID: "note-a", Permission: "write"},
	}
	for token, data := range entries {
		if err := service.CacheShareLink(ctx, token, data); err != nil {
			t.Fatalf("failed to cache %s: %v", token, err)
		}
	}

	if err := service.InvalidateNoteShareLinks(ctx, "note-a"); err != nil {
		t.Fatalf("InvalidateNoteShareLinks returned error: %v", err)
	}

	if minidb.Exists(cacheKeyPrefix+"token1") || minidb.Exists(cacheKeyPrefix+"token3") {
		t.Fatalf("expected note-a share links to be removed")
	}
	if !minidb.Exists(cacheKeyPrefix + "token2") {
		t.Fatalf("expected the note-b entry to remain")
	}
}

func TestRefreshTTL(t *testing.T) {
	service, minidb := newTestShareLinkService(t)
	ctx := context.Background()

	cache := ShareLinkCache{NoteID: "note", Permission: "read"}
	token := "refresh"
	if err := service.CacheShareLink(ctx, token, cache); err != nil {
		t.Fatalf("CacheShareLink returned error: %v", err)
	}

	if err := service.RefreshTTL(ctx, token); err != nil {
		t.Fatalf("RefreshTTL returned error: %v", err)
	}

	ttl := minidb.TTL(cacheKeyPrefix + token)
	if ttl <= 0 {
		t.Fatalf("expected refreshed TTL to be positive, got %v", ttl)
	}
}

func TestHashToken(t *testing.T) {
	// Same value Postgres computes in the #874 migration:
	// encode(sha256(convert_to('abc', 'UTF8')), 'hex')
	const want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got := HashToken("abc"); got != want {
		t.Fatalf("HashToken(abc) = %s, want %s", got, want)
	}
	if HashToken("a") == HashToken("b") {
		t.Fatal("different tokens must hash differently")
	}
}

func TestPurgeLegacyCacheKeys(t *testing.T) {
	service, minidb := newTestShareLinkService(t)
	ctx := context.Background()

	// Entries from before #874 are keyed by the raw token
	require.NoError(t, minidb.Set("share_link:raw-token-1", "{}"))
	require.NoError(t, minidb.Set("share_link:raw-token-2", "{}"))
	require.NoError(t, service.CacheShareLink(ctx, HashToken("current"), ShareLinkCache{NoteID: "n"}))

	n, err := service.PurgeLegacyCacheKeys(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	require.False(t, minidb.Exists("share_link:raw-token-1"))
	require.False(t, minidb.Exists("share_link:raw-token-2"))
	require.True(t, minidb.Exists(cacheKeyPrefix+HashToken("current")))
}
