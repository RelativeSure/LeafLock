package auth

import (
	"context"
	"crypto/rand"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	appcrypto "leaflock/crypto"
)

func newTestSessionManager(t *testing.T) (*SessionManager, *redis.Client, func()) {
	t.Helper()

	mr := miniredis.RunT(t)

	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	sm := NewSessionManager(rdb, appcrypto.NewCryptoService(key))

	cleanup := func() {
		require.NoError(t, rdb.Close())
		mr.Close()
	}

	return sm, rdb, cleanup
}

func TestSessionLifecycle(t *testing.T) {
	sm, _, cleanup := newTestSessionManager(t)
	defer cleanup()

	ctx := context.Background()
	userID := uuid.New()

	session, token, err := sm.CreateSession(ctx, userID, "127.0.0.1", "test-agent", true, 1)
	require.NoError(t, err)
	require.NotNil(t, session)
	require.NotEmpty(t, token)

	fetched, err := sm.GetSession(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, userID, fetched.UserID)
	assert.Equal(t, "127.0.0.1", fetched.IPAddress)
	assert.Equal(t, "test-agent", fetched.UserAgent)
	assert.True(t, fetched.MFAVerified)

	require.NoError(t, sm.DeleteSession(ctx, token))

	_, err = sm.GetSession(ctx, token)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "session not found")
}

func TestRefreshSessionExtendsExpiration(t *testing.T) {
	sm, _, cleanup := newTestSessionManager(t)
	defer cleanup()

	ctx := context.Background()
	userID := uuid.New()

	session, token, err := sm.CreateSession(ctx, userID, "192.168.1.10", "refresh-agent", false, 1)
	require.NoError(t, err)

	initialExpiry := session.ExpiresAt

	time.Sleep(10 * time.Millisecond)
	require.NoError(t, sm.RefreshSession(ctx, token))

	refreshed, err := sm.GetSession(ctx, token)
	require.NoError(t, err)
	assert.True(t, refreshed.ExpiresAt.After(initialExpiry))
}

func TestMFASessionLifecycle(t *testing.T) {
	sm, _, cleanup := newTestSessionManager(t)
	defer cleanup()

	ctx := context.Background()
	userID := uuid.New()

	token, err := sm.CreateMFASession(ctx, userID, "test@example.com", "10.0.0.1", "mfa-agent", true, 1)
	require.NoError(t, err)
	require.NotEmpty(t, token)

	mfaSession, err := sm.GetMFASession(ctx, token)
	require.NoError(t, err)
	assert.Equal(t, userID, mfaSession.UserID)
	assert.Equal(t, "test@example.com", mfaSession.Email)
	assert.Equal(t, true, mfaSession.MFAEnabled)

	require.NoError(t, sm.DeleteMFASession(ctx, token))

	_, err = sm.GetMFASession(ctx, token)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "MFA session not found")
}

func TestDeleteUserSessionsKeepsOtherKeys(t *testing.T) {
	sm, rdb, cleanup := newTestSessionManager(t)
	defer cleanup()
	ctx := context.Background()
	user, other := uuid.New(), uuid.New()

	kept := []string{"session:v2:not-decryptable", "rl:auth:127.0.0.1"}
	for _, key := range kept {
		require.NoError(t, rdb.Set(ctx, key, "x", 0).Err())
	}
	// More than one SCAN page
	for i := 0; i < 600; i++ {
		_, token, err := sm.CreateSession(ctx, other, "127.0.0.1", "agent", true, 1)
		require.NoError(t, err)
		kept = append(kept, sessionPrefix+sm.hashToken(token))
	}
	pending, err := sm.CreateMFASession(ctx, other, "o@example.com", "127.0.0.1", "agent", true, 1)
	require.NoError(t, err)
	kept = append(kept, mfaSessionPrefix+sm.hashToken(pending))

	for i := 0; i < 3; i++ {
		_, _, err := sm.CreateSession(ctx, user, "127.0.0.1", "agent", true, 1)
		require.NoError(t, err)
	}
	_, err = sm.CreateMFASession(ctx, user, "u@example.com", "127.0.0.1", "agent", true, 1)
	require.NoError(t, err)

	require.NoError(t, sm.DeleteUserSessions(ctx, user))
	left, err := rdb.Keys(ctx, "*").Result()
	require.NoError(t, err)
	assert.ElementsMatch(t, kept, left)
}

func TestDeleteUserSessionsReportsRedisErrors(t *testing.T) {
	sm, rdb, _ := newTestSessionManager(t)
	require.NoError(t, rdb.Close())
	require.Error(t, sm.DeleteUserSessions(context.Background(), uuid.New()))
}

// Regression (#828): token hashing used Argon2id with 32 MiB per call, which
// unauthenticated requests could trigger at will. It must stay cheap.
func TestHashTokenIsCheap(t *testing.T) {
	sm := &SessionManager{}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := 0; i < 100; i++ {
		_ = sm.hashToken("token-" + strconv.Itoa(i))
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("100 token hashes allocated %d bytes; expected well under 1 MiB", allocated)
	}
	if got := sm.hashToken("abc"); !strings.HasPrefix(got, "v2:") || got != sm.hashToken("abc") {
		t.Fatalf("hashToken must be deterministic and versioned, got %q", got)
	}
}
