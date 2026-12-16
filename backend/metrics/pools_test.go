package metrics

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/alicebob/miniredis/v2"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"
)

func TestRedisHookCountsCommandsAndPipelines(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	rdb.AddHook(RedisHook{})
	t.Cleanup(func() { _ = rdb.Close() })
	ctx := context.Background()

	setBefore := testutil.ToFloat64(redisOperationsTotal.WithLabelValues("set"))
	getBefore := testutil.ToFloat64(redisOperationsTotal.WithLabelValues("get"))

	require.NoError(t, rdb.Set(ctx, "k", "v", 0).Err())
	_, err := rdb.Pipelined(ctx, func(p redis.Pipeliner) error {
		p.Get(ctx, "k")
		p.Get(ctx, "k")
		return nil
	})
	require.NoError(t, err)

	require.Equal(t, setBefore+1, testutil.ToFloat64(redisOperationsTotal.WithLabelValues("set")))
	require.Equal(t, getBefore+2, testutil.ToFloat64(redisOperationsTotal.WithLabelValues("get")))
}

// The pool gauges read the pools at scrape time: holding a connection must
// show up as one active connection without any setter being called.
func TestRegisterPoolsReportsConnectionsInUse(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = "postgres://test:test@localhost:5433/leaflock_test?sslmode=disable" // secretlint-disable-line
	}
	ctx := context.Background()
	db, err := pgxpool.New(ctx, url)
	require.NoError(t, err)
	t.Cleanup(db.Close)
	if err := db.Ping(ctx); err != nil {
		t.Skipf("needs the test database (make test-db-up): %v", err)
	}

	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	require.NoError(t, rdb.Ping(ctx).Err())

	reg := prometheus.NewRegistry()
	RegisterPools(reg, db, rdb)

	conn, err := db.Acquire(ctx)
	require.NoError(t, err)
	require.NoError(t, testutil.GatherAndCompare(reg, strings.NewReader(`
# HELP leaflock_db_connections_active PostgreSQL connections in use
# TYPE leaflock_db_connections_active gauge
leaflock_db_connections_active 1
`), "leaflock_db_connections_active"))
	conn.Release()

	require.NoError(t, testutil.GatherAndCompare(reg, strings.NewReader(`
# HELP leaflock_db_connections_active PostgreSQL connections in use
# TYPE leaflock_db_connections_active gauge
leaflock_db_connections_active 0
# HELP leaflock_redis_connections_active Redis connections in use
# TYPE leaflock_redis_connections_active gauge
leaflock_redis_connections_active 0
`), "leaflock_db_connections_active", "leaflock_redis_connections_active"))

	count, err := testutil.GatherAndCount(reg, "leaflock_db_connections_idle")
	require.NoError(t, err)
	require.Equal(t, 1, count)
}
