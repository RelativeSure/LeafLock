package metrics

import (
	"context"
	"net"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/redis/go-redis/v9"
)

// RegisterPools adds gauges that read the PostgreSQL and Redis connection
// pools when Prometheus scrapes, so they are never stale. Call it once.
func RegisterPools(reg prometheus.Registerer, db *pgxpool.Pool, rdb *redis.Client) {
	reg.MustRegister(
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "leaflock_db_connections_active",
			Help: "PostgreSQL connections in use",
		}, func() float64 { return float64(db.Stat().AcquiredConns()) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "leaflock_db_connections_idle",
			Help: "Idle PostgreSQL connections in the pool",
		}, func() float64 { return float64(db.Stat().IdleConns()) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "leaflock_redis_connections_active",
			Help: "Redis connections in use",
		}, func() float64 {
			s := rdb.PoolStats()
			return float64(s.TotalConns - s.IdleConns)
		}),
	)
}

// RedisHook counts every command sent to Redis in
// leaflock_redis_operations_total, labelled by command name (get, set, ...).
// Add it with rdb.AddHook(metrics.RedisHook{}).
type RedisHook struct{}

func (RedisHook) DialHook(next redis.DialHook) redis.DialHook {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return next(ctx, network, addr)
	}
}

func (RedisHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		countRedisCommand(cmd)
		return next(ctx, cmd)
	}
}

func (RedisHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return func(ctx context.Context, cmds []redis.Cmder) error {
		for _, cmd := range cmds {
			countRedisCommand(cmd)
		}
		return next(ctx, cmds)
	}
}

func countRedisCommand(cmd redis.Cmder) {
	redisOperationsTotal.WithLabelValues(strings.ToLower(cmd.Name())).Inc()
}
