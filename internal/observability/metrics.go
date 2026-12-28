package observability

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/uttam/multitenant-user-management/internal/ratelimit"
	"github.com/uttam/multitenant-user-management/internal/rbac"
	"sync/atomic"
)

type processSources struct {
	pool   *pgxpool.Pool
	policy *rbac.Policy
	limits *ratelimit.Metrics
}
type processCollector struct {
	sources atomic.Pointer[processSources]
	enabled bool
	desc    map[string]*prometheus.Desc
}

func newProcessCollector(pool *pgxpool.Pool, policy *rbac.Policy, limits *ratelimit.Metrics, enabled bool) *processCollector {
	c := &processCollector{enabled: enabled, desc: map[string]*prometheus.Desc{}}
	c.sources.Store(&processSources{pool, policy, limits})
	for _, m := range []struct {
		name, help string
		labels     []string
	}{
		{"postgres_connections", "Current connection pool sizes.", []string{"state"}},
		{"postgres_acquires_total", "Successful pool acquisitions.", nil},
		{"postgres_acquire_seconds_total", "Cumulative successful acquisition time.", nil},
		{"postgres_empty_acquires_total", "Acquisitions that waited for a connection.", nil},
		{"postgres_empty_acquire_wait_seconds_total", "Cumulative time waiting for an empty pool.", nil},
		{"postgres_canceled_acquires_total", "Canceled connection acquisitions.", nil},
		{"postgres_new_connections_total", "Connections created by this pool.", nil},
		{"postgres_destroyed_connections_total", "Connections retired by pool limits.", []string{"reason"}},
		{"permission_cache_lookups_total", "Permission-cache lookups after live database validation.", []string{"result"}},
		{"permission_cache_evictions_total", "LRU capacity evictions, including obsolete revisions.", nil},
		{"permission_cache_entries", "Current bounded permission-cache entries.", nil},
		{"permission_cache_capacity", "Maximum permission-cache entries.", nil},
		{"tenant_rate_limit_enabled", "Whether this instance enforces tenant rate limits.", nil},
		{"tenant_rate_limit_decisions_total", "Rate-limit decisions; unavailable excludes auth-state rejections.", []string{"result"}},
		{"tenant_rate_limit_policy_errors_total", "Authoritative policy lookup or validation errors.", nil},
		{"tenant_rate_limit_capacity_denials_total", "Requests denied due to bounded bucket capacity.", nil},
		{"tenant_rate_limit_evictions_total", "Debt-free inactive buckets evicted.", nil},
		{"tenant_rate_limit_buckets", "Current tenant bucket count, without tenant labels.", nil},
	} {
		c.desc[m.name] = prometheus.NewDesc("app_"+m.name, m.help, m.labels, nil)
	}
	return c
}
func (c *processCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range c.desc {
		ch <- d
	}
}
func (c *processCollector) Collect(ch chan<- prometheus.Metric) {
	sources := c.sources.Load()
	emit := func(name string, kind prometheus.ValueType, value float64, labels ...string) {
		ch <- prometheus.MustNewConstMetric(c.desc[name], kind, value, labels...)
	}
	if sources.pool != nil {
		s := sources.pool.Stat()
		for state, value := range map[string]int32{"acquired": s.AcquiredConns(), "idle": s.IdleConns(), "constructing": s.ConstructingConns(), "total": s.TotalConns(), "max": s.MaxConns()} {
			emit("postgres_connections", prometheus.GaugeValue, float64(value), state)
		}
		for name, value := range map[string]float64{
			"postgres_acquires_total": float64(s.AcquireCount()), "postgres_acquire_seconds_total": s.AcquireDuration().Seconds(),
			"postgres_empty_acquires_total": float64(s.EmptyAcquireCount()), "postgres_empty_acquire_wait_seconds_total": s.EmptyAcquireWaitTime().Seconds(),
			"postgres_canceled_acquires_total": float64(s.CanceledAcquireCount()), "postgres_new_connections_total": float64(s.NewConnsCount()),
		} {
			emit(name, prometheus.CounterValue, value)
		}
		emit("postgres_destroyed_connections_total", prometheus.CounterValue, float64(s.MaxLifetimeDestroyCount()), "lifetime")
		emit("postgres_destroyed_connections_total", prometheus.CounterValue, float64(s.MaxIdleDestroyCount()), "idle")
	}
	if sources.policy != nil {
		s := sources.policy.CacheStats()
		emit("permission_cache_lookups_total", prometheus.CounterValue, float64(s.Hits), "hit")
		emit("permission_cache_lookups_total", prometheus.CounterValue, float64(s.Misses), "miss")
		emit("permission_cache_evictions_total", prometheus.CounterValue, float64(s.Evictions))
		emit("permission_cache_entries", prometheus.GaugeValue, float64(s.Entries))
		emit("permission_cache_capacity", prometheus.GaugeValue, float64(s.Capacity))
	}
	enabled := 0.
	if c.enabled {
		enabled = 1
	}
	emit("tenant_rate_limit_enabled", prometheus.GaugeValue, enabled)
	if sources.limits != nil {
		s := sources.limits.Snapshot()
		for result, n := range map[string]uint64{"allowed": s.Allowed, "throttled": s.Throttled, "exempt": s.Exempt, "unavailable": s.Unavailable} {
			emit("tenant_rate_limit_decisions_total", prometheus.CounterValue, float64(n), result)
		}
		emit("tenant_rate_limit_policy_errors_total", prometheus.CounterValue, float64(s.PolicyErrors))
		emit("tenant_rate_limit_capacity_denials_total", prometheus.CounterValue, float64(s.CapacityDenied))
		emit("tenant_rate_limit_evictions_total", prometheus.CounterValue, float64(s.Evicted))
		emit("tenant_rate_limit_buckets", prometheus.GaugeValue, float64(s.Buckets))
	}
}
