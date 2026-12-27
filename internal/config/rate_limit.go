package config

import (
	"errors"
	"strconv"
	"time"
)

type TenantRateLimit struct {
	Enabled                                   bool
	RequestsPerMinute                         int64
	Burst, MaxBuckets                         int
	IdleTTL, CleanupInterval, MetricsInterval time.Duration
}

func loadTenantRateLimit() (TenantRateLimit, error) {
	var c TenantRateLimit
	var err error
	if c.Enabled, err = strconv.ParseBool(value("TENANT_RATE_LIMIT_ENABLED", "false")); err != nil {
		return c, errors.New("TENANT_RATE_LIMIT_ENABLED must be a boolean")
	}
	rpm, err := strconv.ParseInt(value("TENANT_RATE_LIMIT_DEFAULT_RPM", "600"), 10, 64)
	if err != nil || rpm < 1 || rpm > 6000000 {
		return c, errors.New("TENANT_RATE_LIMIT_DEFAULT_RPM must be between 1 and 6000000")
	}
	c.RequestsPerMinute = rpm
	burst, err := strconv.ParseInt(value("TENANT_RATE_LIMIT_DEFAULT_BURST", "20"), 10, 64)
	if err != nil || burst < 1 || burst > 100000 || burst*60 > rpm*86400 {
		return c, errors.New("invalid tenant burst or refill horizon (maximum 24 hours)")
	}
	c.Burst = int(burst)
	max, err := strconv.ParseInt(value("TENANT_RATE_LIMIT_MAX_BUCKETS", "10000"), 10, 64)
	if err != nil || max < 1 || max > 100000 {
		return c, errors.New("TENANT_RATE_LIMIT_MAX_BUCKETS must be between 1 and 100000")
	}
	c.MaxBuckets = int(max)
	if c.IdleTTL, err = duration("TENANT_RATE_LIMIT_IDLE_TTL", "15m"); err != nil {
		return c, err
	}
	if c.CleanupInterval, err = duration("TENANT_RATE_LIMIT_CLEANUP_INTERVAL", "1m"); err != nil {
		return c, err
	}
	if c.MetricsInterval, err = duration("TENANT_RATE_LIMIT_METRICS_INTERVAL", "1m"); err != nil {
		return c, err
	}
	if c.IdleTTL < time.Minute || c.IdleTTL > 24*time.Hour || c.CleanupInterval < time.Second || c.CleanupInterval > c.IdleTTL || c.MetricsInterval < time.Second || c.MetricsInterval > 24*time.Hour {
		return c, errors.New("invalid tenant rate-limit cleanup/metrics timing")
	}
	return c, nil
}
