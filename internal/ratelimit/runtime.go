package ratelimit

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Start owns one cleanup/metrics worker and returns an idempotent shutdown wait.
// Admission remains available while HTTP drains; no map is destroyed on shutdown.
func Start(ctx context.Context, memory *Memory, metrics *Metrics, logger *slog.Logger, cleanupEvery, metricsEvery time.Duration) (func(), error) {
	if memory == nil || metrics == nil || logger == nil || cleanupEvery < time.Second || metricsEvery < time.Second {
		return nil, ErrInvalid
	}
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		cleanup := time.NewTicker(cleanupEvery)
		defer cleanup.Stop()
		report := time.NewTicker(metricsEvery)
		defer report.Stop()
		for {
			select {
			case <-worker.Done():
				return
			case <-cleanup.C:
				memory.Cleanup()
			case <-report.C:
				s := metrics.Snapshot()
				logger.Info("tenant rate limit metrics", "allowed", s.Allowed, "throttled", s.Throttled, "exempt", s.Exempt, "unavailable", s.Unavailable, "policy_errors", s.PolicyErrors, "capacity_denied", s.CapacityDenied, "evicted", s.Evicted, "tracked_buckets", s.Buckets)
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(cancel); <-done }, nil
}
