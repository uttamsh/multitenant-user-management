package main

import (
	"context"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/config"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/ratelimit"
	"github.com/uttam/multitenant-user-management/internal/server"
	"log/slog"
)

func tenantRateLimiter(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, logger *slog.Logger) (server.Registrar, func(), error) {
	if err := database.RequireTenantRateLimitSchema(ctx, pool, cfg.DBTimeout); err != nil {
		return nil, nil, err
	}
	c := cfg.RateLimit
	source, err := ratelimit.NewRepository(pool, ratelimit.Policy{Enabled: true, RequestsPerMinute: c.RequestsPerMinute, Burst: c.Burst})
	if err != nil {
		return nil, nil, err
	}
	metrics := &ratelimit.Metrics{}
	backend, err := ratelimit.NewMemory(c.MaxBuckets, c.IdleTTL, metrics)
	if err != nil {
		return nil, nil, err
	}
	service, err := ratelimit.NewService(source, backend, metrics)
	if err != nil {
		return nil, nil, err
	}
	middleware, err := ratelimit.NewMiddleware(service, logger)
	if err != nil {
		return nil, nil, err
	}
	stop, err := ratelimit.Start(ctx, backend, metrics, logger, c.CleanupInterval, c.MetricsInterval)
	if err != nil {
		return nil, nil, err
	}
	return middleware, stop, nil
}
