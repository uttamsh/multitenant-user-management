package main

import (
	"context"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/config"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/invitation"
	"github.com/uttam/multitenant-user-management/internal/invitationdelivery"
	"github.com/uttam/multitenant-user-management/internal/platform/abuse"
	auditapi "github.com/uttam/multitenant-user-management/internal/platform/audit/readapi"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
	platformtenant "github.com/uttam/multitenant-user-management/internal/platform/tenant"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
	"github.com/uttam/multitenant-user-management/internal/server"
	"log/slog"
)

func platformBundle(ctx context.Context, cfg config.Config, pool *pgxpool.Pool, logger *slog.Logger) (server.Registrar, func(), error) {
	opts, err := config.LoadPlatformBundle(cfg)
	if err != nil {
		return nil, nil, err
	}
	if err = database.RequireOnboardingSchema(ctx, pool, cfg.DBTimeout); err != nil {
		return nil, nil, err
	}
	exposure, err := platformauth.ControlledExposure(cfg.AppEnv, opts.Auth.AllowedCIDRs)
	if err != nil {
		return nil, nil, err
	}
	codec, err := platformauth.NewTokens(platformauth.TokenConfig{Secret: opts.Auth.Secret, Issuer: opts.Auth.Issuer, Audience: opts.Auth.Audience, TenantSecret: cfg.JWTSecret, TenantIssuer: cfg.JWTIssuer, TenantAudience: cfg.JWTAudience, AccessTTL: opts.Auth.AccessTTL, SessionTTL: opts.Auth.SessionTTL})
	if err != nil {
		return nil, nil, err
	}
	repo := platformauth.NewRepository(pool)
	authService, err := platformauth.NewService(repo, codec)
	if err != nil {
		return nil, nil, err
	}
	limiter, err := abuse.NewLimiter(pool, opts.Auth.AbuseKey)
	if err != nil {
		return nil, nil, err
	}
	authHandler, err := platformauth.NewHandler(authService, limiter, cfg.AppEnv, opts.Auth.AllowedCIDRs)
	if err != nil {
		return nil, nil, err
	}
	adapter, err := invitationdelivery.NewDevelopmentFiles(cfg.AppEnv, opts.DeliveryDirectory)
	if err != nil {
		return nil, nil, err
	}
	closeAdapter := func() { _ = adapter.Close() }
	invites, err := invitation.NewService(invitation.NewRepository(pool), adapter, invitation.Options{Logger: logger, Environment: cfg.AppEnv, DevelopmentProofs: opts.DevelopmentProofs, InvitationTTL: opts.InvitationTTL, VerificationTTL: opts.VerificationTTL})
	if err != nil {
		closeAdapter()
		return nil, nil, err
	}
	provisioner, err := provisioning.NewPlatformService(pool, invites, opts.InvitationTTL)
	if err != nil {
		closeAdapter()
		return nil, nil, err
	}
	authority := policy.NewPolicy(pool)
	return &server.PlatformBundle{
		Exposure: exposure, Timeout: cfg.DBTimeout, Tokens: codec, Validator: repo, Auth: authHandler,
		Tenants:     platformtenant.NewHandler(platformtenant.NewService(platformtenant.NewRepository(pool), provisioner), invites, authority),
		Invitations: invitation.NewHandler(invites, limiter),
		Audit:       auditapi.NewHandler(auditapi.NewService(auditapi.NewRepository(pool)), authority),
	}, closeAdapter, nil
}
