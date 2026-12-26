package config

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// PlatformAuth configures the separate controlled-development identity realm.
type PlatformAuth struct {
	Secret, Issuer, Audience, AbuseKey string
	AccessTTL, SessionTTL              time.Duration
	AllowedCIDRs                       []string
}

func LoadPlatformAuth(tenant Config) (PlatformAuth, error) {
	if tenant.AppEnv != "development" && tenant.AppEnv != "test" {
		return PlatformAuth{}, errors.New("platform authentication is restricted to controlled development/test")
	}
	c := PlatformAuth{Secret: os.Getenv("PLATFORM_JWT_SECRET"), Issuer: value("PLATFORM_JWT_ISSUER", "multitenant-platform"), Audience: value("PLATFORM_JWT_AUDIENCE", "platform-control-api"), AbuseKey: os.Getenv("PLATFORM_ABUSE_KEY")}
	var err error
	c.AccessTTL, err = duration("PLATFORM_ACCESS_TOKEN_TTL", "15m")
	if err != nil {
		return PlatformAuth{}, err
	}
	c.SessionTTL, err = duration("PLATFORM_SESSION_TTL", "24h")
	if err != nil {
		return PlatformAuth{}, err
	}
	tenantAudience := tenant.JWTAudience
	if tenantAudience == "" {
		tenantAudience = "tenant-api"
	}
	if len(strings.TrimSpace(c.Secret)) < 32 || strings.Contains(strings.ToUpper(c.Secret), "REPLACE") || c.Secret == tenant.JWTSecret || len(strings.TrimSpace(c.AbuseKey)) < 32 || strings.Contains(strings.ToUpper(c.AbuseKey), "REPLACE") || c.AbuseKey == c.Secret || c.AbuseKey == tenant.JWTSecret || strings.TrimSpace(c.Issuer) == "" || c.Issuer == tenant.JWTIssuer || strings.TrimSpace(c.Audience) == "" || c.Audience == tenantAudience || c.AccessTTL < time.Second || c.AccessTTL > time.Hour || c.SessionTTL <= c.AccessTTL || c.SessionTTL > 24*time.Hour {
		return PlatformAuth{}, errors.New("invalid or shared platform realm configuration")
	}
	c.AllowedCIDRs = strings.Split(value("PLATFORM_ALLOWED_CIDRS", "127.0.0.0/8,::1/128"), ",")
	for i := range c.AllowedCIDRs {
		c.AllowedCIDRs[i] = strings.TrimSpace(c.AllowedCIDRs[i])
	}
	return c, nil
}

// PlatformBundle cannot configure production recipient assurance. A production
// provider, MFA/recovery and release validation remain separate prerequisites.
type PlatformBundle struct {
	Auth                           PlatformAuth
	DevelopmentProofs              bool
	DeliveryDirectory              string
	InvitationTTL, VerificationTTL time.Duration
}

func LoadPlatformBundle(tenant Config) (PlatformBundle, error) {
	if !tenant.PlatformEnabled {
		return PlatformBundle{}, errors.New("platform bundle is disabled")
	}
	auth, err := LoadPlatformAuth(tenant)
	if err != nil {
		return PlatformBundle{}, err
	}
	dev, err := strconv.ParseBool(value("ONBOARDING_DEVELOPMENT_PROOFS", "false"))
	if err != nil || !dev {
		return PlatformBundle{}, errors.New("only explicitly enabled controlled development proofs are implemented; production verification is unavailable")
	}
	c := PlatformBundle{Auth: auth, DevelopmentProofs: dev, DeliveryDirectory: os.Getenv("ONBOARDING_DELIVERY_DIRECTORY")}
	if !filepath.IsAbs(c.DeliveryDirectory) {
		return PlatformBundle{}, errors.New("private onboarding delivery directory must be an explicit absolute path")
	}
	if c.InvitationTTL, err = duration("INVITATION_TTL", "24h"); err != nil {
		return PlatformBundle{}, err
	}
	if c.VerificationTTL, err = duration("INVITATION_VERIFICATION_TTL", "15m"); err != nil {
		return PlatformBundle{}, err
	}
	if c.InvitationTTL < time.Minute || c.InvitationTTL > 7*24*time.Hour || c.VerificationTTL < time.Minute || c.VerificationTTL > 15*time.Minute {
		return PlatformBundle{}, errors.New("invalid invitation/challenge lifetime")
	}
	return c, nil
}
