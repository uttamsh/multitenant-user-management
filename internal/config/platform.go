package config

import (
	"errors"
	"os"
	"strings"
	"time"
)

// PlatformAuth configures internal/test composition only; Load continues to
// refuse PLATFORM_ENABLED=true until the complete platform route bundle is ready.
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
	if len(strings.TrimSpace(c.Secret)) < 32 || strings.Contains(strings.ToUpper(c.Secret), "REPLACE") || c.Secret == tenant.JWTSecret || len(strings.TrimSpace(c.AbuseKey)) < 32 || strings.Contains(strings.ToUpper(c.AbuseKey), "REPLACE") || c.AbuseKey == c.Secret || c.AbuseKey == tenant.JWTSecret || strings.TrimSpace(c.Issuer) == "" || c.Issuer == tenant.JWTIssuer || strings.TrimSpace(c.Audience) == "" || c.Audience == "tenant-api" || c.AccessTTL < time.Second || c.AccessTTL > time.Hour || c.SessionTTL <= c.AccessTTL || c.SessionTTL > 24*time.Hour {
		return PlatformAuth{}, errors.New("invalid or shared platform realm configuration")
	}
	c.AllowedCIDRs = strings.Split(value("PLATFORM_ALLOWED_CIDRS", "127.0.0.0/8,::1/128"), ",")
	for i := range c.AllowedCIDRs {
		c.AllowedCIDRs[i] = strings.TrimSpace(c.AllowedCIDRs[i])
	}
	return c, nil
}
