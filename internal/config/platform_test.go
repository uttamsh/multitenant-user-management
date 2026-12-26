package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestPlatformConfigurationBoundaries(t *testing.T) {
	t.Setenv("PLATFORM_JWT_SECRET", strings.Repeat("p", 48))
	t.Setenv("PLATFORM_ABUSE_KEY", strings.Repeat("a", 48))
	t.Setenv("PLATFORM_JWT_ISSUER", "platform-test")
	t.Setenv("PLATFORM_JWT_AUDIENCE", "platform-control-api")
	t.Setenv("PLATFORM_ACCESS_TOKEN_TTL", "15m")
	t.Setenv("PLATFORM_SESSION_TTL", "24h")
	tenant := Config{AppEnv: "test", JWTSecret: strings.Repeat("t", 48), JWTIssuer: "tenant-test"}
	c, err := LoadPlatformAuth(tenant)
	if err != nil || c.AccessTTL != 15*time.Minute || c.SessionTTL != 24*time.Hour {
		t.Fatal("development defaults invalid")
	}
	for _, env := range []string{"staging", "production"} {
		bad := tenant
		bad.AppEnv = env
		if _, err := LoadPlatformAuth(bad); err == nil {
			t.Fatal("production platform auth enabled")
		}
	}
	for key, value := range map[string]string{"PLATFORM_JWT_SECRET": tenant.JWTSecret, "PLATFORM_JWT_ISSUER": tenant.JWTIssuer, "PLATFORM_ABUSE_KEY": c.Secret, "PLATFORM_ACCESS_TOKEN_TTL": "2h", "PLATFORM_SESSION_TTL": "25h"} {
		old := os.Getenv(key)
		t.Setenv(key, value)
		if _, err := LoadPlatformAuth(tenant); err == nil {
			t.Fatal("unsafe realm configuration accepted")
		}
		t.Setenv(key, old)
	}
	tenant.JWTAudience = c.Audience
	if _, err := LoadPlatformAuth(tenant); err == nil {
		t.Fatal("platform audience matches configured tenant audience")
	}
	t.Setenv("PLATFORM_ENABLED", "true")
	if _, err := Load(); err == nil {
		t.Fatal("incomplete platform route bundle enabled")
	}
}
