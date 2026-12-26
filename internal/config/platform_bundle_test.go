package config

import (
	"strings"
	"testing"
	"time"
)

func TestPlatformBundleGates(t *testing.T) {
	t.Chdir(t.TempDir())
	cleanEnvironment(t)
	t.Setenv("DATABASE_URL", "postgres://unused/unused")
	t.Setenv("HTTP_ADDR", "127.0.0.1:8080")
	for _, tc := range []struct {
		name, env, platform, onboarding string
		want, fail                      bool
	}{
		{"default off", "development", "false", "false", false, false}, {"only platform", "development", "true", "false", false, true}, {"only onboarding", "development", "false", "true", false, true}, {"production refuses", "production", "true", "true", false, true}, {"staging refuses", "staging", "true", "true", false, true}, {"development opt-in", "development", "true", "true", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("APP_ENV", tc.env)
			t.Setenv("PLATFORM_ENABLED", tc.platform)
			t.Setenv("ONBOARDING_ENABLED", tc.onboarding)
			c, err := Load()
			if (err != nil) != tc.fail || (!tc.fail && c.PlatformEnabled != tc.want) {
				t.Fatal("unsafe platform exposure gate")
			}
		})
	}
	tenant := Config{AppEnv: "test", PlatformEnabled: true, JWTSecret: strings.Repeat("t", 48), JWTIssuer: "tenant", JWTAudience: "tenant-custom"}
	t.Setenv("PLATFORM_JWT_SECRET", strings.Repeat("p", 48))
	t.Setenv("PLATFORM_ABUSE_KEY", strings.Repeat("a", 48))
	t.Setenv("PLATFORM_JWT_ISSUER", "platform")
	t.Setenv("PLATFORM_JWT_AUDIENCE", "platform-control-api")
	t.Setenv("ONBOARDING_DELIVERY_DIRECTORY", t.TempDir())
	t.Setenv("ONBOARDING_DEVELOPMENT_PROOFS", "false")
	if _, err := LoadPlatformBundle(tenant); err == nil {
		t.Fatal("implicit recipient proof enabled")
	}
	t.Setenv("ONBOARDING_DEVELOPMENT_PROOFS", "true")
	c, err := LoadPlatformBundle(tenant)
	if err != nil || c.InvitationTTL != 24*time.Hour || c.VerificationTTL != 15*time.Minute {
		t.Fatal("controlled defaults unavailable")
	}
	for key, value := range map[string]string{"INVITATION_TTL": "0s", "INVITATION_VERIFICATION_TTL": "16m", "PLATFORM_JWT_AUDIENCE": tenant.JWTAudience, "PLATFORM_JWT_SECRET": tenant.JWTSecret} {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, value)
			if _, err := LoadPlatformBundle(tenant); err == nil {
				t.Fatal("unsafe bundle configuration accepted")
			}
		})
	}
}
