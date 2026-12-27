package config

import (
	"os"
	"testing"
)

func TestTenantRateLimitDefaultsAndValidation(t *testing.T) {
	defaults := map[string]string{"TENANT_RATE_LIMIT_ENABLED": "false", "TENANT_RATE_LIMIT_DEFAULT_RPM": "600", "TENANT_RATE_LIMIT_DEFAULT_BURST": "20", "TENANT_RATE_LIMIT_MAX_BUCKETS": "10000", "TENANT_RATE_LIMIT_IDLE_TTL": "15m", "TENANT_RATE_LIMIT_CLEANUP_INTERVAL": "1m", "TENANT_RATE_LIMIT_METRICS_INTERVAL": "1m"}
	for k, v := range defaults {
		t.Setenv(k, v)
	}
	if err := os.Unsetenv("TENANT_RATE_LIMIT_ENABLED"); err != nil {
		t.Fatal(err)
	}
	c, e := loadTenantRateLimit()
	if e != nil || c.Enabled || c.RequestsPerMinute != 600 || c.Burst != 20 {
		t.Fatal("unsafe defaults")
	}
	for _, tc := range []struct{ key, value string }{
		{"TENANT_RATE_LIMIT_ENABLED", "invalid"}, {"TENANT_RATE_LIMIT_DEFAULT_RPM", "0"}, {"TENANT_RATE_LIMIT_DEFAULT_RPM", "6000001"}, {"TENANT_RATE_LIMIT_DEFAULT_BURST", "100001"}, {"TENANT_RATE_LIMIT_MAX_BUCKETS", "0"}, {"TENANT_RATE_LIMIT_IDLE_TTL", "1s"}, {"TENANT_RATE_LIMIT_CLEANUP_INTERVAL", "16m"}, {"TENANT_RATE_LIMIT_METRICS_INTERVAL", "0s"},
	} {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, e := loadTenantRateLimit(); e == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	t.Setenv("TENANT_RATE_LIMIT_DEFAULT_RPM", "1")
	t.Setenv("TENANT_RATE_LIMIT_DEFAULT_BURST", "1441")
	if _, e := loadTenantRateLimit(); e == nil {
		t.Fatal("unbounded refill horizon")
	}
}
