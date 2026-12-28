package config

import "testing"

func TestObservabilityDefaultsAndGuards(t *testing.T) {
	for k, v := range map[string]string{"OBSERVABILITY_ENABLED": "false", "OBS_METRICS_ENABLED": "false", "OBS_TRACING_ENABLED": "false", "OBS_METRICS_ALLOW_REMOTE": "false", "OBS_METRICS_ADDR": "127.0.0.1:9091", "OBS_METRICS_TOKEN_FILE": "", "OBS_TRACE_ENDPOINT": "", "OBS_TRACE_SAMPLE_RATIO": "0.05", "OBS_TRACE_TRUSTED_PROXY_CIDRS": ""} {
		t.Setenv(k, v)
	}
	c, e := loadObservability("production")
	if e != nil || c.Enabled || c.MetricsEnabled || c.TracingEnabled {
		t.Fatal("unsafe defaults")
	}
	for _, tc := range []struct{ key, value string }{
		{"OBS_METRICS_ENABLED", "true"}, {"OBS_TRACING_ENABLED", "true"}, {"OBS_TRACE_SAMPLE_RATIO", "NaN"}, {"OBS_TRACE_SAMPLE_RATIO", "1.01"}, {"OBS_TRACE_SAMPLE_RATIO", "-0.1"}, {"OBS_TRACE_TRUSTED_PROXY_CIDRS", "0.0.0.0/0"}, {"OBS_TRACE_TRUSTED_PROXY_CIDRS", "not-an-ip"},
	} {
		t.Run(tc.key+tc.value, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, e := loadObservability("production"); e == nil {
				t.Fatal("invalid config accepted")
			}
		})
	}
	t.Setenv("OBSERVABILITY_ENABLED", "true")
	t.Setenv("OBS_METRICS_ENABLED", "true")
	if _, e := loadObservability("production"); e == nil {
		t.Fatal("missing credential file accepted")
	}
	t.Setenv("OBS_METRICS_TOKEN_FILE", "/private/metrics")
	t.Setenv("OBS_METRICS_ADDR", "0.0.0.0:9091")
	if _, e := loadObservability("production"); e == nil {
		t.Fatal("remote binding accepted implicitly")
	}
	t.Setenv("OBS_METRICS_ALLOW_REMOTE", "true")
	if _, e := loadObservability("production"); e != nil {
		t.Fatal(e)
	}
	t.Setenv("OBS_TRACING_ENABLED", "true")
	for _, endpoint := range []string{"http://collector/v1/traces", "https://user:password@collector/v1/traces", "https://collector/v1/traces?token=private", "https://collector/other", "https://collector/v1/traces#fragment"} {
		t.Setenv("OBS_TRACE_ENDPOINT", endpoint)
		if _, e := loadObservability("production"); e == nil {
			t.Fatal("unsafe endpoint accepted")
		}
	}
	t.Setenv("OBS_TRACE_ENDPOINT", "http://collector/v1/traces")
	t.Setenv("OBS_TRACE_TRUSTED_PROXY_CIDRS", "127.0.0.1/32,::1/128")
	if c, e := loadObservability("development"); e != nil || len(c.TrustedTraceProxies) != 2 {
		t.Fatal("controlled development rejected")
	}
}
