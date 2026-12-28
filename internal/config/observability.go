package config

import (
	"errors"
	"math"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// Observability is opt-in. Credentials are loaded from a private file at startup,
// never from a URL, HTTP tenant identity, image layer or metric label.
type Observability struct {
	Enabled, MetricsEnabled, TracingEnabled bool
	MetricsAddr, MetricsTokenFile           string
	AllowRemoteMetrics                      bool
	TraceEndpoint                           string
	TraceSampleRatio                        float64
	TrustedTraceProxies                     []netip.Prefix
}

func loadObservability(appEnv string) (Observability, error) {
	c := Observability{MetricsAddr: value("OBS_METRICS_ADDR", "127.0.0.1:9091"), MetricsTokenFile: value("OBS_METRICS_TOKEN_FILE", ""), TraceEndpoint: value("OBS_TRACE_ENDPOINT", "")}
	for _, item := range []struct {
		key string
		dst *bool
	}{
		{"OBSERVABILITY_ENABLED", &c.Enabled}, {"OBS_METRICS_ENABLED", &c.MetricsEnabled}, {"OBS_TRACING_ENABLED", &c.TracingEnabled}, {"OBS_METRICS_ALLOW_REMOTE", &c.AllowRemoteMetrics},
	} {
		v, err := strconv.ParseBool(value(item.key, "false"))
		if err != nil {
			return c, errors.New("invalid observability boolean configuration")
		}
		*item.dst = v
	}
	var err error
	c.TraceSampleRatio, err = strconv.ParseFloat(value("OBS_TRACE_SAMPLE_RATIO", "0.05"), 64)
	if err != nil || math.IsNaN(c.TraceSampleRatio) || math.IsInf(c.TraceSampleRatio, 0) || c.TraceSampleRatio < 0 || c.TraceSampleRatio > 1 {
		return c, errors.New("OBS_TRACE_SAMPLE_RATIO must be between zero and one")
	}
	raw := value("OBS_TRACE_TRUSTED_PROXY_CIDRS", "")
	if raw != "" {
		values := strings.Split(raw, ",")
		if len(values) > 16 {
			return c, errors.New("at most 16 trusted trace proxy CIDRs are permitted")
		}
		for _, value := range values {
			prefix, e := netip.ParsePrefix(strings.TrimSpace(value))
			if e != nil || prefix.Bits() == 0 {
				return c, errors.New("trusted trace proxies require explicit non-universal CIDRs")
			}
			c.TrustedTraceProxies = append(c.TrustedTraceProxies, prefix.Masked())
		}
	}
	if !c.Enabled {
		if c.MetricsEnabled || c.TracingEnabled {
			return c, errors.New("observability subfeatures require OBSERVABILITY_ENABLED=true")
		}
		return c, nil
	}
	if c.MetricsEnabled {
		host, port, err := net.SplitHostPort(c.MetricsAddr)
		n, e := strconv.Atoi(port)
		if err != nil || e != nil || n < 1 || n > 65535 {
			return c, errors.New("invalid observability metrics bind address")
		}
		ip := net.ParseIP(host)
		if !c.AllowRemoteMetrics && (ip == nil || !ip.IsLoopback()) {
			return c, errors.New("non-loopback metrics binding requires OBS_METRICS_ALLOW_REMOTE=true and private networking")
		}
		if strings.TrimSpace(c.MetricsTokenFile) == "" {
			return c, errors.New("OBS_METRICS_TOKEN_FILE is required for metrics")
		}
	}
	if c.TracingEnabled {
		u, err := url.Parse(c.TraceEndpoint)
		if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/v1/traces" || (u.Scheme != "https" && u.Scheme != "http") {
			return c, errors.New("OBS_TRACE_ENDPOINT must be an HTTP(S) OTLP /v1/traces URL without credentials, query or fragment")
		}
		if u.Scheme != "https" && appEnv != "development" && appEnv != "test" {
			return c, errors.New("plaintext OTLP is restricted to controlled development/test")
		}
	}
	return c, nil
}
