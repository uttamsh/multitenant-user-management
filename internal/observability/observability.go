// Package observability owns opt-in process telemetry, never authorization.
package observability

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/uttam/multitenant-user-management/internal/config"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/ratelimit"
	"github.com/uttam/multitenant-user-management/internal/rbac"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

type Runtime struct {
	cfg       config.Observability
	logger    *slog.Logger
	registry  *prometheus.Registry
	requests  *prometheus.CounterVec
	duration  *prometheus.HistogramVec
	failures  *prometheus.CounterVec
	inflight  prometheus.Gauge
	tracer    trace.Tracer
	provider  *sdktrace.TracerProvider
	process   *processCollector
	exporter  *lossAwareExporter
	transport *http.Transport
}

// New does not bind a listener. The caller owns startup and bounded shutdown.
func New(ctx context.Context, cfg config.Observability, pool *pgxpool.Pool, policy *rbac.Policy, limits *ratelimit.Metrics, rateEnabled bool, logger *slog.Logger) (*Runtime, error) {
	r := &Runtime{cfg: cfg, logger: logger, tracer: noop.NewTracerProvider().Tracer("multitenant-api")}
	if !cfg.Enabled {
		return r, nil
	}
	if logger == nil {
		return nil, errors.New("observability logger is required")
	}
	if cfg.MetricsEnabled {
		r.registry = prometheus.NewRegistry()
		r.requests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "app_http_requests_total", Help: "Completed application requests by bounded method, route template and status."}, []string{"method", "route", "status"})
		r.duration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "app_http_request_duration_seconds", Help: "Application request latency in seconds.", Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}}, []string{"method", "route"})
		r.failures = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "app_http_errors_total", Help: "Completed 4xx/5xx responses, including auth and rate-limit denials."}, []string{"method", "route", "class"})
		r.inflight = prometheus.NewGauge(prometheus.GaugeOpts{Name: "app_http_inflight_requests", Help: "Application requests currently executing."})
		r.process = newProcessCollector(pool, policy, limits, rateEnabled)
		for _, collector := range []prometheus.Collector{r.requests, r.duration, r.failures, r.inflight, r.process} {
			if err := r.registry.Register(collector); err != nil {
				return nil, errors.New("observability metric registration failed")
			}
		}
	}
	if cfg.TracingEnabled {
		client := &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, MaxIdleConns: 2, MaxConnsPerHost: 2, MaxIdleConnsPerHost: 2, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second}}
		r.transport = client.Transport.(*http.Transport)
		exporter, err := otlptracehttp.New(ctx, otlptracehttp.WithHTTPClient(client), otlptracehttp.WithEndpointURL(cfg.TraceEndpoint), otlptracehttp.WithHeaders(map[string]string{}), otlptracehttp.WithCompression(otlptracehttp.GzipCompression), otlptracehttp.WithTimeout(3*time.Second), otlptracehttp.WithRetry(otlptracehttp.RetryConfig{Enabled: false}))
		if err != nil {
			return nil, errors.New("OTLP trace exporter initialization failed")
		}
		r.exporter = &lossAwareExporter{inner: exporter, logger: logger}
		if r.registry != nil {
			for _, collector := range []prometheus.Collector{
				prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "app_trace_export_failures_total", Help: "Failed OTLP export batches; each is dropped without retry."}, func() float64 { return float64(r.exporter.failures.Load()) }),
				prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "app_trace_failed_export_spans_total", Help: "Spans lost in failed OTLP batches; excludes opaque SDK queue overflow."}, func() float64 { return float64(r.exporter.dropped.Load()) }),
			} {
				if err := r.registry.Register(collector); err != nil {
					_ = exporter.Shutdown(ctx)
					return nil, errors.New("trace metric registration failed")
				}
			}
		}
		r.provider = sdktrace.NewTracerProvider(
			sdktrace.WithResource(resource.NewSchemaless(attribute.String("service.name", "multitenant-api"))),
			sdktrace.WithSampler(sdktrace.TraceIDRatioBased(cfg.TraceSampleRatio)),
			sdktrace.WithSpanLimits(sdktrace.SpanLimits{AttributeValueLengthLimit: 160, AttributeCountLimit: 16, EventCountLimit: 0, LinkCountLimit: 0, AttributePerEventCountLimit: 0, AttributePerLinkCountLimit: 0}),
			sdktrace.WithBatcher(r.exporter, sdktrace.WithMaxQueueSize(2048), sdktrace.WithMaxExportBatchSize(256), sdktrace.WithBatchTimeout(5*time.Second), sdktrace.WithExportTimeout(3*time.Second)),
		)
		r.tracer = r.provider.Tracer("multitenant-api")
	}
	return r, nil
}
func (r *Runtime) Shutdown(ctx context.Context) error {
	if r.transport != nil {
		defer r.transport.CloseIdleConnections()
	}
	if r.provider != nil {
		return r.provider.Shutdown(ctx)
	}
	return nil
}

// BindSources publishes an immutable aggregate-source snapshot. Startup binds it
// before exposing listeners; atomic publication also makes repeated binds safe.
func (r *Runtime) BindSources(pool *pgxpool.Pool, policy *rbac.Policy, limits *ratelimit.Metrics) {
	if r.process != nil {
		r.process.sources.Store(&processSources{pool, policy, limits})
	}
}
func (r *Runtime) QueryTracer() pgx.QueryTracer {
	if r.cfg.Enabled && r.cfg.TracingEnabled {
		return database.SafeQueryTracer{}
	}
	return nil
}
