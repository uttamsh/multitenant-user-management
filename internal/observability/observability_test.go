package observability

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/uttam/multitenant-user-management/internal/config"
	"github.com/uttam/multitenant-user-management/internal/server"
	"github.com/uttam/multitenant-user-management/internal/telemetry"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func runtimeForTest(t *testing.T) (*Runtime, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	r, e := New(context.Background(), config.Observability{Enabled: true, MetricsEnabled: true}, nil, nil, nil, false, slog.New(slog.NewJSONHandler(&logs, nil)))
	if e != nil {
		t.Fatal(e)
	}
	return r, &logs
}
func tracedRuntime(t *testing.T, ratio float64) (*Runtime, *tracetest.InMemoryExporter) {
	t.Helper()
	r, _ := runtimeForTest(t)
	exporter := tracetest.NewInMemoryExporter()
	r.provider = sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.TraceIDRatioBased(ratio)), sdktrace.WithSyncer(exporter))
	r.tracer = r.provider.Tracer("test")
	r.cfg.TracingEnabled = true
	t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
	return r, exporter
}
func gather(t *testing.T, r *Runtime) string {
	t.Helper()
	w := httptest.NewRecorder()
	secret := strings.Repeat("scrape-only-", 4)
	handler := r.metricsHandler(sha256.Sum256([]byte(secret)))
	q := httptest.NewRequest("GET", "/metrics", nil)
	q.Header.Set("Authorization", "Bearer "+secret)
	handler.ServeHTTP(w, q)
	if w.Code != 200 {
		t.Fatal("scrape failed", w.Code)
	}
	return w.Body.String()
}

func TestMetricsAuthenticationAndDisabled(t *testing.T) {
	disabled, e := New(context.Background(), config.Observability{}, nil, nil, nil, false, nil)
	if e != nil {
		t.Fatal(e)
	}
	done, stop, e := disabled.StartMetrics()
	if e != nil || done != nil {
		t.Fatal("disabled listener exposed")
	}
	_ = stop(context.Background())
	next := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { w.WriteHeader(204) })
	if disabled.Wrap(next) == nil {
		t.Fatal("disabled wrapper")
	}
	r, _ := runtimeForTest(t)
	secret := strings.Repeat("scrape-only-", 4)
	handler := r.metricsHandler(sha256.Sum256([]byte(secret)))
	for _, tc := range []struct {
		method, path, credential string
		duplicate                bool
		want                     int
	}{
		{"GET", "/metrics", "", false, 401}, {"GET", "/metrics", "Bearer invalid-jwt", false, 401}, {"GET", "/metrics", "Bearer " + secret, true, 401}, {"GET", "/metrics", "Bearer " + secret, false, 200}, {"POST", "/metrics", "Bearer " + secret, false, 405}, {"GET", "/metrics?token=private", "Bearer " + secret, false, 400}, {"GET", "/other", "", false, 404},
	} {
		w := httptest.NewRecorder()
		q := httptest.NewRequest(tc.method, tc.path, nil)
		if tc.credential != "" {
			q.Header.Add("Authorization", tc.credential)
		}
		if tc.duplicate {
			q.Header.Add("Authorization", tc.credential)
		}
		handler.ServeHTTP(w, q)
		if w.Code != tc.want {
			t.Fatalf("metrics status=%d want=%d", w.Code, tc.want)
		}
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("credential leak")
		}
	}
	path := filepath.Join(t.TempDir(), "scrape")
	if e := os.WriteFile(path, []byte(secret), 0600); e != nil {
		t.Fatal(e)
	}
	r.cfg.MetricsAddr = "127.0.0.1:0"
	r.cfg.MetricsTokenFile = path
	if _, _, e := r.StartMetrics(secret); e == nil {
		t.Fatal("signing secret reuse accepted")
	}
	done, stop, e = r.StartMetrics()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if stop(ctx) != nil || stop(ctx) != nil {
		t.Fatal("shutdown failed")
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("listener leaked")
	}
}
func TestCredentialFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scrape")
	secret := strings.Repeat("safe-", 10)
	for _, value := range []string{"short", strings.Repeat("x", 257), strings.Repeat("x", 1025), "REPLACE" + secret, secret + "\x00"} {
		if e := os.WriteFile(path, []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
		if _, e := readScrapeToken(path); e == nil {
			t.Fatal("invalid credential accepted")
		}
	}
	if e := os.WriteFile(path, []byte(secret), 0600); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(dir, "link")
	if e := os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e := readScrapeToken(link); e == nil {
		t.Fatal("symlink accepted")
	}
	if e := os.Chmod(path, 0666); e != nil {
		t.Fatal(e)
	}
	if _, e := readScrapeToken(path); e == nil {
		t.Fatal("mutable credential accepted")
	}
	if _, e := readScrapeToken(dir); e == nil {
		t.Fatal("directory accepted")
	}
}
func TestHTTPMetricsPrivacyCorrelationAndRecovery(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r, logs := runtimeForTest(t)
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	router := server.NewRouter(nil, time.Second, logger, r)
	router.GET("/objects/:id", func(c *gin.Context) { c.Status(204) })
	router.GET("/fail", func(c *gin.Context) { panic("private-password-never-export") })
	handler := r.Wrap(router)
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		q := httptest.NewRequest("GET", fmt.Sprintf("/objects/private-user-%d?token=private-query", i), nil)
		q.Header.Set("Authorization", "Bearer private-bearer")
		q.Header.Set("X-Request-ID", "private-client-id")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, q)
		id := w.Header().Get("X-Request-ID")
		if len(id) != 32 || seen[id] || w.Code != 204 {
			t.Fatal("request ID or response failure")
		}
		seen[id] = true
	}
	for _, path := range []string{"/fail", "/unknown-personal-email@example.test", "/objects/x/"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	}
	metrics := gather(t, r)
	for _, private := range []string{"private-user-", "private-query", "private-bearer", "private-client-id", "personal-email", "private-password"} {
		if strings.Contains(metrics, private) || strings.Contains(logs.String(), private) {
			t.Fatal("sensitive data escaped")
		}
	}
	if !strings.Contains(metrics, `app_http_requests_total{method="GET",route="/objects/:id",status="204"} 100`) || !strings.Contains(metrics, `status="301"`) || !strings.Contains(metrics, `app_http_inflight_requests 0`) {
		t.Fatal("request accounting incomplete")
	}
	families, e := r.registry.Gather()
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range families {
		if f.GetName() == "app_http_requests_total" && len(f.Metric) > 4 {
			t.Fatal("unbounded routes")
		}
	}
	var log map[string]any
	line := strings.Split(logs.String(), "\n")[0]
	if json.Unmarshal([]byte(line), &log) != nil || log["request_id"] == nil {
		t.Fatal("correlation absent from structured request log")
	}
}
func TestInFlightAndConcurrentSnapshots(t *testing.T) {
	r, _ := runtimeForTest(t)
	entered, release := make(chan struct{}), make(chan struct{})
	handler := r.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { close(entered); <-release }))
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/private", nil))
	}()
	<-entered
	if !strings.Contains(gather(t, r), "app_http_inflight_requests 1") {
		t.Fatal("inflight not counted")
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.BindSources(nil, nil, nil); _, _ = r.registry.Gather() }()
	}
	wg.Wait()
	close(release)
	<-done
	if !strings.Contains(gather(t, r), "app_http_inflight_requests 0") {
		t.Fatal("inflight leaked")
	}
}
func TestTracePropagationSamplingAndChildren(t *testing.T) {
	const parent = "00-11111111111111111111111111111111-2222222222222222-01"
	for _, tc := range []struct {
		name, peer string
		trusted    bool
		ratio      float64
		want       int
	}{
		{"untrusted", "203.0.113.9:1234", true, 1, 2}, {"trusted", "127.0.0.1:1234", true, 1, 2}, {"default-root", "127.0.0.1:1234", false, 1, 2}, {"cannot-force-sample", "127.0.0.1:1234", true, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, exporter := tracedRuntime(t, tc.ratio)
			if tc.trusted {
				r.cfg.TrustedTraceProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
			}
			var injected propagation.MapCarrier
			handler := r.Wrap(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				child, end := telemetry.Start(q.Context(), "service.operation")
				defer end()
				injected = propagation.MapCarrier{}
				telemetry.Inject(child, injected)
				w.WriteHeader(204)
			}))
			q := httptest.NewRequest("GET", "/sensitive?token=private", nil)
			q.RemoteAddr = tc.peer
			q.Header.Set("traceparent", parent)
			q.Header.Set("tracestate", "private=credential")
			q.Header.Set("baggage", "email=private@example.test")
			q.Header.Set("X-Forwarded-For", "127.0.0.1")
			handler.ServeHTTP(httptest.NewRecorder(), q)
			spans := exporter.GetSpans()
			if len(spans) != tc.want {
				t.Fatalf("spans=%d", len(spans))
			}
			if tc.want > 0 {
				root := spans[len(spans)-1]
				accepted := tc.trusted && strings.HasPrefix(tc.peer, "127.")
				if root.Parent.IsValid() != accepted {
					t.Fatal("wrong trust boundary")
				}
				if accepted && root.SpanContext.TraceID().String() != "11111111111111111111111111111111" {
					t.Fatal("trace ID not propagated")
				}
				if spans[0].Parent.SpanID() != root.SpanContext.SpanID() {
					t.Fatal("service not a child")
				}
				for _, s := range spans {
					if s.SpanContext.TraceState().Len() != 0 || strings.Contains(fmt.Sprint(s.Attributes), "private") {
						t.Fatal("private trace attributes")
					}
				}
			}
			if injected.Get("traceparent") == "" || injected.Get("baggage") != "" || injected.Get("tracestate") != "" {
				t.Fatal("unsafe outbound propagation")
			}
		})
	}
}
func TestExporterOutageIsBoundedAndSanitized(t *testing.T) {
	var logs bytes.Buffer
	var calls atomic.Int64
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		calls.Add(1)
		if q.Header.Get("Authorization") != "" {
			t.Error("ambient exporter credentials escaped")
		}
		w.WriteHeader(503)
		_, _ = io.WriteString(w, "private-backend-detail")
	}))
	defer collector.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "Authorization=private-header")
	r, e := New(context.Background(), config.Observability{Enabled: true, MetricsEnabled: true, TracingEnabled: true, TraceSampleRatio: 1, TraceEndpoint: collector.URL + "/v1/traces"}, nil, nil, nil, false, slog.New(slog.NewJSONHandler(&logs, nil)))
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		r.Wrap(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { w.WriteHeader(204) })).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/private-path", nil))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if e := r.provider.ForceFlush(ctx); e != nil {
			t.Fatal(e)
		}
		cancel()
	}
	if calls.Load() != 2 || r.exporter.failures.Load() != 2 || r.exporter.dropped.Load() != 2 {
		t.Fatal("export losses not accounted")
	}
	if strings.Contains(logs.String(), "private") || strings.Contains(logs.String(), collector.URL) || strings.Count(logs.String(), "trace batch dropped") != 1 {
		t.Fatal("export failure logging unsafe/unbounded")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r.Shutdown(ctx) != nil || r.Shutdown(ctx) != nil {
		t.Fatal("shutdown failed")
	}
}

type blockedCollector struct {
	entered chan struct{}
	release <-chan struct{}
}

func (c blockedCollector) Describe(out chan<- *prometheus.Desc) {
	out <- prometheus.NewDesc("test_bounded_scrape", "Test-only blocked collection.", nil, nil)
}
func (c blockedCollector) Collect(out chan<- prometheus.Metric) {
	c.entered <- struct{}{}
	<-c.release
	out <- prometheus.MustNewConstMetric(prometheus.NewDesc("test_bounded_scrape", "Test-only blocked collection.", nil, nil), prometheus.GaugeValue, 1)
}
func TestMetricsScrapeConcurrencyIsBounded(t *testing.T) {
	r, _ := runtimeForTest(t)
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	if e := r.registry.Register(blockedCollector{entered, release}); e != nil {
		t.Fatal(e)
	}
	secret := strings.Repeat("scrape-only-", 4)
	handler := r.metricsHandler(sha256.Sum256([]byte(secret)))
	request := func() int {
		w := httptest.NewRecorder()
		q := httptest.NewRequest("GET", "/metrics", nil)
		q.Header.Set("Authorization", "Bearer "+secret)
		handler.ServeHTTP(w, q)
		return w.Code
	}
	done := make(chan int, 2)
	for i := 0; i < 2; i++ {
		go func() { done <- request() }()
	}
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(4 * time.Second):
			t.Fatal("scrape did not start")
		}
	}
	if status := request(); status != 503 {
		t.Fatal("scrape admission exceeded its limit", status)
	}
	unblock()
	for i := 0; i < 2; i++ {
		if status := <-done; status != 200 {
			t.Fatal("inflight scrape failed", status)
		}
	}
}
