package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/felixge/httpsnoop"
	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/middleware"
	"github.com/uttam/multitenant-user-management/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

type requestState struct {
	route   string
	handled bool
}
type requestStateKey struct{}

// Register binds the matched template, never a path value, to the outer HTTP
// wrapper. It must precede application registration. Redirects have no template.
func (r *Runtime) Register(router *gin.Engine) {
	if !r.cfg.Enabled {
		return
	}
	router.Use(func(c *gin.Context) {
		if state, ok := c.Request.Context().Value(requestStateKey{}).(*requestState); ok {
			state.route = middleware.Route(c)
			state.handled = true
		}
		c.Next()
	})
}

// Wrap instruments every request, including Gin's automatic redirects. httpsnoop
// preserves the underlying ResponseWriter's optional interfaces (stream/hijack).
// Remote trace parents require an explicitly trusted direct peer; baggage,
// tracestate, forwarded IPs and incoming request IDs are never accepted.
func (r *Runtime) Wrap(next http.Handler) http.Handler {
	if !r.cfg.Enabled {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		requestID := ""
		var random [16]byte
		if _, err := rand.Read(random[:]); err == nil {
			requestID = hex.EncodeToString(random[:])
			w.Header().Set("X-Request-ID", requestID)
		}
		method := middleware.SafeMethod(q.Method)
		state := &requestState{route: "unmatched"}
		parent, accepted := r.remoteParent(q)
		options := []trace.SpanStartOption{trace.WithSpanKind(trace.SpanKindServer)}
		if !accepted {
			options = append(options, trace.WithNewRoot())
		}
		ctx, span := r.tracer.Start(parent, method+" unmatched", options...)
		ctx = telemetry.WithTracer(ctx, r.tracer)
		correlation := middleware.Correlation{RequestID: requestID}
		if sc := span.SpanContext(); sc.IsValid() {
			correlation.TraceID = sc.TraceID().String()
			correlation.SpanID = sc.SpanID().String()
			correlation.TraceSampled = sc.IsSampled()
		}
		ctx = middleware.WithCorrelation(context.WithValue(ctx, requestStateKey{}, state), correlation)
		q = q.WithContext(ctx)
		start := time.Now()
		status := 500
		if r.inflight != nil {
			r.inflight.Inc()
		}
		defer func() {
			r.observe(method, state.route, status, time.Since(start))
			span.SetName(method + " " + state.route)
			span.SetAttributes(attribute.String("http.request.method", method), attribute.String("http.route", state.route), attribute.Int("http.response.status_code", status))
			if requestID != "" {
				span.SetAttributes(attribute.String("request.id", requestID))
			}
			if status >= 500 {
				span.SetStatus(codes.Error, "HTTP server error")
			}
			span.End()
		}()
		result := httpsnoop.CaptureMetrics(next, w, q)
		status = result.Code
		// Gin's automatic redirects bypass its logging/recovery middleware. Cover
		// that case once here; ordinary routes keep the existing request logger.
		if !state.handled {
			attrs := []slog.Attr{slog.String("method", method), slog.String("path", state.route), slog.Int("status", status), slog.Duration("duration", result.Duration)}
			attrs = append(attrs, middleware.LogCorrelation(ctx)...)
			r.logger.LogAttrs(ctx, slog.LevelInfo, "http request", attrs...)
		}
	})
}
func (r *Runtime) observe(method, route string, status int, elapsed time.Duration) {
	if r.requests == nil {
		return
	}
	r.inflight.Dec()
	statusLabel := "other"
	if status >= 100 && status <= 599 {
		statusLabel = strconv.Itoa(status)
	}
	r.requests.WithLabelValues(method, route, statusLabel).Inc()
	r.duration.WithLabelValues(method, route).Observe(elapsed.Seconds())
	if status >= 400 && status <= 599 {
		class := "client"
		if status >= 500 {
			class = "server"
		}
		r.failures.WithLabelValues(method, route, class).Inc()
	}
}

// Trust the socket peer only. The proxy must strip/recreate external traceparent.
// Local sampling ignores incoming sampled flags; never extract baggage/tracestate.
func (r *Runtime) remoteParent(q *http.Request) (context.Context, bool) {
	host, _, err := net.SplitHostPort(q.RemoteAddr)
	if err != nil {
		return q.Context(), false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return q.Context(), false
	}
	addr = addr.Unmap()
	trusted := false
	for _, prefix := range r.cfg.TrustedTraceProxies {
		if prefix.Contains(addr) {
			trusted = true
			break
		}
	}
	values := q.Header.Values("traceparent")
	if !trusted || len(values) != 1 || len(values[0]) != 55 {
		return q.Context(), false
	}
	extracted := propagation.TraceContext{}.Extract(context.Background(), propagation.MapCarrier{"traceparent": values[0]})
	sc := trace.SpanContextFromContext(extracted)
	if !sc.IsValid() || !sc.IsRemote() {
		return q.Context(), false
	}
	return trace.ContextWithRemoteSpanContext(q.Context(), sc.WithTraceState(trace.TraceState{})), true
}
