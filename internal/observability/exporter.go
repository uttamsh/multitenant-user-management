package observability

import (
	"context"
	"errors"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"log/slog"
	"sync/atomic"
	"time"
)

// lossAwareExporter is intentionally best effort: a failed batch is accounted
// as lost and consumed, rather than retried or sent to OTel's global error logger
// (which may serialize sensitive transport errors). No global handler is changed.
type lossAwareExporter struct {
	inner                          sdktrace.SpanExporter
	logger                         *slog.Logger
	failures, dropped, lastWarning atomic.Uint64
}

func (e *lossAwareExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	if err := e.inner.ExportSpans(ctx, spans); err != nil {
		e.failures.Add(1)
		e.dropped.Add(uint64(len(spans)))
		now := uint64(time.Now().Unix())
		old := e.lastWarning.Load()
		if (old == 0 || now-old >= 60) && e.lastWarning.CompareAndSwap(old, now) {
			e.logger.Warn("trace batch dropped after export failure", "component", "observability")
		}
	}
	return nil
}
func (e *lossAwareExporter) Shutdown(ctx context.Context) error {
	if err := e.inner.Shutdown(ctx); err != nil {
		return errors.New("trace exporter shutdown incomplete")
	}
	return nil
}
