// Package telemetry carries optional instrumentation, never security identities.
package telemetry

import (
	"context"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

type tracerKey struct{}

func WithTracer(ctx context.Context, tracer trace.Tracer) context.Context {
	return context.WithValue(ctx, tracerKey{}, tracer)
}

// Start is a no-op outside an instrumented request. Names are source constants;
// do not pass request values, SQL, resource IDs or error messages.
func Start(ctx context.Context, name string) (context.Context, func()) {
	tracer, ok := ctx.Value(tracerKey{}).(trace.Tracer)
	if !ok {
		return ctx, func() {}
	}
	child, span := tracer.Start(ctx, name, trace.WithSpanKind(trace.SpanKindInternal))
	return child, func() { span.End() }
}

// Inject supports future trusted outbound calls without exporting baggage.
func Inject(ctx context.Context, carrier propagation.TextMapCarrier) {
	propagation.TraceContext{}.Inject(ctx, carrier)
}

func Enabled(ctx context.Context) bool { _, ok := ctx.Value(tracerKey{}).(trace.Tracer); return ok }
