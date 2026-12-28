package database

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/telemetry"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestQueryTracingNeverExportsSQLArgumentsOrErrors(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	defer provider.Shutdown(context.Background())
	ctx := telemetry.WithTracer(context.Background(), provider.Tracer("test"))
	ctx, root := provider.Tracer("test").Start(ctx, "service.test")
	tracer := SafeQueryTracer{}
	child := tracer.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: "SELECT 'private-password'", Args: []any{"private-user@example.test"}})
	tracer.TraceQueryEnd(child, nil, pgx.TraceQueryEndData{Err: errors.New("private-dsn-detail")})
	batch := tracer.TraceBatchStart(ctx, nil, pgx.TraceBatchStartData{})
	tracer.TraceBatchEnd(batch, nil, pgx.TraceBatchEndData{})
	copyCtx := tracer.TraceCopyFromStart(ctx, nil, pgx.TraceCopyFromStartData{})
	tracer.TraceCopyFromEnd(copyCtx, nil, pgx.TraceCopyFromEndData{})
	root.End()
	spans := exporter.GetSpans()
	if len(spans) != 4 {
		t.Fatal("database spans missing")
	}
	for _, s := range spans {
		if strings.Contains(fmt.Sprint(s), "private-") {
			t.Fatal("sensitive SQL/argument/error exported")
		}
		if s.Name != "service.test" && s.Parent.SpanID() != spans[3].SpanContext.SpanID() {
			t.Fatal("database parent lost")
		}
	}
	plain := tracer.TraceQueryStart(context.Background(), nil, pgx.TraceQueryStartData{SQL: "SELECT private"})
	tracer.TraceQueryEnd(plain, nil, pgx.TraceQueryEndData{})
	if len(exporter.GetSpans()) != 4 {
		t.Fatal("disabled database tracing created spans")
	}
}
