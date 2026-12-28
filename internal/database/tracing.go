package database

import (
	"context"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// SafeQueryTracer observes timings, never SQL, arguments, SQLSTATE/detail,
// connection configuration, host/database names or row values.
type SafeQueryTracer struct{}
type querySpanKey struct{}

func databaseSpan(ctx context.Context, name, operation string) context.Context {
	if !telemetry.Enabled(ctx) {
		return ctx
	}
	child, end := telemetry.Start(ctx, name)
	span := trace.SpanFromContext(child)
	span.SetAttributes(attribute.String("db.system.name", "postgresql"), attribute.String("db.operation.name", operation))
	return context.WithValue(child, querySpanKey{}, end)
}
func endDatabaseSpan(ctx context.Context, err error) {
	if !telemetry.Enabled(ctx) {
		return
	}
	if end, ok := ctx.Value(querySpanKey{}).(func()); ok {
		if err != nil {
			trace.SpanFromContext(ctx).SetStatus(codes.Error, "Database operation failed")
		}
		end()
	}
}
func (SafeQueryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	operation := "OTHER"
	// Bound parsing work and never retain a SQL substring beyond the whitelist.
	sql := data.SQL
	if len(sql) > 32 {
		sql = sql[:32]
	}
	fields := strings.Fields(sql)
	if len(fields) > 0 {
		switch word := strings.ToUpper(fields[0]); word {
		case "SELECT", "INSERT", "UPDATE", "DELETE", "BEGIN", "COMMIT", "ROLLBACK", "SHOW", "SET", "CREATE", "ALTER", "DROP", "TRUNCATE":
			operation = word
		}
	}
	return databaseSpan(ctx, "postgres.query", operation)
}
func (SafeQueryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	endDatabaseSpan(ctx, data.Err)
}
func (SafeQueryTracer) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return databaseSpan(ctx, "postgres.batch", "BATCH")
}
func (SafeQueryTracer) TraceBatchQuery(context.Context, *pgx.Conn, pgx.TraceBatchQueryData) {}
func (SafeQueryTracer) TraceBatchEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceBatchEndData) {
	endDatabaseSpan(ctx, data.Err)
}
func (SafeQueryTracer) TraceCopyFromStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceCopyFromStartData) context.Context {
	return databaseSpan(ctx, "postgres.copy", "COPY")
}
func (SafeQueryTracer) TraceCopyFromEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceCopyFromEndData) {
	endDatabaseSpan(ctx, data.Err)
}
