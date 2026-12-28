package middleware

import (
	"context"
	"log/slog"

	"github.com/gin-gonic/gin"
)

type Correlation struct {
	RequestID, TraceID, SpanID string
	TraceSampled               bool
}
type correlationKey struct{}

func WithCorrelation(ctx context.Context, value Correlation) context.Context {
	return context.WithValue(ctx, correlationKey{}, value)
}
func LogCorrelation(ctx context.Context) []slog.Attr {
	value, _ := ctx.Value(correlationKey{}).(Correlation)
	attrs := []slog.Attr{}
	if value.RequestID != "" {
		attrs = append(attrs, slog.String("request_id", value.RequestID))
	}
	if value.TraceID != "" {
		attrs = append(attrs, slog.String("trace_id", value.TraceID), slog.String("span_id", value.SpanID), slog.Bool("trace_sampled", value.TraceSampled))
	}
	return attrs
}

// Route never includes the actual path, query string or resource identifier.
func Route(c *gin.Context) string {
	if route := c.FullPath(); route != "" {
		return route
	}
	return "unmatched"
}
func SafeMethod(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE":
		return method
	default:
		return "OTHER"
	}
}
