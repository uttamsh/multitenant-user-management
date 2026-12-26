package database

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"strings"
	"testing"
	"time"
)

type epochSchemaQuery struct {
	t   *testing.T
	row schemaRow
}

func (q epochSchemaQuery) QueryRow(ctx context.Context, sql string, _ ...any) pgx.Row {
	q.t.Helper()
	if _, ok := ctx.Deadline(); !ok {
		q.t.Fatal("schema verification has no deadline")
	}
	for _, part := range []string{"authentication_epoch", "NOT atthasdef", "pg_trigger", "tenants_suspension_refresh", "refresh_tokens_epoch"} {
		if !strings.Contains(sql, part) {
			q.t.Fatal("epoch readiness omitted a security prerequisite")
		}
	}
	return q.row
}
func TestTenantEpochReadinessFailsClosed(t *testing.T) {
	for _, row := range []schemaRow{{ready: true}, {}, {err: errors.New("private database error")}} {
		err := RequireTenantEpochSchema(context.Background(), epochSchemaQuery{t, row}, time.Second)
		if (err == nil) != row.ready {
			t.Fatal("incomplete epoch schema accepted")
		}
		if err != nil && strings.Contains(err.Error(), "private") {
			t.Fatal("driver details leaked")
		}
	}
}
