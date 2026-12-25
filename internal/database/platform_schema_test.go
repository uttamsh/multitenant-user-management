package database

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type platformSchemaQuery struct {
	t     *testing.T
	row   schemaRow
	calls int
}

func (q *platformSchemaQuery) QueryRow(ctx context.Context, sql string, _ ...any) pgx.Row {
	q.t.Helper()
	if _, ok := ctx.Deadline(); !ok {
		q.t.Error("platform schema guard has no deadline")
	}
	q.calls++
	if q.calls == 1 {
		return schemaRow{ready: true}
	}
	for _, required := range []string{"pg_attribute", "pg_trigger", "platform_users", "platform_refresh_tokens", "platform_audit_logs", "actual_templates"} {
		if !strings.Contains(sql, required) {
			q.t.Error("platform readiness check omitted a required structure")
		}
	}
	return q.row
}

func TestPlatformSchemaGuardIsReadOnlyAndFailClosed(t *testing.T) {
	for _, row := range []schemaRow{{ready: true}, {}, {err: errors.New("private database failure")}} {
		q := &platformSchemaQuery{t: t, row: row}
		err := RequirePlatformSchema(context.Background(), q, time.Second)
		if (err == nil) != row.ready || q.calls != 2 {
			t.Fatal("wrong opt-in schema readiness result")
		}
		if err != nil && strings.Contains(err.Error(), "private") {
			t.Fatal("schema guard leaked driver details")
		}
	}
}
