package ratelimit

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/auth"
)

type rowFunc func(...any) error

func (f rowFunc) Scan(d ...any) error { return f(d...) }

type queryDatabase struct{ query func(string, ...any) pgx.Row }

func (d queryDatabase) QueryRow(_ context.Context, s string, a ...any) pgx.Row {
	return d.query(s, a...)
}
func (queryDatabase) Begin(context.Context) (pgx.Tx, error) { return nil, ErrUnavailable }
func TestPolicySourceBindingsAndFailures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		active    bool
		epoch     int64
		policy    Policy
		err, want error
	}{
		{"default", true, 1, Policy{true, 60, 2, 0}, nil, nil},
		{"exempt", true, 1, Policy{false, 60, 2, 8}, nil, nil},
		{"inactive", false, 1, Policy{true, 60, 2, 1}, nil, auth.ErrForbidden},
		{"stale_epoch", true, 2, Policy{true, 60, 2, 1}, nil, auth.ErrUnauthorized},
		{"missing", false, 0, Policy{}, pgx.ErrNoRows, auth.ErrForbidden},
		{"sql_or_scan_error", false, 0, Policy{}, errors.New("private driver detail"), ErrUnavailable},
		{"corrupt_policy", true, 1, Policy{true, 0, 2, 1}, nil, ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo, e := NewRepository(queryDatabase{query: func(_ string, args ...any) pgx.Row {
				if !reflect.DeepEqual(args, []any{testTenant, testUser, int64(60), 2}) {
					t.Fatal("tenant/user/default bindings changed")
				}
				return rowFunc(func(d ...any) error {
					if tc.err != nil {
						return tc.err
					}
					*(d[0].(*int64)) = tc.epoch
					*(d[1].(*bool)) = tc.active
					*(d[2].(*bool)) = tc.policy.Enabled
					*(d[3].(*int64)) = tc.policy.RequestsPerMinute
					*(d[4].(*int)) = tc.policy.Burst
					*(d[5].(*int64)) = tc.policy.Version
					return nil
				})
			}}, Policy{true, 60, 2, 0})
			if e != nil {
				t.Fatal(e)
			}
			p, e := repo.Current(context.Background(), testIdentity)
			if !errors.Is(e, tc.want) {
				t.Fatalf("unexpected policy error: %v", e)
			}
			if e == nil && p != tc.policy {
				t.Fatal("policy/version mismatch")
			}
		})
	}
}
