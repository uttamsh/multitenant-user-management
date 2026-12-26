package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"golang.org/x/crypto/bcrypt"
)

// Runs as a mandatory child of TestPostgresTenantEpoch, in its existing unique
// schema. The waiter verifies the old password before the tenant lock is released.
func testTenantLoginSnapshot(t *testing.T, ctx context.Context, pool *pgxpool.Pool, schema string, service *auth.Service, tenantID, userID string) {
	t.Helper()
	var oldHash, oldEmail string
	if pool.QueryRow(ctx, `SELECT password_hash,email FROM users WHERE id=$1`, userID).Scan(&oldHash, &oldEmail) != nil {
		t.Fatal("credential fixture unavailable")
	}
	changed, err := bcrypt.GenerateFromPassword([]byte("replacement-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal("password fixture unavailable")
	}
	for _, field := range []string{"password", "email"} {
		t.Run(field, func(t *testing.T) {
			var before int
			if pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID).Scan(&before) != nil {
				t.Fatal("session count unavailable")
			}
			hold, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal("lock fixture unavailable")
			}
			defer hold.Rollback(context.Background())
			var id string
			if hold.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&id) != nil {
				t.Fatal("tenant lock unavailable")
			}
			type result struct {
				pair auth.TokenPair
				err  error
			}
			done := make(chan result, 1)
			go func() {
				pair, err := service.Login(ctx, auth.LoginRequest{Email: oldEmail, Password: "epoch-test-password", TenantCode: "epoch-alpha"})
				done <- result{pair, err}
			}()
			waiting := false
			for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
				if pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND query LIKE 'SELECT status,authentication_epoch FROM tenants%')`, schema).Scan(&waiting) != nil {
					t.Fatal("wait barrier unavailable")
				}
				if waiting {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if !waiting {
				t.Fatal("login did not reach credential snapshot barrier")
			}
			if field == "password" {
				_, err = hold.Exec(ctx, `UPDATE users SET password_hash=$2 WHERE id=$1`, userID, string(changed))
			} else {
				_, err = hold.Exec(ctx, `UPDATE users SET email='renamed-login@example.test' WHERE id=$1`, userID)
			}
			if err != nil {
				t.Fatal("snapshot mutation failed")
			}
			if hold.Commit(ctx) != nil {
				t.Fatal("snapshot mutation commit failed")
			}
			got := <-done
			if !errors.Is(got.err, auth.ErrUnauthorized) || got.pair.AccessToken != "" || got.pair.RefreshToken != "" {
				t.Fatal("stale login credentials produced a session")
			}
			var after int
			if pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE tenant_id=$1 AND user_id=$2`, tenantID, userID).Scan(&after) != nil || after != before {
				t.Fatal("stale login persisted a refresh session")
			}
			if _, err = pool.Exec(ctx, `UPDATE users SET password_hash=$2,email=$3 WHERE id=$1`, userID, oldHash, oldEmail); err != nil {
				t.Fatal("credential fixture restore failed")
			}
		})
	}
}
