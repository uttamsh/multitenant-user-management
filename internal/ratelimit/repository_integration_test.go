package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	"github.com/uttam/multitenant-user-management/internal/rbac"
	"github.com/uttam/multitenant-user-management/internal/user"
)

func rateDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AUTH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AUTH_TEST_DATABASE_URL required for isolated rate-limit integration")
	}
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid test configuration")
	}
	if h := cfg.ConnConfig.Host; h != "127.0.0.1" && h != "localhost" && h != "::1" {
		t.Fatal("loopback test database required")
	}
	ctx := context.Background()
	admin, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal("test database unavailable")
	}
	var random [12]byte
	if _, e = rand.Read(random[:]); e != nil {
		t.Fatal("random source unavailable")
	}
	schema := "rate_test_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, e = admin.Exec(ctx, "CREATE SCHEMA "+quoted); e != nil {
		admin.Close()
		t.Fatal("isolated schema creation failed")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer admin.Close()
		if _, e := admin.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); e != nil {
			t.Error("test schema cleanup failed")
			return
		}
		var exists bool
		if admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&exists) != nil || exists {
			t.Error("test schema remains")
		}
	})
	cfg = cfg.Copy()
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = schema
	cfg.MaxConns = 8
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal("isolated pool unavailable")
	}
	t.Cleanup(pool.Close)
	var actual string
	if pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&actual) != nil || actual != schema {
		t.Fatal("refusing public fallback")
	}
	for _, name := range []string{"001_init.sql", "002_membership_lifecycle.sql", "003_authorization_revision.sql", "004_platform_foundation.sql", "005_tenant_onboarding.sql", "006_tenant_authentication_epoch.sql"} {
		applyRateMigration(t, pool, name)
	}
	return pool
}
func applyRateMigration(t *testing.T, pool *pgxpool.Pool, name string) {
	t.Helper()
	data, e := os.ReadFile(filepath.Join("..", "..", "migrations", name))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = pool.Exec(context.Background(), string(data)); e != nil {
		t.Fatalf("isolated migration %s failed: %v", name, e)
	}
}
func rateMust(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func rateExec(t *testing.T, p *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	_, e := p.Exec(context.Background(), sql, args...)
	rateMust(t, e)
}
func TestPostgresTenantRateLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	pool := rateDatabase(t)
	var alpha, beta, uid, outsider, foreignUser, role string
	rateMust(t, pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('Alpha','rate-alpha') RETURNING id::text`).Scan(&alpha))
	rateMust(t, pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('Beta','rate-beta') RETURNING id::text`).Scan(&beta))
	rateMust(t, pool.QueryRow(ctx, `INSERT INTO users(email,password_hash,full_name) VALUES('rate@example.test','unusable-test-hash','Rate') RETURNING id::text`).Scan(&uid))
	rateMust(t, pool.QueryRow(ctx, `INSERT INTO users(email,password_hash,full_name) VALUES('other-rate@example.test','unusable-test-hash','Other') RETURNING id::text`).Scan(&outsider))
	rateMust(t, pool.QueryRow(ctx, `INSERT INTO users(email,password_hash,full_name) VALUES('foreign-rate@example.test','unusable-test-hash','Foreign') RETURNING id::text`).Scan(&foreignUser))
	rateExec(t, pool, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2)`, beta, foreignUser)
	rateExec(t, pool, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$3),($2,$3),($1,$4)`, alpha, beta, uid, outsider)
	var before string
	rateMust(t, pool.QueryRow(ctx, `SELECT md5(jsonb_agg(to_jsonb(t) ORDER BY id)::text) FROM tenants t`).Scan(&before))
	t.Run("migration_and_readiness", func(t *testing.T) {
		if database.RequireTenantRateLimitSchema(ctx, pool, time.Second) == nil {
			t.Fatal("missing migration accepted")
		}
		applyRateMigration(t, pool, "007_tenant_rate_limits.sql")
		var after string
		rateMust(t, pool.QueryRow(ctx, `SELECT md5(jsonb_agg(to_jsonb(t) ORDER BY id)::text) FROM tenants t`).Scan(&after))
		if before != after {
			t.Fatal("migration changed tenant records")
		}
		rateMust(t, database.RequireTenantRateLimitSchema(ctx, pool, time.Second))
		rateExec(t, pool, `ALTER TABLE tenant_rate_limits DISABLE TRIGGER tenant_rate_limits_guard`)
		if database.RequireTenantRateLimitSchema(ctx, pool, time.Second) == nil {
			t.Fatal("disabled guard accepted")
		}
		rateExec(t, pool, `ALTER TABLE tenant_rate_limits ENABLE TRIGGER tenant_rate_limits_guard`)
		rateExec(t, pool, `ALTER TABLE tenant_rate_limits DROP CONSTRAINT tenant_rate_limits_version_check`)
		if database.RequireTenantRateLimitSchema(ctx, pool, time.Second) == nil {
			t.Fatal("missing version constraint accepted")
		}
		rateExec(t, pool, `ALTER TABLE tenant_rate_limits ADD CONSTRAINT tenant_rate_limits_version_check CHECK(version>=1)`)
		rateMust(t, database.RequireTenantRateLimitSchema(ctx, pool, time.Second))
	})
	defaults := Policy{true, 60, 2, 0}
	repo, e := NewRepository(pool, defaults)
	rateMust(t, e)
	operator := audit.Operator{Reference: "phase11-isolated-test"}
	id := auth.Identity{TenantID: alpha, UserID: uid, AuthEpoch: 1}
	var version int64
	t.Run("defaults_and_audited_updates", func(t *testing.T) {
		c, e := repo.Get(ctx, alpha)
		rateMust(t, e)
		if c.Persisted || c.Policy != defaults {
			t.Fatal("unexpected default policy")
		}
		c, e = repo.Configure(ctx, operator, alpha, Policy{true, 120, 3, 0}, 0)
		rateMust(t, e)
		version = c.Version
		if version != 1 || !c.Persisted || c.UpdatedAt == nil {
			t.Fatal("initial quota missing version")
		}
		if _, e := repo.Configure(ctx, operator, alpha, defaults, 0); !errors.Is(e, ErrConflict) {
			t.Fatal("stale insert accepted")
		}
		old := *c.UpdatedAt
		c, e = repo.Reset(ctx, operator, alpha, version)
		rateMust(t, e)
		version = c.Version
		if version != 2 || !c.UpdatedAt.After(old) {
			t.Fatal("reset lost version/time monotonicity")
		}
		var n int
		rateMust(t, pool.QueryRow(ctx, `SELECT count(*) FROM platform_audit_logs p JOIN audit_logs a ON a.metadata->>'correlation_id'=p.correlation_id::text WHERE p.actor_kind='operator' AND p.operator_ref=$1 AND p.target_tenant_id=$2 AND p.target_id=$2 AND p.action='platform.tenant.rate_limit.configure' AND a.tenant_id=$2 AND a.actor_id IS NULL AND a.target_id=$2 AND a.action='tenant.rate_limit.configure' AND (a.metadata->>'quota_version')::bigint=(p.metadata->>'quota_version')::bigint AND p.created_at IS NOT NULL`, operator.Reference, alpha).Scan(&n))
		if n != 2 {
			t.Fatal("audits missing attribution or correlation")
		}
	})
	t.Run("constraints_and_identity_immutability", func(t *testing.T) {
		cases := []struct {
			sql  string
			args []any
			code string
		}{
			{`INSERT INTO tenant_rate_limits(tenant_id,requests_per_minute,burst_capacity) VALUES($1,0,1)`, []any{beta}, "23514"},
			{`INSERT INTO tenant_rate_limits(tenant_id,requests_per_minute,burst_capacity) VALUES($1,1,1441)`, []any{beta}, "23514"},
			{`INSERT INTO tenant_rate_limits(tenant_id,requests_per_minute,burst_capacity) VALUES($1,60,1)`, []any{testTenant}, "23503"},
			{`INSERT INTO tenant_rate_limits(tenant_id,requests_per_minute,burst_capacity) VALUES($1,60,1)`, []any{alpha}, "23505"},
			{`UPDATE tenant_rate_limits SET version=version+1 WHERE tenant_id=$1`, []any{alpha}, "23514"},
			{`UPDATE tenant_rate_limits SET updated_at=clock_timestamp() WHERE tenant_id=$1`, []any{alpha}, "23514"},
			{`UPDATE tenant_rate_limits SET tenant_id=$2 WHERE tenant_id=$1`, []any{alpha, beta}, "23514"},
			{`DELETE FROM tenant_rate_limits WHERE tenant_id=$1`, []any{alpha}, "23514"},
		}
		for i, tc := range cases {
			_, e := pool.Exec(ctx, tc.sql, tc.args...)
			var pg *pgconn.PgError
			if !errors.As(e, &pg) || pg.Code != tc.code {
				t.Fatalf("constraint case %d: %v", i, e)
			}
		}
	})
	t.Run("concurrent_compare_and_swap", func(t *testing.T) {
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); _, e := repo.Configure(ctx, operator, alpha, defaults, version); errs <- e }()
		}
		wg.Wait()
		close(errs)
		ok, conflict := 0, 0
		for e := range errs {
			if e == nil {
				ok++
			} else if errors.Is(e, ErrConflict) {
				conflict++
			} else {
				t.Fatal(e)
			}
		}
		if ok != 1 || conflict != 1 {
			t.Fatal("lost update")
		}
		version++
	})
	t.Run("audit_failure_and_commit_rejection_rollback", func(t *testing.T) {
		for _, deferred := range []bool{false, true} {
			var auditsBefore int
			rateMust(t, pool.QueryRow(ctx, `SELECT count(*) FROM platform_audit_logs`).Scan(&auditsBefore))
			rateExec(t, pool, `CREATE FUNCTION reject_quota_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'isolated audit rejection' USING ERRCODE='23514'; END $$`)
			trigger := `CREATE TRIGGER reject_quota_audit BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_quota_audit()`
			if deferred {
				trigger = `CREATE CONSTRAINT TRIGGER reject_quota_audit AFTER INSERT ON audit_logs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_quota_audit()`
			}
			rateExec(t, pool, trigger)
			out, e := repo.Configure(ctx, operator, alpha, Policy{false, 60, 1, 0}, version)
			if !errors.Is(e, ErrUnavailable) || out.Persisted {
				t.Fatal("failed audit returned committed policy")
			}
			c, e := repo.Get(ctx, alpha)
			rateMust(t, e)
			var auditsAfter int
			rateMust(t, pool.QueryRow(ctx, `SELECT count(*) FROM platform_audit_logs`).Scan(&auditsAfter))
			if c.Version != version || auditsBefore != auditsAfter {
				t.Fatal("audit/quota rollback inconsistency")
			}
			rateExec(t, pool, `DROP TRIGGER reject_quota_audit ON audit_logs`)
			rateExec(t, pool, `DROP FUNCTION reject_quota_audit()`)
		}
		cancelled, stop := context.WithCancel(ctx)
		stop()
		if _, e := repo.Configure(cancelled, operator, alpha, defaults, version); e == nil {
			t.Fatal("cancelled operation succeeded")
		}
	})
	t.Run("live_identity_and_tenant_isolation", func(t *testing.T) {
		p, e := repo.Current(ctx, id)
		rateMust(t, e)
		if p.Version != version {
			t.Fatal("incorrect version")
		}
		b := id
		b.TenantID = beta
		p, e = repo.Current(ctx, b)
		rateMust(t, e)
		if p != defaults {
			t.Fatal("cross-tenant policy leak")
		}
		cases := []struct {
			change, restore string
			want            error
		}{
			{`UPDATE tenants SET status='suspended' WHERE id=$1`, `UPDATE tenants SET status='active' WHERE id=$1`, auth.ErrForbidden},
			{`UPDATE tenant_users SET status='suspended' WHERE tenant_id=$1`, `UPDATE tenant_users SET status='active' WHERE tenant_id=$1`, auth.ErrForbidden},
			{`UPDATE tenant_users SET removed_at=clock_timestamp(),status='suspended' WHERE tenant_id=$1`, `UPDATE tenant_users SET removed_at=NULL,status='active' WHERE tenant_id=$1`, auth.ErrForbidden},
		}
		for _, tc := range cases {
			rateExec(t, pool, tc.change, alpha)
			_, e := repo.Current(ctx, id)
			if !errors.Is(e, tc.want) {
				t.Fatal("inactive identity admitted")
			}
			rateExec(t, pool, tc.restore, alpha)
		}
		// Suspension/reactivation increments epoch; a fresh test identity must follow it.
		rateMust(t, pool.QueryRow(ctx, `SELECT authentication_epoch FROM tenants WHERE id=$1`, alpha).Scan(&id.AuthEpoch))
		stale := id
		stale.AuthEpoch = 1
		if _, e := repo.Current(ctx, stale); !errors.Is(e, auth.ErrUnauthorized) {
			t.Fatal("old epoch admitted")
		}
		rateExec(t, pool, `UPDATE users SET deleted_at=clock_timestamp() WHERE id=$1`, uid)
		if _, e := repo.Current(ctx, id); !errors.Is(e, auth.ErrForbidden) {
			t.Fatal("deleted user admitted")
		}
		rateExec(t, pool, `UPDATE users SET deleted_at=NULL WHERE id=$1`, uid)
		missing := id
		missing.UserID = testUser
		if _, e := repo.Current(ctx, missing); !errors.Is(e, auth.ErrForbidden) {
			t.Fatal("nonmember admitted")
		}
	})
	t.Run("http_admission_updates_and_failure", func(t *testing.T) {
		rateMust(t, pool.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'reader') RETURNING id::text`, alpha).Scan(&role))
		rateExec(t, pool, `INSERT INTO permissions(resource,action) VALUES('user','read') ON CONFLICT DO NOTHING`)
		rateExec(t, pool, `INSERT INTO role_permissions(tenant_id,role_id,permission_id) SELECT $1,$2,id FROM permissions WHERE resource='user' AND action='read'`, alpha, role)
		rateExec(t, pool, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, alpha, uid, role)
		c, e := repo.Configure(ctx, operator, alpha, Policy{true, 60, 1, 0}, version)
		rateMust(t, e)
		version = c.Version
		memory, now := clockMemory(t, 2)
		service, _ := NewService(repo, memory, memory.metrics)
		mw, _ := NewMiddleware(service, slog.New(slog.NewTextHandler(io.Discard, nil)))
		codec, e := auth.NewTokens(strings.Repeat("isolated-only-key-", 3), "rate-integration", time.Minute, time.Hour)
		rateMust(t, e)
		pair, _, e := codec.Issue(id)
		rateMust(t, e)
		member := id
		member.UserID = outsider
		ordinary, _, e := codec.Issue(member)
		rateMust(t, e)
		policy := rbac.NewPolicy(pool)
		r := gin.New()
		mw.Register(r)
		user.NewHandler(user.NewService(user.NewRepository(pool), policy), codec, time.Second).Register(r)
		status := func(token, path string) (int, string) {
			q := httptest.NewRequest("GET", path, nil)
			if token != "" {
				q.Header.Set("Authorization", "Bearer "+token)
			}
			q.Header.Set("X-Tenant-ID", beta)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, q)
			return w.Code, w.Header().Get("Retry-After")
		}
		if code, _ := status("", "/api/v1/users/"+uid); code != 401 {
			t.Fatal("missing JWT status")
		}
		if code, _ := status(ordinary.AccessToken, "/api/v1/users/"+uid); code != 403 {
			t.Fatal("ordinary member status")
		}
		if code, _ := status(pair.AccessToken, "/api/v1/users/"+uid); code != 200 {
			t.Fatal("cold admission status", code)
		}
		if code, retry := status(pair.AccessToken, "/api/v1/users/"+uid); code != 429 || retry != "1" {
			t.Fatal("warm admission status", code, retry)
		}
		c, e = repo.Configure(ctx, operator, alpha, Policy{true, 120, 2, 0}, version)
		rateMust(t, e)
		version = c.Version
		if code, _ := status(pair.AccessToken, "/api/v1/users/"+uid); code != 429 {
			t.Fatal("quota update reset debt", code)
		}
		*now = now.Add(500 * time.Millisecond)
		if code, _ := status(pair.AccessToken, "/api/v1/users/"+uid); code != 200 {
			t.Fatal("updated rate not observed", code)
		}
		*now = now.Add(500 * time.Millisecond)
		if code, _ := status(pair.AccessToken, "/api/v1/users/"+foreignUser); code != 404 {
			t.Fatal("cross-tenant target status", code)
		}
		rateExec(t, pool, `ALTER TABLE tenant_rate_limits RENAME TO unavailable_quota`)
		if code, retry := status(pair.AccessToken, "/api/v1/users/"+uid); code != 503 || retry != "" {
			t.Fatal("database failure fallback", code)
		}
		rateExec(t, pool, `ALTER TABLE unavailable_quota RENAME TO tenant_rate_limits`)
	})
	t.Run("operator_approval_and_reset", func(t *testing.T) {
		svc, _ := NewOperatorService(repo)
		if _, e := svc.Configure(ctx, false, operator, alpha, defaults, version); !errors.Is(e, ErrInvalid) {
			t.Fatal("unapproved operator write")
		}
		c, e := svc.Reset(ctx, true, operator, alpha, version)
		rateMust(t, e)
		if c.Version != version+1 || c.RequestsPerMinute != defaults.RequestsPerMinute {
			t.Fatal("audited reset failed")
		}
		var n int
		rateMust(t, pool.QueryRow(ctx, `SELECT count(*) FROM tenant_users`).Scan(&n))
		if n != 4 {
			t.Fatal("operator acquired tenant membership")
		}
	})
}
