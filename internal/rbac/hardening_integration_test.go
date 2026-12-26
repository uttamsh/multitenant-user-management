package rbac_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/auth"
	dbguard "github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/rbac"
)

type auditOnlyPolicy struct{}

func (auditOnlyPolicy) Check(context.Context, auth.Identity, string) error { return nil }

func TestPostgresHardening(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool := database(t, ctx) // Unique schema, all migrations, no public fallback.
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(sql string, args ...any) { t.Helper(); _, err := pool.Exec(ctx, sql, args...); must(err) }
	var a, b, u, v, ra, rb, priv, read, update, del string
	must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('A','hard-a') RETURNING id::text`).Scan(&a))
	must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('B','hard-b') RETURNING id::text`).Scan(&b))
	must(pool.QueryRow(ctx, `INSERT INTO users(email,full_name,password_hash) VALUES('hard-u@example.test','U','test-only') RETURNING id::text`).Scan(&u))
	must(pool.QueryRow(ctx, `INSERT INTO users(email,full_name,password_hash) VALUES('hard-v@example.test','V','test-only') RETURNING id::text`).Scan(&v))
	exec(`INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2),($1,$3)`, a, u, v)
	must(pool.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'reader') RETURNING id::text`, a).Scan(&ra))
	must(pool.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'foreign') RETURNING id::text`, b).Scan(&rb))
	must(pool.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'privileged') RETURNING id::text`, a).Scan(&priv))
	for _, p := range []struct {
		action string
		id     *string
	}{{"read", &read}, {"update", &update}, {"delete", &del}} {
		must(pool.QueryRow(ctx, `INSERT INTO permissions(resource,action) VALUES('user',$1) RETURNING id::text`, p.action).Scan(p.id))
	}
	exec(`INSERT INTO role_permissions(tenant_id,role_id,permission_id) VALUES($1,$2,$3),($1,$2,$4),($1,$5,$6)`, a, ra, read, update, priv, del)
	exec(`INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3),($1,$4,$5)`, a, u, ra, v, priv)
	actor := auth.Identity{TenantID: a, UserID: u, AuthEpoch: 1}
	policy := rbac.NewPolicy(pool)
	t.Run("revocation suppresses callback", func(t *testing.T) {
		if err := policy.Check(ctx, actor, "user.read"); err != nil {
			t.Fatal(err)
		}
		exec(`DELETE FROM user_roles WHERE tenant_id=$1 AND user_id=$2 AND role_id=$3`, a, u, ra)
		called := false
		err := access.Scoped(access.Bind(ctx, policy, "user.read"), pool, actor, true, false, func(pgx.Tx) error { called = true; return nil })
		if !errors.Is(err, auth.ErrForbidden) || called {
			t.Fatal("revocation did not suppress transaction callback")
		}
		exec(`INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, a, u, ra)
	})
	t.Run("denied target delegation suppresses mutation", func(t *testing.T) {
		mutated := false
		err := access.Scoped(access.Bind(ctx, policy, "user.update"), pool, actor, true, false, func(tx pgx.Tx) error {
			if e := access.CheckTarget(access.Bind(ctx, policy, "user.update"), tx, actor, v, "user.password"); e != nil {
				return e
			}
			mutated = true
			return nil
		})
		if !errors.Is(err, auth.ErrForbidden) || mutated {
			t.Fatal("caller lacking target rights reached credential mutation")
		}
	})
	t.Run("callback error rolls back rows audit and revision", func(t *testing.T) {
		var before, after int64
		must(pool.QueryRow(ctx, `SELECT authorization_revision FROM tenants WHERE id=$1`, a).Scan(&before))
		failure := errors.New("callback rejected")
		err := access.Scoped(access.Bind(ctx, policy, "identity.active"), pool, actor, true, false, func(tx pgx.Tx) error {
			if _, e := tx.Exec(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'callback-rollback')`, a); e != nil {
				return e
			}
			if e := access.Audit(ctx, tx, actor, "test.rollback", "user", u); e != nil {
				return e
			}
			return failure
		})
		if !errors.Is(err, failure) {
			t.Fatal("callback error lost")
		}
		var count int
		must(pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM roles WHERE name='callback-rollback')+(SELECT count(*) FROM audit_logs WHERE action='test.rollback')`).Scan(&count))
		must(pool.QueryRow(ctx, `SELECT authorization_revision FROM tenants WHERE id=$1`, a).Scan(&after))
		if count != 0 || after != before {
			t.Fatal("transaction left partial rows/audit/revision")
		}
		missing := actor
		missing.UserID = "ffffffff-ffff-4fff-8fff-ffffffffffff"
		called := false
		err = access.Scoped(ctx, pool, missing, true, false, func(pgx.Tx) error { called = true; return nil })
		if !errors.Is(err, auth.ErrForbidden) || called {
			t.Fatal("missing member reached callback")
		}
		cancelled, stop := context.WithCancel(ctx)
		stop()
		err = access.Scoped(cancelled, pool, actor, true, false, func(pgx.Tx) error { called = true; return nil })
		if err == nil || called {
			t.Fatal("cancelled begin reached callback")
		}
	})
	t.Run("tenant composite foreign keys reject cross bindings", func(t *testing.T) {
		for _, tc := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO role_permissions(tenant_id,role_id,permission_id) VALUES($1,$2,$3)`, []any{a, rb, read}},
			{`INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, []any{a, u, rb}},
			{`INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, []any{b, u, rb}},
			{`INSERT INTO refresh_tokens(tenant_id,user_id,token_hash,expires_at,authentication_epoch) VALUES($1,$2,'bad-binding',clock_timestamp()+interval '1 hour',1)`, []any{b, u}},
		} {
			_, err := pool.Exec(ctx, tc.sql, tc.args...)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != "23503" {
				t.Fatal("composite tenant FK accepted foreign binding or returned wrong failure")
			}
		}
	})
	t.Run("schema guard detects actual incomplete migration", func(t *testing.T) {
		if err := dbguard.RequireAuthorizationSchema(ctx, pool, time.Second); err != nil {
			t.Fatal(err)
		}
		for _, ddl := range []string{`ALTER TABLE roles DISABLE TRIGGER roles_authorization_revision`, `ALTER TABLE tenants ALTER COLUMN authorization_revision DROP NOT NULL`, `ALTER TABLE tenants DROP COLUMN authorization_revision`} {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, ddl); err != nil {
				tx.Rollback(ctx)
				t.Fatal(err)
			}
			err = dbguard.RequireAuthorizationSchema(ctx, tx, time.Second)
			if rollbackErr := tx.Rollback(ctx); rollbackErr != nil {
				t.Fatal(rollbackErr)
			}
			if err == nil {
				t.Fatal("incomplete authorization schema passed startup guard")
			}
			if err = dbguard.RequireAuthorizationSchema(ctx, pool, time.Second); err != nil {
				t.Fatal("rollback did not restore schema")
			}
		}
	})
	t.Run("audit fields and mutation rollback matrix", func(t *testing.T) {
		// Test repository audit semantics independently of service permission mapping,
		// which is exercised by selective-policy unit tests and the real-policy suite.
		rs := rbac.NewService(rbac.NewRepository(pool), auditOnlyPolicy{})
		role, err := rs.CreateRole(ctx, actor, rbac.CreateRoleRequest{Name: "audited-reader"})
		if err != nil {
			t.Fatal(err)
		}
		if err = rs.ChangePermission(ctx, actor, role.ID, rbac.PermissionRequest{Resource: "user", Action: "read"}, true); err != nil {
			t.Fatal(err)
		}
		if err = rs.ChangeUserRole(ctx, actor, v, role.ID, true); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ action, targetType, target, related string }{{"role.create", "role", role.ID, ""}, {"role_permission.assign", "role", role.ID, read}, {"user_role.assign", "user", v, role.ID}} {
			var count int
			err = pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id=$1 AND actor_id=$2 AND action=$3 AND target_type=$4 AND target_id=$5 AND created_at IS NOT NULL AND metadata=CASE WHEN $6::text='' THEN '{}'::jsonb ELSE jsonb_build_object('related_id',$6::text) END`, a, u, tc.action, tc.targetType, tc.target, tc.related).Scan(&count)
			if err != nil || count != 1 {
				t.Fatal("audit actor/action/target/relationship/timestamp incomplete")
			}
		}
		exec(`CREATE FUNCTION reject_hardening_event() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action=TG_ARGV[0] THEN RAISE EXCEPTION 'test required audit rejection'; END IF; RETURN NEW; END $$`)
		snapshot := func() string {
			var s string
			must(pool.QueryRow(ctx, `SELECT jsonb_build_object('roles',(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM roles r),'links',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,role_id,permission_id) FROM role_permissions r),'assignments',(SELECT jsonb_agg(to_jsonb(r) ORDER BY tenant_id,user_id,role_id) FROM user_roles r),'revisions',(SELECT jsonb_agg(jsonb_build_array(id,authorization_revision) ORDER BY id) FROM tenants),'audits',(SELECT count(*) FROM audit_logs))::text`).Scan(&s))
			return s
		}
		for _, tc := range []struct {
			action string
			call   func() error
		}{
			{"role.create", func() error { _, e := rs.CreateRole(ctx, actor, rbac.CreateRoleRequest{Name: "rejected"}); return e }},
			{"role.update", func() error {
				_, e := rs.UpdateRole(ctx, actor, role.ID, rbac.UpdateRoleRequest{Name: "rejected", ExpectedVersion: role.Version})
				return e
			}},
			{"role.delete", func() error {
				return rs.DeleteRole(ctx, actor, role.ID, rbac.DeleteRoleRequest{ExpectedVersion: role.Version})
			}},
			{"role_permission.assign", func() error {
				return rs.ChangePermission(ctx, actor, role.ID, rbac.PermissionRequest{Resource: "user", Action: "update"}, true)
			}},
			{"role_permission.remove", func() error {
				return rs.ChangePermission(ctx, actor, role.ID, rbac.PermissionRequest{Resource: "user", Action: "read"}, false)
			}},
			{"user_role.assign", func() error { return rs.ChangeUserRole(ctx, actor, u, role.ID, true) }},
			{"user_role.remove", func() error { return rs.ChangeUserRole(ctx, actor, v, role.ID, false) }},
		} {
			t.Run(tc.action, func(t *testing.T) {
				before := snapshot()
				exec(`CREATE TRIGGER reject_hardening_event BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION reject_hardening_event('` + tc.action + `')`)
				err := tc.call()
				exec(`DROP TRIGGER reject_hardening_event ON audit_logs`)
				if err == nil || snapshot() != before {
					t.Fatal("audit rejection left changed role/grant/assignment/audit/revision")
				}
			})
		}
	})
}
