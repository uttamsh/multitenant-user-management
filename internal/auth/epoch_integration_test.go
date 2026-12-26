package auth_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/rbac"
	"github.com/uttam/multitenant-user-management/internal/tenant"
	"github.com/uttam/multitenant-user-management/internal/user"
	"golang.org/x/crypto/bcrypt"
)

func epochDatabase(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("AUTH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set AUTH_TEST_DATABASE_URL for isolated epoch tests")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("test database unavailable")
	}
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal("schema random source failed")
	}
	schema := "epoch_test_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		admin.Close()
		t.Fatal("isolated epoch schema creation failed")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer admin.Close()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error("epoch schema cleanup failed")
			return
		}
		var remains bool
		if admin.QueryRow(cleanup, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&remains) != nil || remains {
			t.Error("epoch schema cleanup verification failed")
		}
		t.Log("owned epoch schema cleanup verified")
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("test DSN invalid")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = schema
	cfg.MaxConns = 12
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("isolated pool failed")
	}
	t.Cleanup(pool.Close)
	var current string
	if pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&current) != nil || current != schema {
		t.Fatal("refusing public fallback")
	}
	for _, name := range []string{"001_init.sql", "002_membership_lifecycle.sql", "003_authorization_revision.sql", "004_platform_foundation.sql", "005_tenant_onboarding.sql"} {
		data, err := os.ReadFile(filepath.Join("..", "..", "migrations", name))
		if err != nil {
			t.Fatal("migration read failed")
		}
		if _, err := pool.Exec(ctx, string(data)); err != nil {
			t.Fatal("isolated baseline migration failed")
		}
	}
	return pool, schema
}

func TestPostgresTenantEpoch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	pool, schema := epochDatabase(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal("isolated epoch operation failed")
		}
	}
	if database.RequireTenantEpochSchema(ctx, pool, time.Second) == nil {
		t.Fatal("missing migration 006 accepted")
	}
	var alpha, beta, uid, other, role string
	must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('Alpha','epoch-alpha') RETURNING id::text`).Scan(&alpha))
	must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('Beta','epoch-beta') RETURNING id::text`).Scan(&beta))
	hash, err := bcrypt.GenerateFromPassword([]byte("epoch-test-password"), bcrypt.MinCost)
	must(err)
	must(pool.QueryRow(ctx, `INSERT INTO users(email,password_hash,full_name) VALUES('epoch@example.test',$1,'Epoch') RETURNING id::text`, string(hash)).Scan(&uid))
	must(pool.QueryRow(ctx, `INSERT INTO users(email,password_hash,full_name) VALUES('other@example.test',$1,'Other') RETURNING id::text`, string(hash)).Scan(&other))
	_, err = pool.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$3),($2,$3),($2,$4)`, alpha, beta, uid, other)
	must(err)
	var secret [32]byte
	_, err = rand.Read(secret[:])
	must(err)
	legacyRaw := base64.RawURLEncoding.EncodeToString(secret[:])
	legacyHash := auth.HashRefresh(legacyRaw)
	_, err = pool.Exec(ctx, `INSERT INTO refresh_tokens(tenant_id,user_id,token_hash,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 day')`, alpha, uid, legacyHash)
	must(err)
	data, err := os.ReadFile(filepath.Join("..", "..", "migrations", "006_tenant_authentication_epoch.sql"))
	must(err)
	_, err = pool.Exec(ctx, string(data))
	must(err)
	must(database.RequireAuthorizationSchema(ctx, pool, time.Second))
	must(database.RequireTenantEpochSchema(ctx, pool, time.Second))
	var initial int64
	var legacy bool
	must(pool.QueryRow(ctx, `SELECT authentication_epoch FROM tenants WHERE id=$1`, alpha).Scan(&initial))
	must(pool.QueryRow(ctx, `SELECT authentication_epoch IS NULL AND revoked_at IS NULL FROM refresh_tokens WHERE token_hash=$1`, legacyHash).Scan(&legacy))
	if initial != 1 || !legacy {
		t.Fatal("upgrade did not preserve invalid legacy session history")
	}
	must(pool.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'reader') RETURNING id::text`, alpha).Scan(&role))
	_, err = pool.Exec(ctx, `INSERT INTO permissions(resource,action) VALUES('user','read'),('tenant','status')`)
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO role_permissions(tenant_id,role_id,permission_id) SELECT $1,$2,id FROM permissions`, alpha, role)
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, alpha, uid, role)
	must(err)
	var betaRole string
	must(pool.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'reader') RETURNING id::text`, beta).Scan(&betaRole))
	_, err = pool.Exec(ctx, `INSERT INTO role_permissions(tenant_id,role_id,permission_id) SELECT $1,$2,id FROM permissions WHERE resource='user'`, beta, betaRole)
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, beta, uid, betaRole)
	must(err)
	codec, err := auth.NewTokensWithAudience(strings.Repeat("t", 48), "epoch-tenant", "tenant-api", 15*time.Minute, 24*time.Hour)
	must(err)
	repo := auth.NewRepository(pool)
	service, err := auth.NewService(repo, codec, slog.New(slog.NewTextHandler(io.Discard, nil)))
	must(err)
	login := func(code string) auth.TokenPair {
		pair, err := service.Login(ctx, auth.LoginRequest{Email: "epoch@example.test", Password: "epoch-test-password", TenantCode: code})
		must(err)
		return pair
	}
	current := login("epoch-alpha")
	id, err := codec.Validate(current.AccessToken)
	must(err)
	policyA, policyB := rbac.NewPolicy(pool), rbac.NewPolicy(pool)
	t.Run("legacy access and unbound refresh rejected", func(t *testing.T) {
		claims := jwt.MapClaims{"sub": uid, "tenant_id": alpha, "iss": "epoch-tenant", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "jti": "legacy"}
		raw, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(strings.Repeat("t", 48)))
		must(err)
		if _, err := codec.Validate(raw); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatal("legacy JWT accepted")
		}
		if _, err := service.Refresh(ctx, legacyRaw); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatal("legacy refresh upgraded")
		}
		var bound int64
		must(pool.QueryRow(ctx, `SELECT authentication_epoch FROM refresh_tokens WHERE token_hash=$1`, auth.HashRefresh(current.RefreshToken)).Scan(&bound))
		if bound != id.AuthEpoch || bound != 1 {
			t.Fatal("login refresh epoch mismatch")
		}
	})
	t.Run("suspension and commit rejection rollback epoch revision and refresh", func(t *testing.T) {
		var beforeEpoch, beforeRevision int64
		must(pool.QueryRow(ctx, `SELECT authentication_epoch,authorization_revision FROM tenants WHERE id=$1`, alpha).Scan(&beforeEpoch, &beforeRevision))
		for _, rejectCommit := range []bool{false, true} {
			if rejectCommit {
				_, err := pool.Exec(ctx, `CREATE FUNCTION reject_epoch_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test rejection'; END $$;CREATE CONSTRAINT TRIGGER reject_epoch_commit AFTER INSERT ON audit_logs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_epoch_commit()`)
				must(err)
			}
			tx, err := pool.Begin(ctx)
			must(err)
			_, err = tx.Exec(ctx, `UPDATE tenants SET status='suspended' WHERE id=$1`, alpha)
			must(err)
			_, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id) VALUES($1,$2,'test.suspend','tenant',$1)`, alpha, uid)
			must(err)
			if rejectCommit {
				if tx.Commit(ctx) == nil {
					t.Fatal("commit rejection ignored")
				}
				_, err = pool.Exec(ctx, `DROP TRIGGER reject_epoch_commit ON audit_logs;DROP FUNCTION reject_epoch_commit()`)
				must(err)
			} else {
				must(tx.Rollback(ctx))
			}
			var epoch, revision int64
			var revoked bool
			must(pool.QueryRow(ctx, `SELECT authentication_epoch,authorization_revision FROM tenants WHERE id=$1`, alpha).Scan(&epoch, &revision))
			must(pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM refresh_tokens WHERE token_hash=$1`, auth.HashRefresh(current.RefreshToken)).Scan(&revoked))
			if epoch != beforeEpoch || revision != beforeRevision || revoked {
				t.Fatal("rollback retained authentication changes")
			}
		}
	})
	t.Run("same JWT never revives after reactivation across warm caches", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			must(policyA.Check(ctx, id, "user.read"))
			must(policyB.Check(ctx, id, "user.read"))
		}
		betaPair := login("epoch-beta")
		betaID, err := codec.Validate(betaPair.AccessToken)
		must(err)
		var updated time.Time
		must(pool.QueryRow(ctx, `SELECT updated_at FROM tenants WHERE id=$1`, alpha).Scan(&updated))
		_, err = tenant.NewService(tenant.NewRepository(pool), policyA).SetStatus(ctx, id, tenant.StatusRequest{Status: "suspended", ExpectedUpdatedAt: updated})
		must(err)
		for _, policy := range []*rbac.Policy{policyA, policyB} {
			if !errors.Is(policy.Check(ctx, id, "user.read"), auth.ErrForbidden) {
				t.Fatal("suspended tenant authorized")
			}
		}
		if _, err := service.Refresh(ctx, current.RefreshToken); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatal("suspended refresh authorized")
		}
		must(policyB.Check(ctx, betaID, "user.read"))
		_, err = pool.Exec(ctx, `UPDATE tenants SET status='active' WHERE id=$1`, alpha)
		must(err)
		for _, policy := range []*rbac.Policy{policyA, policyB} {
			if !errors.Is(policy.Check(ctx, id, "user.read"), auth.ErrUnauthorized) {
				t.Fatal("old JWT revived")
			}
		}
		called := false
		err = access.Scoped(ctx, pool, id, true, false, func(pgx.Tx) error { called = true; return nil })
		if !errors.Is(err, auth.ErrUnauthorized) || called {
			t.Fatal("stale transaction reached mutation")
		}
		// Even accidental manual unrevocation cannot rebind an old credential.
		_, err = pool.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=NULL WHERE token_hash=$1`, auth.HashRefresh(current.RefreshToken))
		must(err)
		if _, err := service.Refresh(ctx, current.RefreshToken); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatal("unrevoked old epoch refresh revived")
		}
		if _, err := pool.Exec(ctx, `UPDATE refresh_tokens SET authentication_epoch=2 WHERE token_hash=$1`, legacyHash); err == nil {
			t.Fatal("legacy NULL binding upgraded")
		}
		if _, err := pool.Exec(ctx, `UPDATE tenants SET authentication_epoch=1 WHERE id=$1`, alpha); err == nil {
			t.Fatal("tenant epoch reset allowed")
		}
		fresh := login("epoch-alpha")
		freshID, err := codec.Validate(fresh.AccessToken)
		must(err)
		if freshID.AuthEpoch != 2 {
			t.Fatal("fresh login used wrong epoch")
		}
		must(policyA.Check(ctx, freshID, "user.read"))
		must(policyB.Check(ctx, freshID, "user.read"))
		if _, err := user.NewService(user.NewRepository(pool), policyA).Get(ctx, freshID, other); !errors.Is(err, access.ErrNotFound) {
			t.Fatal("cross-tenant 404 changed")
		}
		rotated, err := service.Refresh(ctx, fresh.RefreshToken)
		must(err)
		rotatedID, err := codec.Validate(rotated.AccessToken)
		must(err)
		if rotatedID.AuthEpoch != 2 {
			t.Fatal("rotation lost epoch")
		}
	})
	t.Run("login binds verified credential snapshots", func(t *testing.T) { testTenantLoginSnapshot(t, ctx, pool, schema, service, alpha, uid) })
	t.Run("tenant-first login refresh locks and concurrent suspension", func(t *testing.T) {
		for _, operation := range []string{"login", "refresh"} {
			t.Run(operation, func(t *testing.T) {
				pair := login("epoch-alpha")
				hold, err := pool.Begin(ctx)
				must(err)
				defer hold.Rollback(context.Background())
				var locked string
				must(hold.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id=$1 FOR UPDATE`, alpha).Scan(&locked))
				type result struct {
					pair auth.TokenPair
					err  error
				}
				done := make(chan result, 1)
				go func() {
					var v auth.TokenPair
					var err error
					if operation == "login" {
						v, err = service.Login(ctx, auth.LoginRequest{Email: "epoch@example.test", Password: "epoch-test-password", TenantCode: "epoch-alpha"})
					} else {
						v, err = service.Refresh(ctx, pair.RefreshToken)
					}
					done <- result{v, err}
				}()
				waiting := false
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					var blocked bool
					must(pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND query LIKE 'SELECT status,authentication_epoch FROM tenants%')`, schema).Scan(&blocked))
					if blocked {
						waiting = true
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				if !waiting {
					t.Fatal("authentication did not wait on tenant before refresh row")
				}
				probe, err := pool.Begin(ctx)
				must(err)
				var tokenID string
				must(probe.QueryRow(ctx, `SELECT id::text FROM refresh_tokens WHERE token_hash=$1 FOR UPDATE NOWAIT`, auth.HashRefresh(pair.RefreshToken)).Scan(&tokenID))
				must(probe.Rollback(ctx))
				_, err = hold.Exec(ctx, `UPDATE tenants SET status='suspended' WHERE id=$1`, alpha)
				must(err)
				must(hold.Commit(ctx))
				out := <-done
				if !errors.Is(out.err, auth.ErrUnauthorized) || out.pair.AccessToken != "" || out.pair.RefreshToken != "" {
					t.Fatal("concurrent suspension issued usable credentials")
				}
				_, err = pool.Exec(ctx, `UPDATE tenants SET status='active' WHERE id=$1`, alpha)
				must(err)
			})
		}
	})
	t.Run("schema guard rejects disabled trigger and legacy backfill default", func(t *testing.T) {
		for _, ddl := range []string{`ALTER TABLE tenants DISABLE TRIGGER tenants_authentication_epoch`, `ALTER TABLE tenants DISABLE TRIGGER tenants_suspension_refresh`, `ALTER TABLE refresh_tokens DISABLE TRIGGER refresh_tokens_epoch`, `ALTER TABLE refresh_tokens ALTER COLUMN authentication_epoch SET DEFAULT 1`} {
			tx, err := pool.Begin(ctx)
			must(err)
			_, err = tx.Exec(ctx, ddl)
			must(err)
			if database.RequireTenantEpochSchema(ctx, tx, time.Second) == nil {
				t.Fatal("unsafe epoch schema accepted")
			}
			must(tx.Rollback(ctx))
		}
		must(database.RequireTenantEpochSchema(ctx, pool, time.Second))
	})
	t.Run("waiting write cannot use pre-suspension identity", func(t *testing.T) {
		fresh := login("epoch-alpha")
		actor, err := codec.Validate(fresh.AccessToken)
		must(err)
		must(policyA.Check(ctx, actor, "user.read"))
		hold, err := pool.Begin(ctx)
		must(err)
		defer hold.Rollback(context.Background())
		var locked string
		must(hold.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id=$1 FOR UPDATE`, alpha).Scan(&locked))
		done := make(chan error, 1)
		called := false
		go func() {
			done <- access.Scoped(ctx, pool, actor, true, false, func(pgx.Tx) error { called = true; return nil })
		}()
		waiting := false
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			must(pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND wait_event_type='Lock' AND query LIKE 'SELECT status,authentication_epoch FROM tenants%')`, schema).Scan(&waiting))
			if waiting {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !waiting {
			t.Fatal("write did not reach tenant lock")
		}
		_, err = hold.Exec(ctx, `UPDATE tenants SET status='suspended' WHERE id=$1`, alpha)
		must(err)
		_, err = hold.Exec(ctx, `UPDATE tenants SET status='active' WHERE id=$1`, alpha)
		must(err)
		must(hold.Commit(ctx))
		if err := <-done; !errors.Is(err, auth.ErrUnauthorized) || called {
			t.Fatal("waiting write bypassed epoch recheck")
		}
	})
	t.Run("no-op status preserves epoch and overflow fails closed", func(t *testing.T) {
		var before, after int64
		must(pool.QueryRow(ctx, `SELECT authentication_epoch FROM tenants WHERE id=$1`, alpha).Scan(&before))
		_, err := pool.Exec(ctx, `UPDATE tenants SET status=status WHERE id=$1`, alpha)
		must(err)
		must(pool.QueryRow(ctx, `SELECT authentication_epoch FROM tenants WHERE id=$1`, alpha).Scan(&after))
		if before != after {
			t.Fatal("no-op status advanced epoch")
		}
		var overflow string
		must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code,authentication_epoch) VALUES('Overflow','epoch-overflow',9223372036854775807) RETURNING id::text`).Scan(&overflow))
		if _, err := pool.Exec(ctx, `UPDATE tenants SET status='suspended' WHERE id=$1`, overflow); err == nil {
			t.Fatal("epoch overflow allowed suspension")
		}
		var active bool
		must(pool.QueryRow(ctx, `SELECT status='active' AND authentication_epoch=9223372036854775807 FROM tenants WHERE id=$1`, overflow).Scan(&active))
		if !active {
			t.Fatal("failed overflow transition retained partial state")
		}
	})
}
