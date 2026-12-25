package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	tenantauth "github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/database"
	platformaccess "github.com/uttam/multitenant-user-management/internal/platform/access"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	"golang.org/x/crypto/bcrypt"
)

func foundationDatabase(t *testing.T, through int) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("PLATFORM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PLATFORM_TEST_DATABASE_URL for isolated platform foundation tests")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("could not configure isolated platform database")
	}
	var seed [12]byte
	if _, err := rand.Read(seed[:]); err != nil {
		admin.Close()
		t.Fatal("random schema generation failed")
	}
	schema := "platform_test_" + hex.EncodeToString(seed[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		admin.Close()
		t.Fatal("could not create isolated platform schema")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer admin.Close()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error("isolated platform schema cleanup failed")
			return
		}
		var remains bool
		if err := admin.QueryRow(cleanup, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&remains); err != nil || remains {
			t.Error("isolated schema cleanup verification failed")
			return
		}
		t.Log("temporary platform schema cleanup verified")
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid isolated platform DSN")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("could not create isolated pool")
	}
	t.Cleanup(pool.Close)
	var current string
	if err := pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&current); err != nil || current != schema {
		t.Fatal("refusing non-isolated platform tests")
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "..", "migrations", "*.sql"))
	if err != nil || len(files) != 4 {
		t.Fatal("expected migration sequence 001-004; review harness on schema expansion")
	}
	for _, file := range files[:through] {
		applyFoundationMigration(t, pool, file)
	}
	return pool
}

func applyFoundationMigration(t *testing.T, pool *pgxpool.Pool, file string) {
	t.Helper()
	sql, err := os.ReadFile(file)
	if err != nil {
		t.Fatal("migration could not be read")
	}
	if _, err := pool.Exec(context.Background(), string(sql)); err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			t.Fatalf("isolated migration %s failed SQLSTATE=%s", filepath.Base(file), pg.Code)
		}
		t.Fatal("isolated migration failed")
	}
}

func TestPostgresPlatformFoundation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	operator := audit.Operator{Reference: "isolated-test-operator"}
	password := []byte("isolated-platform-test-password")
	hash, err := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	if err != nil {
		t.Fatal("test bcrypt failed")
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("isolated operation failed: %v", persistenceError(err))
		}
	}

	t.Run("upgrade preserves tenant schema credentials and revision", func(t *testing.T) {
		pool := foundationDatabase(t, 3)
		must(database.RequireAuthorizationSchema(ctx, pool, time.Second))
		if database.RequirePlatformSchema(ctx, pool, time.Second) == nil {
			t.Fatal("unmigrated platform schema passed")
		}
		var tenantID, userID string
		must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('Existing','existing') RETURNING id::text`).Scan(&tenantID))
		must(pool.QueryRow(ctx, `INSERT INTO users(email,password_hash,full_name) VALUES('existing@example.test','legacy-test-only','Existing') RETURNING id::text`).Scan(&userID))
		_, err := pool.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2)`, tenantID, userID)
		must(err)
		_, err = pool.Exec(ctx, `INSERT INTO refresh_tokens(tenant_id,user_id,token_hash,expires_at) VALUES($1,$2,'legacy-fixture-hash',clock_timestamp()+interval '1 day')`, tenantID, userID)
		must(err)
		var before, after int64
		must(pool.QueryRow(ctx, `SELECT authorization_revision FROM tenants WHERE id=$1`, tenantID).Scan(&before))
		tokens, err := tenantauth.NewTokens("isolated-tenant-signing-secret-not-for-use", "isolated-tenant", time.Minute, time.Hour)
		must(err)
		pair, _, err := tokens.Issue(tenantauth.Identity{UserID: userID, TenantID: tenantID})
		must(err)
		applyFoundationMigration(t, pool, filepath.Join("..", "..", "..", "migrations", "004_platform_foundation.sql"))
		must(database.RequireAuthorizationSchema(ctx, pool, time.Second))
		must(database.RequirePlatformSchema(ctx, pool, time.Second))
		_, err = tokens.Validate(pair.AccessToken)
		must(err)
		must(pool.QueryRow(ctx, `SELECT authorization_revision FROM tenants WHERE id=$1`, tenantID).Scan(&after))
		var valid, epochAdded bool
		must(pool.QueryRow(ctx, `SELECT revoked_at IS NULL FROM refresh_tokens WHERE token_hash='legacy-fixture-hash'`).Scan(&valid))
		must(pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='tenants'::regclass AND attname='authentication_epoch' AND NOT attisdropped)`).Scan(&epochAdded))
		if before != after || !valid || epochAdded {
			t.Fatal("foundation changed tenant revision/session/epoch behavior")
		}
	})

	t.Run("fresh schema constraints operator transactions and isolation", func(t *testing.T) {
		pool := foundationDatabase(t, 4)
		repo := NewRepository(pool)
		service := NewOperatorService(repo)
		must(database.RequirePlatformSchema(ctx, pool, time.Second))
		var seededUsers int
		must(pool.QueryRow(ctx, `SELECT count(*) FROM platform_users`).Scan(&seededUsers))
		if seededUsers != 0 {
			t.Fatal("migration seeded a human account")
		}
		rows, err := pool.Query(ctx, `SELECT r.code,p.resource,p.action FROM platform_roles r JOIN platform_role_permissions rp ON rp.role_id=r.id JOIN platform_permissions p ON p.id=rp.permission_id`)
		must(err)
		actual := map[string]map[string]bool{}
		for rows.Next() {
			var code, resource, action string
			must(rows.Scan(&code, &resource, &action))
			if actual[code] == nil {
				actual[code] = map[string]bool{}
			}
			actual[code][resource+":"+action] = true
		}
		must(rows.Err())
		rows.Close()
		for _, code := range []string{"owner", "operator", "auditor"} {
			expected := platformaccess.Template(code)
			if len(actual[code]) != len(expected) {
				t.Fatal("SQL template differs from Go catalog")
			}
			for _, p := range expected {
				if !actual[code][p.Key()] {
					t.Fatal("missing exact template grant")
				}
			}
		}
		t.Run("bootstrap audit and deferred commit failure are atomic", func(t *testing.T) {
			for _, deferred := range []bool{false, true} {
				ddl := `CREATE FUNCTION reject_bootstrap_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test-only audit failure'; END $$;`
				if deferred {
					ddl += `CREATE CONSTRAINT TRIGGER reject_bootstrap_audit AFTER INSERT ON platform_audit_logs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_bootstrap_audit()`
				} else {
					ddl += `CREATE TRIGGER reject_bootstrap_audit BEFORE INSERT ON platform_audit_logs FOR EACH ROW EXECUTE FUNCTION reject_bootstrap_audit()`
				}
				_, err := pool.Exec(ctx, ddl)
				must(err)
				u, err := service.Bootstrap(ctx, BootstrapRequest{Approved: true, Email: "failure@example.test", DisplayName: "Failure", Password: password, Operator: operator})
				if !errors.Is(err, ErrPersistence) || u.ID != "" {
					t.Fatal("failed bootstrap returned success or identity")
				}
				var count int
				var revision int64
				must(pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM platform_users)+(SELECT count(*) FROM platform_user_roles)+(SELECT count(*) FROM platform_audit_logs)`).Scan(&count))
				must(pool.QueryRow(ctx, `SELECT revision FROM platform_security_state`).Scan(&revision))
				if count != 0 || revision != 0 {
					t.Fatal("failed bootstrap retained account/grant/audit/revision")
				}
				_, err = pool.Exec(ctx, `DROP TRIGGER reject_bootstrap_audit ON platform_audit_logs; DROP FUNCTION reject_bootstrap_audit()`)
				must(err)
			}
		})

		var winner User
		var successful, conflicts int
		var mu sync.Mutex
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				u, err := service.Bootstrap(ctx, BootstrapRequest{Approved: true, Email: "owner@example.test", DisplayName: "Owner", Password: password, Operator: operator})
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					winner = u
					successful++
				} else if errors.Is(err, ErrConflict) {
					conflicts++
				} else {
					t.Error("unexpected concurrent bootstrap failure")
				}
			}()
		}
		wg.Wait()
		if successful != 1 || conflicts != 1 {
			t.Fatal("concurrent bootstrap did not initialize once")
		}
		var actor, target string
		var created time.Time
		must(pool.QueryRow(ctx, `SELECT actor_kind,target_id::text,created_at FROM platform_audit_logs WHERE action='platform.bootstrap'`).Scan(&actor, &target, &created))
		if actor != "operator" || target != winner.ID || created.IsZero() {
			t.Fatal("bootstrap audit provenance/target/time incorrect")
		}
		if _, err := service.SetStatus(ctx, true, winner.ID, "suspended", winner.Version, operator); !errors.Is(err, ErrConflict) {
			t.Fatal("last owner suspension accepted")
		}
		mustErr := func(sql string, code string, args ...any) {
			t.Helper()
			_, err := pool.Exec(ctx, sql, args...)
			var pg *pgconn.PgError
			if !errors.As(err, &pg) || pg.Code != code {
				t.Fatalf("expected SQLSTATE %s for constraint fixture", code)
			}
		}
		mustErr(`INSERT INTO platform_users(email,display_name,password_hash) VALUES('OWNER@example.test','Duplicate',$1)`, "23505", string(hash))
		mustErr(`INSERT INTO platform_users(email,display_name,password_hash,status) VALUES('bad-status@example.test','Bad',$1,'disabled')`, "23514", string(hash))
		mustErr(`INSERT INTO platform_users(email,display_name,password_hash) VALUES('bad-hash@example.test','Bad','plaintext')`, "23514")
		mustErr(`INSERT INTO platform_permissions(resource,action) VALUES('user','read')`, "23514")
		mustErr(`INSERT INTO platform_permissions(resource,action) VALUES('platform_tenant','read')`, "23505")
		mustErr(`INSERT INTO platform_user_roles(platform_user_id,role_id) SELECT $1,id FROM platform_roles WHERE code='owner'`, "23505", winner.ID)
		mustErr(`INSERT INTO platform_user_roles(platform_user_id,role_id) SELECT 'ffffffff-ffff-4fff-8fff-ffffffffffff',id FROM platform_roles WHERE code='auditor'`, "23503")
		mustErr(`UPDATE platform_users SET authentication_epoch=0 WHERE id=$1`, "23514", winner.ID)
		mustErr(`UPDATE platform_audit_logs SET action='changed'`, "23514")
		mustErr(`TRUNCATE platform_audit_logs`, "23514")
		mustErr(`DELETE FROM platform_security_state`, "23514")
		mustErr(`UPDATE platform_security_state SET revision=0`, "23514")
		mustErr(`INSERT INTO platform_audit_logs(actor_kind,actor_platform_user_id,actor_user_id,action,target_type,correlation_id) VALUES('operator',$1,NULL,'bad','user',gen_random_uuid())`, "23514", winner.ID)

		var correlationID string
		must(pool.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&correlationID))
		var staff User
		must(repo.OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
			var err error
			staff, err = CreateUserTx(ctx, tx, CreateUser{Email: "staff@example.test", DisplayName: "Staff", PasswordHash: hash}, operator, correlationID)
			if err != nil {
				return err
			}
			return AssignRoleTx(ctx, tx, staff.ID, "auditor", operator, correlationID)
		}))
		mustErr(`INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES('ffffffff-ffff-4fff-8fff-ffffffffffff',$1,(SELECT id FROM platform_roles WHERE code='auditor'))`, "23503", staff.ID)
		var tenantID, tenantRoleID, tenantUserID string
		must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('Tenant','separate') RETURNING id::text`).Scan(&tenantID))
		must(pool.QueryRow(ctx, `INSERT INTO users(id,email,full_name,password_hash) VALUES($1,'owner@example.test','Independent','tenant-test-only') RETURNING id::text`, winner.ID).Scan(&tenantUserID))
		must(pool.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'Tenant role') RETURNING id::text`, tenantID).Scan(&tenantRoleID))
		mustErr(`INSERT INTO platform_user_roles(platform_user_id,role_id) VALUES($1,$2)`, "23503", staff.ID, tenantRoleID)
		mustErr(`INSERT INTO role_permissions(tenant_id,role_id,permission_id) VALUES($1,$2,(SELECT id FROM platform_permissions LIMIT 1))`, "23503", tenantID, tenantRoleID)
		var tenantPermission string
		must(pool.QueryRow(ctx, `INSERT INTO permissions(resource,action) VALUES('tenant','read') RETURNING id::text`).Scan(&tenantPermission))
		mustErr(`INSERT INTO platform_role_permissions(role_id,permission_id) SELECT id,$1 FROM platform_roles WHERE code='auditor'`, "23503", tenantPermission)
		var tenantOnly string
		must(pool.QueryRow(ctx, `INSERT INTO users(email,full_name,password_hash) VALUES('only-tenant@example.test','Tenant','tenant-test-only') RETURNING id::text`).Scan(&tenantOnly))
		mustErr(`INSERT INTO platform_user_roles(platform_user_id,role_id) SELECT $1,id FROM platform_roles WHERE code='auditor'`, "23503", tenantOnly)

		var family, otherFamily string
		must(pool.QueryRow(ctx, `INSERT INTO platform_sessions(platform_user_id,authentication_epoch,absolute_expires_at) VALUES($1,1,clock_timestamp()+interval '1 day') RETURNING id::text`, staff.ID).Scan(&family))
		must(pool.QueryRow(ctx, `INSERT INTO platform_sessions(platform_user_id,authentication_epoch,absolute_expires_at) VALUES($1,1,clock_timestamp()+interval '1 day') RETURNING id::text`, winner.ID).Scan(&otherFamily))
		digest := sha256.Sum256([]byte("test-token-not-returned"))
		var tokenID string
		must(pool.QueryRow(ctx, `INSERT INTO platform_refresh_tokens(session_id,token_hash,expires_at) VALUES($1,$2,clock_timestamp()+interval '1 hour') RETURNING id::text`, family, digest[:]).Scan(&tokenID))
		mustErr(`INSERT INTO platform_refresh_tokens(session_id,token_hash,expires_at) VALUES($1,$2,clock_timestamp()+interval '1 hour')`, "23505", otherFamily, digest[:])
		mustErr(`INSERT INTO platform_refresh_tokens(session_id,token_hash,expires_at) VALUES($1,$2,clock_timestamp()+interval '1 hour')`, "23514", otherFamily, []byte("short"))
		digest2 := sha256.Sum256([]byte("other-test-token"))
		mustErr(`INSERT INTO platform_refresh_tokens(session_id,token_hash,expires_at) VALUES($1,$2,clock_timestamp()+interval '1 hour')`, "23505", family, digest2[:])
		mustErr(`INSERT INTO platform_refresh_tokens(session_id,token_hash,parent_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')`, "23503", otherFamily, digest2[:], tokenID)
		mustErr(`INSERT INTO platform_refresh_tokens(session_id,token_hash,expires_at) VALUES($1,$2,clock_timestamp()+interval '2 days')`, "23514", otherFamily, digest2[:])
		mustErr(`DELETE FROM platform_sessions WHERE id=$1`, "23503", family)
		mustErr(`UPDATE platform_sessions SET authentication_epoch=2 WHERE id=$1`, "23514", family)
		mustErr(`UPDATE platform_refresh_tokens SET session_id=$2 WHERE id=$1`, "23514", tokenID, otherFamily)

		suspended, err := service.SetStatus(ctx, true, staff.ID, "suspended", staff.Version, operator)
		must(err)
		if suspended.AuthenticationEpoch != 2 {
			t.Fatal("suspension did not advance epoch")
		}
		var revoked bool
		must(pool.QueryRow(ctx, `SELECT s.revoked_at IS NOT NULL AND rt.revoked_at IS NOT NULL FROM platform_sessions s JOIN platform_refresh_tokens rt ON rt.session_id=s.id WHERE s.id=$1`, family).Scan(&revoked))
		if !revoked {
			t.Fatal("suspension did not invalidate family/refresh history")
		}
		mustErr(`UPDATE platform_sessions SET revoked_at=NULL,revocation_reason=NULL WHERE id=$1`, "23514", family)
		mustErr(`UPDATE platform_refresh_tokens SET revoked_at=NULL WHERE id=$1`, "23514", tokenID)
		mustErr(`INSERT INTO platform_sessions(platform_user_id,authentication_epoch,absolute_expires_at) VALUES($1,2,clock_timestamp()+interval '1 day')`, "23514", staff.ID)
		active, err := service.SetStatus(ctx, true, staff.ID, "active", suspended.Version, operator)
		must(err)
		if active.AuthenticationEpoch != 3 {
			t.Fatal("reactivation did not retain epoch separation")
		}
		mustErr(`INSERT INTO platform_sessions(platform_user_id,authentication_epoch,absolute_expires_at) VALUES($1,1,clock_timestamp()+interval '1 day')`, "23514", staff.ID)
		if _, err := service.SetStatus(ctx, true, staff.ID, "suspended", staff.Version, operator); !errors.Is(err, ErrConflict) {
			t.Fatal("stale update accepted")
		}

		t.Run("rollback restores grants audits revision and identity", func(t *testing.T) {
			var before, after int64
			must(pool.QueryRow(ctx, `SELECT revision FROM platform_security_state`).Scan(&before))
			sentinel := errors.New("deliberate rollback")
			err := repo.OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
				_, err := CreateUserTx(ctx, tx, CreateUser{Email: "rollback@example.test", DisplayName: "Rollback", PasswordHash: hash}, operator, correlationID)
				if err != nil {
					return err
				}
				if err := AssignRoleTx(ctx, tx, staff.ID, "operator", operator, correlationID); err != nil {
					return err
				}
				return sentinel
			})
			if !errors.Is(err, sentinel) {
				t.Fatal("callback error lost")
			}
			must(pool.QueryRow(ctx, `SELECT revision FROM platform_security_state`).Scan(&after))
			var partial int
			must(pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM platform_users WHERE email='rollback@example.test')+(SELECT count(*) FROM platform_user_roles ur JOIN platform_roles r ON r.id=ur.role_id WHERE ur.platform_user_id=$1 AND r.code='operator')`, staff.ID).Scan(&partial))
			if before != after || partial != 0 {
				t.Fatal("rollback retained security mutations")
			}
		})

		t.Run("required audit failure rolls back account and revision", func(t *testing.T) {
			_, err := pool.Exec(ctx, `CREATE FUNCTION reject_platform_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test audit rejected'; END $$;
 CREATE TRIGGER reject_platform_audit BEFORE INSERT ON platform_audit_logs FOR EACH ROW EXECUTE FUNCTION reject_platform_audit()`)
			must(err)
			defer func() {
				_, err := pool.Exec(ctx, `DROP TRIGGER reject_platform_audit ON platform_audit_logs; DROP FUNCTION reject_platform_audit()`)
				must(err)
			}()
			var before, after int64
			must(pool.QueryRow(ctx, `SELECT revision FROM platform_security_state`).Scan(&before))
			err = repo.OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
				_, err := CreateUserTx(ctx, tx, CreateUser{Email: "audit-failure@example.test", DisplayName: "Failure", PasswordHash: hash}, operator, correlationID)
				return err
			})
			if !errors.Is(err, ErrPersistence) {
				t.Fatal("audit failure not surfaced safely")
			}
			var partial int
			must(pool.QueryRow(ctx, `SELECT count(*) FROM platform_users WHERE email='audit-failure@example.test'`).Scan(&partial))
			must(pool.QueryRow(ctx, `SELECT revision FROM platform_security_state`).Scan(&after))
			if partial != 0 || before != after {
				t.Fatal("audit failure committed partial state")
			}
		})

		t.Run("schema guard rejects disabled triggers types and missing grants", func(t *testing.T) {
			for _, ddl := range []string{`ALTER TABLE platform_users DISABLE TRIGGER platform_users_credentials`, `ALTER TABLE platform_users ALTER COLUMN authentication_epoch TYPE numeric`, `DELETE FROM platform_role_permissions WHERE role_id=(SELECT id FROM platform_roles WHERE code='auditor')`} {
				tx, err := pool.Begin(ctx)
				must(err)
				_, err = tx.Exec(ctx, ddl)
				must(err)
				if database.RequirePlatformSchema(ctx, tx, time.Second) == nil {
					tx.Rollback(ctx)
					t.Fatal("incomplete platform schema accepted")
				}
				must(tx.Rollback(ctx))
				must(database.RequirePlatformSchema(ctx, pool, time.Second))
			}
		})
		t.Run("concurrent owner removals retain one active owner", func(t *testing.T) {
			must(repo.OperatorTransaction(ctx, operator, func(tx pgx.Tx) error { return AssignRoleTx(ctx, tx, staff.ID, "owner", operator, correlationID) }))
			var ok, denied int
			var lock sync.Mutex
			var group sync.WaitGroup
			for _, id := range []string{winner.ID, staff.ID} {
				group.Add(1)
				go func(id string) {
					defer group.Done()
					err := repo.OperatorTransaction(ctx, operator, func(tx pgx.Tx) error { return RemoveRoleTx(ctx, tx, id, "owner", operator, correlationID) })
					lock.Lock()
					defer lock.Unlock()
					if err == nil {
						ok++
					} else if errors.Is(err, ErrConflict) {
						denied++
					} else {
						t.Error("unexpected owner-removal failure")
					}
				}(id)
			}
			group.Wait()
			if ok != 1 || denied != 1 {
				t.Fatal("concurrent removal lost final active owner")
			}
		})
	})
}
