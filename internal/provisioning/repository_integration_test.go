package provisioning

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
)

func provisioningDatabase(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("PROVISIONING_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PROVISIONING_TEST_DATABASE_URL for isolated provisioning tests")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal("test pool configuration failed")
	}
	var random [12]byte
	if _, err := rand.Read(random[:]); err != nil {
		admin.Close()
		t.Fatal("schema random source failed")
	}
	schema := "provision_test_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+quoted); err != nil {
		admin.Close()
		t.Fatal("isolated schema creation failed")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer admin.Close()
		if _, err := admin.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error("owned provisioning schema cleanup failed")
			return
		}
		var exists bool
		if err := admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&exists); err != nil || exists {
			t.Error("schema cleanup verification failed")
		}
		t.Log("owned provisioning schema cleanup verified")
	})
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test DSN")
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 12
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("test pool failed")
	}
	t.Cleanup(pool.Close)
	var current string
	if pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&current) != nil || current != schema {
		t.Fatal("refusing non-isolated test")
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "migrations", "*.sql"))
	if err != nil || len(files) != 5 {
		t.Fatal("review provisioning harness against migration sequence 001-005")
	}
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal("migration read failed")
		}
		if _, err := pool.Exec(ctx, string(data)); err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) {
				t.Fatalf("isolated migration %s failed SQLSTATE %s", filepath.Base(file), pg.Code)
			}
			t.Fatal("isolated migration failed")
		}
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal("test URL invalid")
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return pool, u.String()
}
func fixtureSeed() ([]byte, error) {
	var bytes [32]byte
	_, err := rand.Read(bytes[:])
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(bytes[:])
	return h[:], nil
}
func TestPostgresProvisioning(t *testing.T) {
	pool, cliDSN := provisioningDatabase(t)
	ctx, cancel := context.WithTimeout(context.Background(), 240*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			var pg *pgconn.PgError
			if errors.As(err, &pg) {
				t.Fatalf("isolated provisioning SQLSTATE=%s", pg.Code)
			}
			t.Fatalf("isolated provisioning failed: %v", translate(err))
		}
	}
	service := NewService(pool)
	var legacyUser string
	must(pool.QueryRow(ctx, `INSERT INTO users(email,password_hash,full_name) VALUES('legacy@example.test','test-only','Legacy') RETURNING id::text`).Scan(&legacyUser))
	t.Run("legacy CLI and bootstrap contracts", func(t *testing.T) {
		cmd := exec.CommandContext(ctx, "go", "run", "./cmd/provision-tenant", "--administrative", "--name", " CLI tenant ", "--code", " cli-tenant ")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "DATABASE_URL="+cliDSN, "JWT_SECRET="+strings.Repeat("t", 48), "JWT_ISSUER=tenant-test", "PLATFORM_ENABLED=false")
		if _, err := cmd.CombinedOutput(); err != nil {
			t.Fatal("CLI provisioning failed; private configuration not displayed")
		}
		var active bool
		var count int
		must(pool.QueryRow(ctx, `SELECT status='active' FROM tenants WHERE code='cli-tenant'`).Scan(&active))
		if !active {
			t.Fatal("legacy CLI tenant is not active")
		}
		if _, err := service.LegacyCreate(ctx, "Duplicate", "cli-tenant"); !errors.Is(err, access.ErrConflict) {
			t.Fatal("duplicate code accepted")
		}
		result, err := service.LegacyBootstrap(ctx, BootstrapRequest{Approved: true, Name: "Bootstrap", Code: "legacy-bootstrap", AdminUserID: legacyUser})
		must(err)
		must(pool.QueryRow(ctx, `SELECT count(*) FROM role_permissions WHERE tenant_id=$1`, result.TenantID).Scan(&count))
		if count != 20 {
			t.Fatal("initial administrator grants differ")
		}
		must(pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id=$1 AND actor_id IS NOT NULL`, result.TenantID).Scan(&count))
		if count != 0 {
			t.Fatal("CLI pretended selected user was operator")
		}
		existing, err := service.LegacyCreate(ctx, "Existing", "existing-bootstrap")
		must(err)
		_, err = pool.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2)`, existing.ID, legacyUser)
		must(err)
		_, err = service.LegacyBootstrap(ctx, BootstrapRequest{Approved: true, ExistingTenant: true, Code: existing.Code, AdminUserID: legacyUser})
		must(err)
		if _, err := service.LegacyBootstrap(ctx, BootstrapRequest{Approved: true, ExistingTenant: true, Code: existing.Code, AdminUserID: legacyUser}); !errors.Is(err, access.ErrConflict) {
			t.Fatal("bootstrap repaired initialized grants")
		}
	})
	operator := audit.Operator{Reference: "provisioning-test-operator"}
	owner, err := platformauth.NewOperatorService(platformauth.NewRepository(pool)).Bootstrap(ctx, platformauth.BootstrapRequest{Approved: true, Email: "platform@example.test", DisplayName: "Platform", Password: []byte("platform-fixture-password"), Operator: operator})
	must(err)
	_, err = pool.Exec(ctx, `INSERT INTO users(id,email,password_hash,full_name) VALUES($1,'recipient@example.test','test-only','Independent tenant identity')`, owner.ID)
	must(err)
	codec, err := platformauth.NewTokens(platformauth.TokenConfig{Secret: strings.Repeat("p", 48), TenantSecret: strings.Repeat("t", 48), Issuer: "platform-test", TenantIssuer: "tenant-test", Audience: "platform-control-api", AccessTTL: 15 * time.Minute, SessionTTL: 24 * time.Hour})
	must(err)
	login, err := platformauth.NewService(platformauth.NewRepository(pool), codec)
	must(err)
	pair, err := login.Login(ctx, "platform@example.test", "platform-fixture-password")
	must(err)
	actor, err := codec.Validate(pair.AccessToken)
	must(err)
	request := PlatformRequest{Name: " Pending tenant ", Code: " pending-tenant ", InitialAdminEmail: " RECIPIENT@example.test "}
	var pending PendingResult
	t.Run("pending shared template attributed audits and idempotent replay", func(t *testing.T) {
		var calls atomic.Int32
		seed := func() ([]byte, error) { calls.Add(1); return fixtureSeed() }
		var err error
		pending, err = service.provisionPending(ctx, actor, request, "pending-request-0001", seed)
		must(err)
		replay, err := service.provisionPending(ctx, actor, PlatformRequest{Name: "Pending tenant", Code: "pending-tenant", InitialAdminEmail: "recipient@example.test"}, "pending-request-0001", seed)
		must(err)
		first, _ := json.Marshal(pending)
		second, _ := json.Marshal(replay)
		if string(first) != string(second) || calls.Load() != 1 {
			t.Fatal("replay changed metadata or created another invitation")
		}
		var grants, members, wrongActor int
		must(pool.QueryRow(ctx, `SELECT count(*) FROM role_permissions WHERE tenant_id=$1`, pending.Tenant.ID).Scan(&grants))
		must(pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM tenant_users WHERE tenant_id=$1)+(SELECT count(*) FROM user_roles WHERE tenant_id=$1)`, pending.Tenant.ID).Scan(&members))
		must(pool.QueryRow(ctx, `SELECT count(*) FROM audit_logs WHERE tenant_id=$1 AND actor_id IS NOT NULL`, pending.Tenant.ID).Scan(&wrongActor))
		if grants != 20 || members != 0 || wrongActor != 0 || pending.Tenant.Status != "suspended" || pending.OnboardingState != "pending_admin" {
			t.Fatal("pending provisioning leaked membership/actor scope")
		}
		var attributed bool
		must(pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM platform_audit_logs WHERE actor_platform_user_id=$1 AND target_tenant_id=$2 AND action='platform.tenant.create' AND target_id=$2 AND created_at IS NOT NULL)`, owner.ID, pending.Tenant.ID).Scan(&attributed))
		if !attributed {
			t.Fatal("platform actor/target audit missing")
		}
		changed := request
		changed.Name = "Different"
		if v, err := service.provisionPending(ctx, actor, changed, "pending-request-0001", seed); !errors.Is(err, access.ErrConflict) || v.Tenant.ID != "" {
			t.Fatal("conflicting key payload accepted")
		}
		if v, err := service.ProvisionPlatform(ctx, actor, request, "public-boundary-0001"); !errors.Is(err, ErrInvitationLifecycleUnavailable) || v.Tenant.ID != "" {
			t.Fatal("production invitation gate opened")
		}
	})
	t.Run("concurrent keys and database code uniqueness", func(t *testing.T) {
		var group sync.WaitGroup
		var mu sync.Mutex
		results := []PendingResult{}
		var calls atomic.Int32
		for i := 0; i < 3; i++ {
			group.Add(1)
			go func() {
				defer group.Done()
				v, err := service.provisionPending(ctx, actor, PlatformRequest{Name: "Concurrent", Code: "same-key", InitialAdminEmail: "same@example.test"}, "concurrent-key-0001", func() ([]byte, error) { calls.Add(1); return fixtureSeed() })
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					t.Error("same-key request failed")
				} else {
					results = append(results, v)
				}
			}()
		}
		group.Wait()
		if len(results) != 3 || calls.Load() != 1 || results[0].Tenant.ID != results[1].Tenant.ID || results[0].Tenant.ID != results[2].Tenant.ID {
			t.Fatal("concurrent replay created more than one tenant")
		}
		ok, conflict := 0, 0
		for _, key := range []string{"different-code-key-0001", "different-code-key-0002"} {
			group.Add(1)
			go func(key string) {
				defer group.Done()
				v, err := service.provisionPending(ctx, actor, PlatformRequest{Name: "Code conflict", Code: "same-code", InitialAdminEmail: "same@example.test"}, key, fixtureSeed)
				mu.Lock()
				defer mu.Unlock()
				if err == nil && v.Tenant.ID != "" {
					ok++
				} else if errors.Is(err, access.ErrConflict) && v.Tenant.ID == "" {
					conflict++
				} else {
					t.Error("unexpected code-conflict result")
				}
			}(key)
		}
		group.Wait()
		if ok != 1 || conflict != 1 {
			t.Fatal("database code uniqueness failed")
		}
	})
	var staff platformauth.User
	must(platformauth.NewRepository(pool).OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
		var hash, corr string
		if err := tx.QueryRow(ctx, `SELECT password_hash,gen_random_uuid()::text FROM platform_users WHERE id=$1`, owner.ID).Scan(&hash, &corr); err != nil {
			return err
		}
		var err error
		staff, err = platformauth.CreateUserTx(ctx, tx, platformauth.CreateUser{Email: "operator@example.test", DisplayName: "Operator", PasswordHash: []byte(hash)}, operator, corr)
		if err != nil {
			return err
		}
		return platformauth.AssignRoleTx(ctx, tx, staff.ID, "operator", operator, corr)
	}))
	staffPair, err := login.Login(ctx, "operator@example.test", "platform-fixture-password")
	must(err)
	staffID, err := codec.Validate(staffPair.AccessToken)
	must(err)
	t.Run("actor scope revoked and suspended authority", func(t *testing.T) {
		v, err := service.provisionPending(ctx, staffID, PlatformRequest{Name: "Other actor", Code: "other-actor", InitialAdminEmail: "other@example.test"}, "pending-request-0001", fixtureSeed)
		must(err)
		if v.Tenant.ID == pending.Tenant.ID {
			t.Fatal("idempotency replay crossed actors")
		}
		must(platformauth.NewRepository(pool).OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
			var corr string
			if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&corr); err != nil {
				return err
			}
			return platformauth.RemoveRoleTx(ctx, tx, staff.ID, "operator", operator, corr)
		}))
		if v, err := service.provisionPending(ctx, staffID, request, "pending-request-0001", fixtureSeed); !errors.Is(err, platformauth.ErrForbidden) || v.Tenant.ID != "" {
			t.Fatal("revoked actor replayed another resource")
		}
		_, err = platformauth.NewOperatorService(platformauth.NewRepository(pool)).SetStatus(ctx, true, staff.ID, "suspended", staff.Version, operator)
		must(err)
		if v, err := service.provisionPending(ctx, staffID, request, "suspended-request-0001", fixtureSeed); !errors.Is(err, platformauth.ErrForbidden) || v.Tenant.ID != "" {
			t.Fatal("suspended actor provisioned")
		}
		if v, err := service.provisionPending(ctx, platformauth.Identity{}, request, "missing-actor-0001", fixtureSeed); !errors.Is(err, platformauth.ErrUnauthorized) || v.Tenant.ID != "" {
			t.Fatal("missing actor provisioned")
		}
	})
	counts := func() map[string]int64 {
		r := map[string]int64{}
		for _, table := range []string{"tenants", "roles", "permissions", "role_permissions", "tenant_users", "user_roles", "audit_logs", "platform_audit_logs", "tenant_onboarding", "tenant_invitations", "platform_idempotency_records"} {
			var n int64
			must(pool.QueryRow(ctx, "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()).Scan(&n))
			r[table] = n
		}
		return r
	}
	t.Run("legacy commit rejection returns no tenant or bootstrap result", func(t *testing.T) {
		before := counts()
		_, err := pool.Exec(ctx, `CREATE FUNCTION reject_legacy_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test-only commit rejection'; END $$;
 CREATE CONSTRAINT TRIGGER reject_legacy_commit AFTER INSERT ON audit_logs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_legacy_commit()`)
		must(err)
		defer func() {
			_, err := pool.Exec(ctx, `DROP TRIGGER reject_legacy_commit ON audit_logs;DROP FUNCTION reject_legacy_commit()`)
			must(err)
		}()
		v, err := service.LegacyCreate(ctx, "Rejected", "legacy-commit-failure")
		if err == nil || v.ID != "" {
			t.Fatal("legacy create returned success after rejected commit")
		}
		b, err := service.LegacyBootstrap(ctx, BootstrapRequest{Approved: true, Name: "Rejected bootstrap", Code: "legacy-bootstrap-failure", AdminUserID: legacyUser})
		if err == nil || b.TenantID != "" || b.RoleID != "" {
			t.Fatal("legacy bootstrap returned success after rejected commit")
		}
		if !reflect.DeepEqual(before, counts()) {
			t.Fatal("legacy rejected commit retained partial state")
		}
	})
	t.Run("critical mutation and deferred commit rollback matrix", func(t *testing.T) {
		for _, table := range []string{"tenants", "roles", "permissions", "role_permissions", "audit_logs", "platform_audit_logs", "tenant_onboarding", "tenant_invitations", "platform_idempotency_records", "deferred_commit"} {
			t.Run(table, func(t *testing.T) {
				before := counts()
				actual := table
				if table == "deferred_commit" {
					actual = "platform_audit_logs"
				}
				ddl := `CREATE FUNCTION reject_provisioning_write() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test-only rejection'; END $$;`
				if table == "deferred_commit" {
					ddl += `CREATE CONSTRAINT TRIGGER reject_provisioning_write AFTER INSERT ON platform_audit_logs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_provisioning_write()`
				} else {
					ddl += `CREATE TRIGGER reject_provisioning_write BEFORE INSERT ON ` + pgx.Identifier{actual}.Sanitize() + ` FOR EACH ROW EXECUTE FUNCTION reject_provisioning_write()`
				}
				_, err := pool.Exec(ctx, ddl)
				must(err)
				v, err := service.provisionPending(ctx, actor, PlatformRequest{Name: "Failure", Code: "failed-" + table, InitialAdminEmail: "failure@example.test"}, "failure-key-"+table+"-0001", fixtureSeed)
				if err == nil || v.Tenant.ID != "" {
					t.Fatal("failed transaction reported a provisioning result")
				}
				_, err = pool.Exec(ctx, `DROP TRIGGER reject_provisioning_write ON `+pgx.Identifier{actual}.Sanitize()+`; DROP FUNCTION reject_provisioning_write()`)
				must(err)
				if !reflect.DeepEqual(before, counts()) {
					t.Fatal("rollback left partial provisioning state")
				}
				// A rolled-back key is reusable with the original payload.
				_, err = service.provisionPending(ctx, actor, PlatformRequest{Name: "Failure", Code: "failed-" + table, InitialAdminEmail: "failure@example.test"}, "failure-key-"+table+"-0001", fixtureSeed)
				must(err)
			})
		}
	})
	t.Run("context cancellation rolls back and boundary errors stay closed", func(t *testing.T) {
		before := counts()
		cancelled, stop := context.WithCancel(ctx)
		v, err := service.provisionPending(cancelled, actor, PlatformRequest{Name: "Cancelled", Code: "cancelled", InitialAdminEmail: "cancel@example.test"}, "cancelled-key-0001", func() ([]byte, error) { stop(); return fixtureSeed() })
		if err == nil || v.Tenant.ID != "" || !reflect.DeepEqual(before, counts()) {
			t.Fatal("cancelled operation persisted state")
		}
	})
	t.Run("inflight writes serialize with revocation and suspension", func(t *testing.T) {
		for _, change := range []string{"revocation", "suspension"} {
			t.Run(change, func(t *testing.T) {
				var version int64
				var status string
				must(pool.QueryRow(ctx, `SELECT version,status FROM platform_users WHERE id=$1`, staff.ID).Scan(&version, &status))
				if status != "active" {
					_, err := platformauth.NewOperatorService(platformauth.NewRepository(pool)).SetStatus(ctx, true, staff.ID, "active", version, operator)
					must(err)
				}
				must(platformauth.NewRepository(pool).OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
					var corr string
					if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&corr); err != nil {
						return err
					}
					_, err := tx.Exec(ctx, `DELETE FROM platform_user_roles ur USING platform_roles r WHERE ur.role_id=r.id AND ur.platform_user_id=$1 AND r.code='operator'`, staff.ID)
					if err != nil {
						return err
					}
					return platformauth.AssignRoleTx(ctx, tx, staff.ID, "operator", operator, corr)
				}))
				pair, err := login.Login(ctx, "operator@example.test", "platform-fixture-password")
				must(err)
				identity, err := codec.Validate(pair.AccessToken)
				must(err)
				entered := make(chan struct{})
				release := make(chan struct{})
				var once sync.Once
				unblock := func() { once.Do(func() { close(release) }) }
				defer unblock()
				result := make(chan error, 1)
				req := PlatformRequest{Name: "In flight", Code: "race-" + change, InitialAdminEmail: "race@example.test"}
				key := "inflight-key-" + change
				go func() {
					_, err := service.provisionPending(ctx, identity, req, key, func() ([]byte, error) {
						close(entered)
						select {
						case <-release:
							return fixtureSeed()
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					})
					result <- err
				}()
				select {
				case <-entered:
				case err := <-result:
					t.Fatalf("provisioning did not reach locked seed: %v", translate(err))
				case <-time.After(10 * time.Second):
					t.Fatal("provisioning lock setup timed out")
				}
				tx, err := pool.Begin(ctx)
				must(err)
				defer access.Rollback(tx)
				var pid int
				var corr string
				must(tx.QueryRow(ctx, `SELECT pg_backend_pid(),gen_random_uuid()::text`).Scan(&pid, &corr))
				changed := make(chan error, 1)
				go func() {
					var err error
					if change == "revocation" {
						err = platformauth.RemoveRoleTx(ctx, tx, staff.ID, "operator", operator, corr)
					} else {
						var v int64
						err = tx.QueryRow(ctx, `SELECT version FROM platform_users WHERE id=$1`, staff.ID).Scan(&v)
						if err == nil {
							_, err = platformauth.SetStatusTx(ctx, tx, staff.ID, "suspended", v, operator, corr)
						}
					}
					if err == nil {
						err = tx.Commit(ctx)
					}
					changed <- err
				}()
				waiting := false
				deadline := time.Now().Add(5 * time.Second)
				for time.Now().Before(deadline) {
					var wait string
					must(pool.QueryRow(ctx, `SELECT COALESCE(wait_event_type,'') FROM pg_stat_activity WHERE pid=$1`, pid).Scan(&wait))
					if wait == "Lock" {
						waiting = true
						break
					}
					time.Sleep(5 * time.Millisecond)
				}
				if !waiting {
					t.Fatal("security change was not serialized behind provisioning")
				}
				unblock()
				must(<-result)
				must(<-changed)
				if value, err := service.provisionPending(ctx, identity, req, key, fixtureSeed); err == nil || value.Tenant.ID != "" {
					t.Fatal("revoked/suspended actor replayed metadata")
				}
			})
		}
	})
	t.Run("tenant-scoped invitation and pending-state constraints", func(t *testing.T) {
		other, err := service.provisionPending(ctx, actor, PlatformRequest{Name: "Other", Code: "constraint-other", InitialAdminEmail: "other@example.test"}, "constraints-key-0001", fixtureSeed)
		must(err)
		for _, sql := range []string{`UPDATE tenants SET status='active' WHERE id=$1`, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2)`, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`} {
			tx, err := pool.Begin(ctx)
			must(err)
			if strings.Contains(sql, "status=") {
				_, err = tx.Exec(ctx, sql, pending.Tenant.ID)
			} else if strings.Contains(sql, "role_id") {
				_, err = tx.Exec(ctx, sql, pending.Tenant.ID, legacyUser, pending.RoleID)
			} else {
				_, err = tx.Exec(ctx, sql, pending.Tenant.ID, legacyUser)
			}
			if err == nil {
				err = tx.Commit(ctx)
			} else {
				_ = tx.Rollback(ctx)
			}
			if err == nil {
				t.Fatal("pending onboarding activated or attached user")
			}
		}
		digest, _ := fixtureSeed()
		_, err = pool.Exec(ctx, `INSERT INTO tenant_invitations(tenant_id,role_id,recipient_email,generation,token_hash,created_by_platform_user_id,expires_at) VALUES($1,$2,'recipient@example.test',2,$3,$4,clock_timestamp()+interval '1 day')`, pending.Tenant.ID, other.RoleID, digest, owner.ID)
		if err == nil {
			t.Fatal("cross-tenant invitation role accepted")
		}
		var hash []byte
		must(pool.QueryRow(ctx, `SELECT key_hash FROM platform_idempotency_records WHERE resource_id=$1`, pending.Tenant.ID).Scan(&hash))
		_, err = pool.Exec(ctx, `INSERT INTO platform_idempotency_records(platform_user_id,operation,key_hash,request_fingerprint,response_status,response_body,resource_type,resource_id,expires_at) VALUES($1,'reissue',$2,$2,201,jsonb_build_object('id',($3::uuid)::text),'invitation',$3::uuid,clock_timestamp()+interval '1 day')`, owner.ID, hash, pending.InvitationID)
		must(err)
		_, err = pool.Exec(ctx, `INSERT INTO platform_idempotency_records(platform_user_id,operation,key_hash,request_fingerprint,response_status,response_body,resource_type,resource_id,expires_at) VALUES($1,'provision',$2,$2,201,'{"password":"not-allowed"}','tenant',$3,clock_timestamp()+interval '1 day')`, owner.ID, digest, pending.Tenant.ID)
		if err == nil {
			t.Fatal("credential-bearing or incomplete replay response committed")
		}
	})
	t.Run("expired idempotency metadata never removes tenant or audit history", func(t *testing.T) {
		_, err := pool.Exec(ctx, `UPDATE platform_idempotency_records SET created_at=clock_timestamp()-interval '2 days',expires_at=clock_timestamp()-interval '1 minute' WHERE platform_user_id=$1 AND resource_id=$2`, owner.ID, pending.Tenant.ID)
		must(err)
		value, err := service.provisionPending(ctx, actor, PlatformRequest{Name: "Retried after retention", Code: "after-retention", InitialAdminEmail: "recipient@example.test"}, "pending-request-0001", fixtureSeed)
		must(err)
		if value.Tenant.ID == pending.Tenant.ID {
			t.Fatal("expired key replayed old metadata")
		}
		var retained bool
		must(pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1) AND EXISTS(SELECT 1 FROM platform_audit_logs WHERE target_tenant_id=$1)`, pending.Tenant.ID).Scan(&retained))
		if !retained {
			t.Fatal("metadata retention deleted application history")
		}
	})
}
