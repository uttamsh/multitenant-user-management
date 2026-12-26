package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	tenantauth "github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/invitation"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	auditapi "github.com/uttam/multitenant-user-management/internal/platform/audit/readapi"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	platformtenant "github.com/uttam/multitenant-user-management/internal/platform/tenant"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
	"github.com/uttam/multitenant-user-management/internal/user"
)

func onboardingDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("PLATFORM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PLATFORM_TEST_DATABASE_URL for isolated platform/onboarding HTTP integration")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgxpool.ParseConfig(dsn)
	isolatedMust(t, err)
	if cfg.ConnConfig.Host != "127.0.0.1" && cfg.ConnConfig.Host != "localhost" && cfg.ConnConfig.Host != "::1" {
		t.Fatal("test database must be loopback")
	}
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	isolatedMust(t, err)
	var random [12]byte
	_, err = rand.Read(random[:])
	isolatedMust(t, err)
	schema := "onboarding_test_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+quoted)
	if err != nil {
		admin.Close()
		isolatedMust(t, err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer admin.Close()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Error("owned onboarding schema cleanup failed")
			return
		}
		var remains bool
		if admin.QueryRow(cleanup, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&remains) != nil || remains {
			t.Error("owned onboarding schema remained")
		}
		t.Log("owned onboarding schema cleanup verified")
	})
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.ConnConfig.RuntimeParams["application_name"] = schema
	cfg.MaxConns = 16
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	isolatedMust(t, err)
	t.Cleanup(pool.Close)
	var current string
	isolatedMust(t, pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&current))
	if current != schema {
		t.Fatal("refusing public fallback")
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "migrations", "*.sql"))
	isolatedMust(t, err)
	for _, file := range files {
		b, err := os.ReadFile(file)
		isolatedMust(t, err)
		_, err = pool.Exec(ctx, string(b))
		isolatedMust(t, err)
	}
	isolatedMust(t, database.RequireOnboardingSchema(ctx, pool, time.Second))
	return pool
}
func (f *platformRuntime) pending(t *testing.T, code, email string) provisioning.PendingResult {
	t.Helper()
	return decodeResponse[provisioning.PendingResult](t, f.call(t, "POST", "/api/platform/v1/tenants", f.ownerToken, platformtenant.CreateRequest{Name: code, Code: code, InitialAdminEmail: email}, 201))
}
func (f *platformRuntime) proof(t *testing.T, p provisioning.PendingResult) (string, string) {
	t.Helper()
	raw := f.sink.token(t, p.InvitationID, "invitation")
	w := f.call(t, "POST", "/api/v1/onboarding/invitations/verification-requests", "", invitation.TokenRequest{InvitationToken: raw}, 202)
	var generic map[string]any
	isolatedMust(t, json.Unmarshal(w.Body.Bytes(), &generic))
	if len(generic) != 1 || generic["status"] != "accepted" {
		t.Fatal("verification response disclosed identity/delivery state")
	}
	return raw, f.sink.token(t, p.InvitationID, "mailbox_challenge")
}
func (f *platformRuntime) acceptNew(t *testing.T, p provisioning.PendingResult) tenantauth.TokenPair {
	t.Helper()
	raw, proof := f.proof(t, p)
	f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "New Tenant Owner", Password: onboardingPassword}, 204)
	var email string
	isolatedMust(t, f.pool.QueryRow(f.ctx, `SELECT recipient_email FROM tenant_onboarding WHERE tenant_id=$1`, p.Tenant.ID).Scan(&email))
	return f.tenantLogin(t, email, p.Tenant.Code)
}
func (f *platformRuntime) tenantLogin(t *testing.T, email, code string) tenantauth.TokenPair {
	t.Helper()
	return decodeResponse[tenantauth.TokenPair](t, f.call(t, "POST", "/api/v1/auth/login", "", tenantauth.LoginRequest{Email: email, Password: onboardingPassword, TenantCode: code}, 200))
}
func (f *platformRuntime) metadata(t *testing.T, id string) platformtenant.Metadata {
	t.Helper()
	return decodeResponse[platformtenant.Metadata](t, f.call(t, "GET", "/api/platform/v1/tenants/"+id, f.ownerToken, nil, 200))
}
func (f *platformRuntime) invitation(t *testing.T, tid, id string) invitation.Metadata {
	t.Helper()
	page := decodeResponse[invitation.Page](t, f.call(t, "GET", "/api/platform/v1/tenants/"+tid+"/invitations", f.ownerToken, nil, 200))
	for _, v := range page.Items {
		if v.ID == id {
			return v
		}
	}
	t.Fatal("missing invitation metadata")
	return invitation.Metadata{}
}
func (f *platformRuntime) assertQuery(t *testing.T, query string, args ...any) {
	t.Helper()
	var ok bool
	isolatedMust(t, f.pool.QueryRow(f.ctx, query, args...).Scan(&ok))
	if !ok {
		t.Fatal("database invariant failed")
	}
}
func rejectOnboardingAudit(t *testing.T, pool *pgxpool.Pool, action string, deferred bool) func() {
	t.Helper()
	ctx := context.Background()
	kind := "CREATE TRIGGER"
	timing := "BEFORE INSERT"
	deferSQL := ""
	if deferred {
		kind = "CREATE CONSTRAINT TRIGGER"
		timing = "AFTER INSERT"
		deferSQL = "DEFERRABLE INITIALLY DEFERRED"
	}
	// action is a fixed test constant, never a request value or secret.
	sql := fmt.Sprintf(`CREATE FUNCTION onboarding_reject_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='%s' THEN RAISE EXCEPTION 'test audit rejection'; END IF; RETURN NEW; END $$;%s onboarding_reject_audit %s ON platform_audit_logs %s FOR EACH ROW EXECUTE FUNCTION onboarding_reject_audit()`, action, kind, timing, deferSQL)
	_, err := pool.Exec(ctx, sql)
	isolatedMust(t, err)
	var once sync.Once
	return func() {
		once.Do(func() {
			_, err := pool.Exec(ctx, `DROP TRIGGER onboarding_reject_audit ON platform_audit_logs;DROP FUNCTION onboarding_reject_audit()`)
			isolatedMust(t, err)
		})
	}
}

func TestPostgresPlatformOnboarding(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	pool := onboardingDatabase(t)
	f := newPlatformRuntime(t, pool)
	f.ctx = ctx
	owner, err := platformauth.NewOperatorService(platformauth.NewRepository(pool)).Bootstrap(ctx, platformauth.BootstrapRequest{Approved: true, Email: "owner@example.test", DisplayName: "Isolated Owner", Password: []byte(onboardingPassword), Operator: audit.Operator{Reference: "isolated-stabilization"}})
	isolatedMust(t, err)
	f.ownerID = owner.ID
	pair := decodeResponse[platformauth.TokenPair](t, f.call(t, "POST", "/api/platform/v1/auth/login", "", platformauth.LoginRequest{Email: "owner@example.test", Password: onboardingPassword}, 200))
	f.ownerToken = pair.AccessToken
	f.call(t, "GET", "/health", "", nil, 200)
	f.call(t, "GET", "/ready", "", nil, 200)
	t.Run("new recipient provision accept tenant login isolation and audit", func(t *testing.T) {
		a := f.pending(t, "http-alpha", "alpha@example.test")
		b := f.pending(t, "http-beta", "beta@example.test")
		f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1) AND (SELECT status='suspended' FROM tenants WHERE id=$1)`, a.Tenant.ID)
		f.call(t, "POST", "/api/v1/auth/login", "", tenantauth.LoginRequest{Email: "alpha@example.test", Password: onboardingPassword, TenantCode: "http-alpha"}, 401)
		at, bt := f.acceptNew(t, a), f.acceptNew(t, b)
		f.call(t, "GET", "/api/v1/users", at.AccessToken, nil, 200)
		created := decodeResponse[user.User](t, f.call(t, "POST", "/api/v1/users", at.AccessToken, user.CreateRequest{Email: "ordinary@example.test", FullName: "Ordinary", Password: onboardingPassword}, 201))
		f.call(t, "GET", "/api/v1/users/"+created.ID, bt.AccessToken, nil, 404)
		ordinary := f.tenantLogin(t, "ordinary@example.test", "http-alpha")
		f.call(t, "GET", "/api/v1/users", ordinary.AccessToken, nil, 403)
		f.call(t, "GET", "/api/platform/v1/tenants", at.AccessToken, nil, 401)
		f.call(t, "GET", "/api/v1/users", f.ownerToken, nil, 401)
		f.call(t, "GET", "/api/platform/v1/tenants/"+a.Tenant.ID+"/invitations/"+b.InvitationID, f.ownerToken, nil, 405)
		f.call(t, "DELETE", "/api/platform/v1/tenants/"+a.Tenant.ID+"/invitations/"+b.InvitationID, f.ownerToken, invitation.RevokeRequest{ExpectedVersion: 1, ReasonCode: "security"}, 404)
		events := decodeResponse[auditapi.Page](t, f.call(t, "GET", "/api/platform/v1/audit-logs?tenant_id="+a.Tenant.ID+"&action=platform.invitation.accept", f.ownerToken, nil, 200))
		if events.Total != 1 || len(events.Items) != 1 || events.Items[0].ActorKind != "recipient" || events.Items[0].ActorUserID == nil || events.Items[0].TargetID == nil || *events.Items[0].TargetID != a.InvitationID {
			t.Fatal("recipient audit attribution missing")
		}
		id, err := f.tenantTokens.Validate(at.AccessToken)
		isolatedMust(t, err)
		if *events.Items[0].ActorUserID != id.UserID {
			t.Fatal("invented audit actor")
		}
		f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM tenant_users WHERE user_id=$1)`, owner.ID)
		f.sink.mu.Lock()
		uncommitted := f.sink.uncommitted
		f.sink.mu.Unlock()
		if uncommitted {
			t.Fatal("delivery preceded commit")
		}
	})
	t.Run("existing identity joins without profile overwrite and proofs are single use", func(t *testing.T) {
		p := f.pending(t, "http-existing", "alpha@example.test")
		raw, proof := f.proof(t, p)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "Overwrite", Password: onboardingPassword}, 409)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-existing", "", invitation.AcceptExisting{InvitationToken: raw, VerificationToken: proof, Password: "incorrect-password"}, 401)
		before := f.tenantLogin(t, "alpha@example.test", "http-alpha")
		id, err := f.tenantTokens.Validate(before.AccessToken)
		isolatedMust(t, err)
		var oldHash string
		isolatedMust(t, pool.QueryRow(ctx, `SELECT password_hash FROM users WHERE id=$1`, id.UserID).Scan(&oldHash))
		req := invitation.AcceptExisting{InvitationToken: raw, VerificationToken: proof, Password: onboardingPassword}
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-existing", "", req, 204)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-existing", "", req, 401)
		f.assertQuery(t, `SELECT password_hash=$2 AND full_name='New Tenant Owner' FROM users WHERE id=$1`, id.UserID, oldHash)
		joined := f.tenantLogin(t, "alpha@example.test", p.Tenant.Code)
		otherID, err := f.tenantTokens.Validate(joined.AccessToken)
		isolatedMust(t, err)
		if otherID.UserID != id.UserID || otherID.TenantID == id.TenantID {
			t.Fatal("identity membership binding changed")
		}
	})
	t.Run("idempotency concurrent duplicates and conflict do not redeliver", func(t *testing.T) {
		req := platformtenant.CreateRequest{Name: "Idempotent", Code: "http-idempotent", InitialAdminEmail: "idem@example.test"}
		key := "same-provisioning-key-0001"
		var wg sync.WaitGroup
		var failures atomic.Int32
		ids := make(chan string, 4)
		before := f.sink.count()
		for range 4 {
			wg.Go(func() {
				w := f.request("POST", "/api/platform/v1/tenants", f.ownerToken, req, key)
				if w.Code != 201 {
					failures.Add(1)
					return
				}
				var p provisioning.PendingResult
				if json.Unmarshal(w.Body.Bytes(), &p) != nil {
					failures.Add(1)
					return
				}
				ids <- p.Tenant.ID
			})
		}
		wg.Wait()
		close(ids)
		if failures.Load() != 0 || f.sink.count() != before+1 {
			t.Fatal("concurrent replay failed or resent delivery")
		}
		id := ""
		for next := range ids {
			if id != "" && next != id {
				t.Fatal("idempotency created duplicate tenants")
			}
			id = next
		}
		req.Name = "Changed"
		f.call(t, "POST", "/api/platform/v1/tenants", f.ownerToken, req, 409, key)
		req.Name = "Idempotent"
		f.call(t, "POST", "/api/platform/v1/tenants", f.ownerToken, req, 409, "different-provision-key-0002")
	})
	t.Run("capability binding malformed input version and pagination", func(t *testing.T) {
		p := f.pending(t, "http-binding", "bind@example.test")
		q := f.pending(t, "http-other-binding", "other-bind@example.test")
		raw, proof := f.proof(t, p)
		_, otherProof := f.proof(t, q)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: otherProof, FullName: "No", Password: onboardingPassword}, 401)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", map[string]any{"invitation_token": raw, "verification_token": proof, "full_name": "No", "password": onboardingPassword, "tenant_id": q.Tenant.ID}, 400)
		f.call(t, "POST", "/api/v1/onboarding/invitations/inspect", "", invitation.TokenRequest{InvitationToken: "malformed"}, 401)
		f.call(t, "POST", "/api/v1/onboarding/invitations/inspect", "", `{"invitation_token":`, 400)
		for _, path := range []string{"/api/platform/v1/tenants?page_size=101", "/api/platform/v1/tenants?page=0", "/api/platform/v1/tenants?q=a&q=b", "/api/platform/v1/tenants?tenant_id=ignored", "/api/platform/v1/audit-logs?from=bad", "/api/platform/v1/audit-logs?action=unsupported", "/api/platform/v1/audit-logs?from=2020-01-01T00:00:00Z&to=2021-01-01T00:00:00Z"} {
			f.call(t, "GET", path, f.ownerToken, nil, 400)
		}
		f.call(t, "GET", "/api/platform/v1/tenants/not-a-uuid", f.ownerToken, nil, 400)
		list := decodeResponse[platformtenant.Page](t, f.call(t, "GET", "/api/platform/v1/tenants?code=http-binding&page_size=1", f.ownerToken, nil, 200))
		if list.Total != 1 || len(list.Items) != 1 || list.Items[0].ID != p.Tenant.ID {
			t.Fatal("tenant filter/pagination not applied")
		}
		meta := f.metadata(t, p.Tenant.ID)
		f.call(t, "PATCH", "/api/platform/v1/tenants/"+p.Tenant.ID, f.ownerToken, platformtenant.UpdateRequest{Name: "Renamed", ExpectedUpdatedAt: meta.UpdatedAt}, 200)
		f.call(t, "PATCH", "/api/platform/v1/tenants/"+p.Tenant.ID, f.ownerToken, platformtenant.UpdateRequest{Name: "Stale", ExpectedUpdatedAt: meta.UpdatedAt}, 409)
	})
	testOnboardingFailureCases(t, f)
	testOnboardingLifecycle(t, f)
	testOnboardingConcurrency(t, f)
	testPlatformLiveAuthority(t, f)
	t.Run("database errors fail closed", func(t *testing.T) {
		pool.Close()
		f.call(t, "POST", "/api/platform/v1/auth/login", "", platformauth.LoginRequest{Email: "owner@example.test", Password: onboardingPassword}, 503)
		f.call(t, "GET", "/api/platform/v1/tenants", f.ownerToken, nil, 500)
		f.call(t, "GET", "/ready", "", nil, 503)
	})
}
