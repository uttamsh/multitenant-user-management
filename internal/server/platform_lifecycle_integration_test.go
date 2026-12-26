package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/access"
	tenantauth "github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/invitation"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	platformtenant "github.com/uttam/multitenant-user-management/internal/platform/tenant"
	"golang.org/x/crypto/bcrypt"
)

func testOnboardingLifecycle(t *testing.T, f *platformRuntime) {
	t.Run("suspension rollback and same JWT never revives", func(t *testing.T) {
		p := f.pending(t, "http-lifecycle", "lifecycle@example.test")
		pair := f.acceptNew(t, p)
		before := f.metadata(t, p.Tenant.ID)
		var epoch int64
		isolatedMust(t, f.pool.QueryRow(f.ctx, `SELECT authentication_epoch FROM tenants WHERE id=$1`, p.Tenant.ID).Scan(&epoch))
		req := platformtenant.LifecycleRequest{ExpectedUpdatedAt: before.UpdatedAt, ReasonCode: "security"}
		restore := rejectOnboardingAudit(t, f.pool, "platform.tenant.suspend", true)
		defer restore()
		f.call(t, "POST", "/api/platform/v1/tenants/"+p.Tenant.ID+"/suspend", f.ownerToken, req, 500)
		restore()
		f.assertQuery(t, `SELECT (SELECT authentication_epoch=$2 AND status='active' FROM tenants WHERE id=$1) AND EXISTS(SELECT 1 FROM refresh_tokens WHERE tenant_id=$1 AND token_hash=$3 AND revoked_at IS NULL)`, p.Tenant.ID, epoch, tenantauth.HashRefresh(pair.RefreshToken))
		suspended := decodeResponse[platformtenant.Metadata](t, f.call(t, "POST", "/api/platform/v1/tenants/"+p.Tenant.ID+"/suspend", f.ownerToken, req, 200))
		f.assertQuery(t, `SELECT authentication_epoch=$2+1 AND status='suspended' FROM tenants WHERE id=$1`, p.Tenant.ID, epoch)
		f.call(t, "GET", "/api/v1/users", pair.AccessToken, nil, 403)
		f.call(t, "POST", "/api/v1/auth/refresh", "", tenantauth.RefreshRequest{RefreshToken: pair.RefreshToken}, 401)
		f.call(t, "POST", "/api/platform/v1/tenants/"+p.Tenant.ID+"/reactivate", f.ownerToken, platformtenant.LifecycleRequest{ExpectedUpdatedAt: suspended.UpdatedAt, ReasonCode: "administrative"}, 200)
		f.call(t, "GET", "/api/v1/users", pair.AccessToken, nil, 401)
		f.call(t, "POST", "/api/v1/auth/refresh", "", tenantauth.RefreshRequest{RefreshToken: pair.RefreshToken}, 401)
		fresh := f.tenantLogin(t, "lifecycle@example.test", p.Tenant.Code)
		id, err := f.tenantTokens.Validate(fresh.AccessToken)
		isolatedMust(t, err)
		if id.AuthEpoch != epoch+1 {
			t.Fatal("reactivation reset epoch")
		}
		f.call(t, "GET", "/api/v1/users", fresh.AccessToken, nil, 200)
	})
	t.Run("pending suspension blocks proofs and cannot reactivate", func(t *testing.T) {
		p := f.pending(t, "http-blocked", "blocked@example.test")
		raw, proof := f.proof(t, p)
		meta := f.metadata(t, p.Tenant.ID)
		path := "/api/platform/v1/tenants/" + p.Tenant.ID
		f.call(t, "POST", path+"/reactivate", f.ownerToken, platformtenant.LifecycleRequest{ExpectedUpdatedAt: meta.UpdatedAt, ReasonCode: "administrative"}, 409)
		f.call(t, "POST", path+"/suspend", f.ownerToken, platformtenant.LifecycleRequest{ExpectedUpdatedAt: meta.UpdatedAt, ReasonCode: "security"}, 200)
		f.assertQuery(t, `SELECT administratively_blocked AND state='pending_admin' AND (SELECT authentication_epoch=1 FROM tenants WHERE id=$1) FROM tenant_onboarding WHERE tenant_id=$1`, p.Tenant.ID)
		f.call(t, "POST", "/api/v1/onboarding/invitations/inspect", "", invitation.TokenRequest{InvitationToken: raw}, 401)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "No", Password: onboardingPassword}, 401)
		meta = f.metadata(t, p.Tenant.ID)
		f.call(t, "POST", path+"/reactivate", f.ownerToken, platformtenant.LifecycleRequest{ExpectedUpdatedAt: meta.UpdatedAt, ReasonCode: "administrative"}, 409)
		inv := f.invitation(t, p.Tenant.ID, p.InvitationID)
		f.call(t, "POST", path+"/invitations/"+p.InvitationID+"/reissue", f.ownerToken, invitation.ReissueRequest{ExpectedVersion: inv.Version}, 409)
	})
	t.Run("startup rejects disabled onboarding protections", func(t *testing.T) {
		for _, ddl := range []string{`ALTER TABLE tenant_onboarding DISABLE TRIGGER onboarding_completed_state`, `ALTER TABLE tenant_invitations DISABLE TRIGGER tenant_invitations_identity`, `ALTER TABLE invitation_verifications ALTER COLUMN token_hash DROP NOT NULL`} {
			tx, err := f.pool.Begin(f.ctx)
			isolatedMust(t, err)
			defer access.Rollback(tx)
			_, err = tx.Exec(f.ctx, ddl)
			isolatedMust(t, err)
			if database.RequireOnboardingSchema(f.ctx, tx, time.Second) == nil {
				t.Error("unsafe onboarding schema accepted")
			}
			isolatedMust(t, tx.Rollback(f.ctx))
		}
		isolatedMust(t, database.RequireOnboardingSchema(f.ctx, f.pool, time.Second))
	})
}
func testPlatformLiveAuthority(t *testing.T, f *platformRuntime) {
	t.Run("ordinary staff permission grant removal suspension refresh logout", func(t *testing.T) {
		operator := audit.Operator{Reference: "isolated-stabilization"}
		repo := platformauth.NewRepository(f.pool)
		hash, err := bcrypt.GenerateFromPassword([]byte(onboardingPassword), bcrypt.DefaultCost)
		isolatedMust(t, err)
		var member platformauth.User
		isolatedMust(t, repo.OperatorTransaction(f.ctx, operator, func(tx pgx.Tx) error {
			var correlation string
			if err := tx.QueryRow(f.ctx, `SELECT gen_random_uuid()::text`).Scan(&correlation); err != nil {
				return err
			}
			var err error
			member, err = platformauth.CreateUserTx(f.ctx, tx, platformauth.CreateUser{Email: "staff-member@example.test", DisplayName: "Member", PasswordHash: hash}, operator, correlation)
			return err
		}))
		login := func() platformauth.TokenPair {
			return decodeResponse[platformauth.TokenPair](t, f.call(t, "POST", "/api/platform/v1/auth/login", "", platformauth.LoginRequest{Email: member.Email, Password: onboardingPassword}, 200))
		}
		pair := login()
		f.call(t, "GET", "/api/platform/v1/me", pair.AccessToken, nil, 200)
		f.call(t, "GET", "/api/platform/v1/tenants", pair.AccessToken, nil, 403)
		f.call(t, "GET", "/api/platform/v1/audit-logs", pair.AccessToken, nil, 403)
		change := func(grant bool) {
			isolatedMust(t, repo.OperatorTransaction(f.ctx, operator, func(tx pgx.Tx) error {
				var correlation string
				if err := tx.QueryRow(f.ctx, `SELECT gen_random_uuid()::text`).Scan(&correlation); err != nil {
					return err
				}
				if grant {
					return platformauth.AssignRoleTx(f.ctx, tx, member.ID, "auditor", operator, correlation)
				}
				return platformauth.RemoveRoleTx(f.ctx, tx, member.ID, "auditor", operator, correlation)
			}))
		}
		change(true)
		f.call(t, "GET", "/api/platform/v1/tenants", pair.AccessToken, nil, 200)
		f.call(t, "GET", "/api/platform/v1/audit-logs", pair.AccessToken, nil, 200)
		f.call(t, "POST", "/api/platform/v1/tenants", pair.AccessToken, platformtenant.CreateRequest{Name: "No", Code: "not-authorized", InitialAdminEmail: "no@example.test"}, 403)
		change(false)
		f.call(t, "GET", "/api/platform/v1/tenants", pair.AccessToken, nil, 403)
		f.call(t, "GET", "/api/platform/v1/audit-logs", pair.AccessToken, nil, 403)
		rotated := decodeResponse[platformauth.TokenPair](t, f.call(t, "POST", "/api/platform/v1/auth/refresh", "", platformauth.RefreshRequest{RefreshToken: pair.RefreshToken}, 200))
		f.call(t, "POST", "/api/platform/v1/auth/refresh", "", platformauth.RefreshRequest{RefreshToken: pair.RefreshToken}, 401)
		f.call(t, "GET", "/api/platform/v1/me", rotated.AccessToken, nil, 401)
		pair = login()
		f.call(t, "POST", "/api/platform/v1/auth/logout", "", platformauth.RefreshRequest{RefreshToken: pair.RefreshToken}, 204)
		f.call(t, "GET", "/api/platform/v1/me", pair.AccessToken, nil, 401)
		pair = login()
		ops := platformauth.NewOperatorService(repo)
		member, err = ops.SetStatus(f.ctx, true, member.ID, "suspended", member.Version, operator)
		isolatedMust(t, err)
		f.call(t, "GET", "/api/platform/v1/me", pair.AccessToken, nil, 403)
		_, err = ops.SetStatus(f.ctx, true, member.ID, "active", member.Version, operator)
		isolatedMust(t, err)
		f.call(t, "GET", "/api/platform/v1/me", pair.AccessToken, nil, 401)
		f.call(t, "GET", "/api/platform/v1/tenants", f.ownerToken, nil, 200)
	})
	t.Run("platform and tenant equal UUIDs do not share authority", func(t *testing.T) {
		hash, err := bcrypt.GenerateFromPassword([]byte(onboardingPassword), bcrypt.MinCost)
		isolatedMust(t, err)
		_, err = f.pool.Exec(f.ctx, `INSERT INTO users(id,email,full_name,password_hash) VALUES($1,'staff-collision@example.test','Collision',$2)`, f.ownerID, string(hash))
		isolatedMust(t, err)
		f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM tenant_users WHERE user_id=$1)`, f.ownerID)
		f.call(t, "GET", "/api/v1/users", f.ownerToken, nil, 401)
	})
	t.Run("audit metadata and filters reject secrets", func(t *testing.T) {
		_, err := f.pool.Exec(f.ctx, `INSERT INTO platform_audit_logs(actor_kind,action,target_type,correlation_id,metadata) VALUES('system','platform.invitation.delivery','invitation',gen_random_uuid(),'{"password":"fixture-sensitive","provider_ref":"fixture-sensitive","source":"fixture-sensitive","delivery_state":"unknown"}')`)
		isolatedMust(t, err)
		w := f.call(t, "GET", "/api/platform/v1/audit-logs?page_size=100", f.ownerToken, nil, 200)
		if strings.Contains(w.Body.String(), "fixture-sensitive") {
			t.Fatal("audit retrieval exposed nonallowlisted metadata")
		}
	})
}

func waitOnboardingLock(t *testing.T, ctx context.Context, f *platformRuntime, pattern string) {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		var waiting bool
		isolatedMust(t, f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=current_schema() AND wait_event_type='Lock' AND query LIKE $1)`, pattern).Scan(&waiting))
		if waiting {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("request did not reach controlled database lock")
}
