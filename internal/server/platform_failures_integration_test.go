package server

import (
	"context"
	"fmt"
	"testing"

	"github.com/uttam/multitenant-user-management/internal/identityproof"
	"github.com/uttam/multitenant-user-management/internal/invitation"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	platformtenant "github.com/uttam/multitenant-user-management/internal/platform/tenant"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
)

func testOnboardingFailureCases(t *testing.T, f *platformRuntime) {
	for _, deferred := range []bool{false, true} {
		t.Run(fmt.Sprintf("acceptance audit rollback deferred=%t", deferred), func(t *testing.T) {
			code := "http-rollback-immediate"
			if deferred {
				code = "http-rollback-commit"
			}
			email := code + "@example.test"
			p := f.pending(t, code, email)
			raw, proof := f.proof(t, p)
			restore := rejectOnboardingAudit(t, f.pool, "platform.invitation.accept", deferred)
			defer restore()
			req := invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "Rollback", Password: onboardingPassword}
			f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", req, 500)
			restore()
			f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM users WHERE email=$2) AND NOT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1) AND NOT EXISTS(SELECT 1 FROM user_roles WHERE tenant_id=$1) AND (SELECT state='pending_admin' FROM tenant_onboarding WHERE tenant_id=$1) AND (SELECT accepted_at IS NULL FROM tenant_invitations WHERE id=$3) AND EXISTS(SELECT 1 FROM invitation_verifications WHERE invitation_id=$3 AND consumed_at IS NULL AND revoked_at IS NULL)`, p.Tenant.ID, email, p.InvitationID)
			f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", req, 204)
			// Neither credentials nor capabilities may appear in audit/replay/delivery metadata.
			for _, secret := range []string{raw, proof, onboardingPassword} {
				f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM platform_audit_logs a WHERE strpos(to_jsonb(a)::text,$1)>0) AND NOT EXISTS(SELECT 1 FROM audit_logs a WHERE strpos(to_jsonb(a)::text,$1)>0) AND NOT EXISTS(SELECT 1 FROM platform_idempotency_records a WHERE strpos(to_jsonb(a)::text,$1)>0) AND NOT EXISTS(SELECT 1 FROM invitation_delivery_attempts a WHERE strpos(to_jsonb(a)::text,$1)>0)`, secret)
			}
		})
		t.Run(fmt.Sprintf("provisioning audit rollback deferred=%t", deferred), func(t *testing.T) {
			code := "http-provision-rollback"
			action := "platform.role_permission.assign"
			if deferred {
				code = "http-provision-commit"
				action = "platform.invitation.issue"
			}
			before := f.sink.count()
			restore := rejectOnboardingAudit(t, f.pool, action, deferred)
			defer restore()
			req := platformtenant.CreateRequest{Name: code, Code: code, InitialAdminEmail: code + "@example.test"}
			f.call(t, "POST", "/api/platform/v1/tenants", f.ownerToken, req, 500)
			restore()
			f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM tenants WHERE code=$1)`, code)
			if f.sink.count() != before {
				t.Fatal("failed provisioning delivered an uncommitted capability")
			}
			f.call(t, "POST", "/api/platform/v1/tenants", f.ownerToken, req, 201)
		})
	}
	t.Run("delivery failure and lost receipt preserve stable replay", func(t *testing.T) {
		f.sink.mu.Lock()
		f.sink.fail = true
		f.sink.mu.Unlock()
		p := f.pending(t, "http-delivery-failure", "delivery@example.test")
		f.sink.mu.Lock()
		f.sink.fail = false
		f.sink.mu.Unlock()
		meta := f.invitation(t, p.Tenant.ID, p.InvitationID)
		if meta.DeliveryState != "unknown" {
			t.Fatalf("unconfirmed delivery state %q", meta.DeliveryState)
		}
		before := f.sink.count()
		again := f.pending(t, "http-delivery-failure", "delivery@example.test")
		if again.InvitationID != p.InvitationID || again.DeliveryState != "pending" || f.sink.count() != before {
			t.Fatal("replay changed response or resent capability")
		}
		_, err := f.pool.Exec(f.ctx, `UPDATE invitation_delivery_attempts SET state='pending',finished_at=NULL,created_at=clock_timestamp()-interval '11 minutes' WHERE invitation_id=$1`, p.InvitationID)
		isolatedMust(t, err)
		if f.invitation(t, p.Tenant.ID, p.InvitationID).DeliveryState != "manual_required" {
			t.Fatal("lost receipt not exposed as manual recovery")
		}
	})

	t.Run("receipt audit failure cannot roll back committed provisioning", func(t *testing.T) {
		restore := rejectOnboardingAudit(t, f.pool, "platform.invitation.delivery", false)
		defer restore()
		p := f.pending(t, "http-receipt-audit", "receipt-audit@example.test")
		restore()
		f.assertQuery(t, `SELECT state='pending' AND finished_at IS NULL FROM invitation_delivery_attempts WHERE invitation_id=$1`, p.InvitationID)
		before := f.sink.count()
		again := f.pending(t, "http-receipt-audit", "receipt-audit@example.test")
		if again.InvitationID != p.InvitationID || f.sink.count() != before {
			t.Fatal("receipt failure caused replay/redelivery inconsistency")
		}
	})
	t.Run("cancelled provisioning has no effects", func(t *testing.T) {
		ctx, cancel := context.WithCancel(f.ctx)
		cancel()
		before := f.sink.count()
		result, err := f.provision.ProvisionPlatform(ctx, platformIdentity(t, f), provisioning.PlatformRequest{Name: "Cancelled", Code: "http-cancelled", InitialAdminEmail: "cancelled@example.test"}, "cancelled-provision-key-01")
		if err == nil || result.Tenant.ID != "" || f.sink.count() != before {
			t.Fatal("cancelled provisioning returned success or delivered")
		}
		f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM tenants WHERE code='http-cancelled')`)
	})
	t.Run("revocation reissue bindings and expiration", func(t *testing.T) {
		p := f.pending(t, "http-reissue", "reissue@example.test")
		raw, proof := f.proof(t, p)
		path := "/api/platform/v1/tenants/" + p.Tenant.ID + "/invitations/" + p.InvitationID
		f.call(t, "POST", path+"/reissue", f.ownerToken, invitation.ReissueRequest{ExpectedVersion: 2}, 409)
		next := decodeResponse[invitation.Metadata](t, f.call(t, "POST", path+"/reissue", f.ownerToken, invitation.ReissueRequest{ExpectedVersion: 1}, 201))
		f.call(t, "POST", "/api/v1/onboarding/invitations/inspect", "", invitation.TokenRequest{InvitationToken: raw}, 401)
		newRaw := f.sink.token(t, next.ID, "invitation")
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: newRaw, VerificationToken: proof, FullName: "No", Password: onboardingPassword}, 401)
		before := f.sink.count()
		f.call(t, "POST", path+"/reissue", f.ownerToken, invitation.ReissueRequest{ExpectedVersion: 1}, 201)
		if f.sink.count() != before {
			t.Fatal("reissue replay redelivered")
		}
		f.call(t, "DELETE", "/api/platform/v1/tenants/"+p.Tenant.ID+"/invitations/"+next.ID, f.ownerToken, invitation.RevokeRequest{ExpectedVersion: next.Version, ReasonCode: "security"}, 204)
		f.call(t, "POST", "/api/v1/onboarding/invitations/inspect", "", invitation.TokenRequest{InvitationToken: newRaw}, 401)
		expired, hash, err := identityproof.Mint("ti1_")
		isolatedMust(t, err)
		_, err = f.pool.Exec(f.ctx, `INSERT INTO tenant_invitations(tenant_id,role_id,recipient_email,generation,token_hash,created_by_platform_user_id,created_at,expires_at) SELECT tenant_id,role_id,recipient_email,3,$2,created_by_platform_user_id,clock_timestamp()-interval '2 hours',clock_timestamp()-interval '1 hour' FROM tenant_invitations WHERE id=$1`, next.ID, hash)
		isolatedMust(t, err)
		f.call(t, "POST", "/api/v1/onboarding/invitations/inspect", "", invitation.TokenRequest{InvitationToken: expired}, 401)
	})
	t.Run("expired challenge cannot activate", func(t *testing.T) {
		p := f.pending(t, "http-expired-proof", "expired-proof@example.test")
		raw, proof := f.proof(t, p)
		_, err := f.pool.Exec(f.ctx, `UPDATE invitation_verifications SET created_at=clock_timestamp()-interval '2 hours',expires_at=clock_timestamp()-interval '1 hour' WHERE invitation_id=$1`, p.InvitationID)
		isolatedMust(t, err)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "No", Password: onboardingPassword}, 401)
	})
	t.Run("altered administrator template fails closed", func(t *testing.T) {
		p := f.pending(t, "http-template", "template@example.test")
		raw, proof := f.proof(t, p)
		_, err := f.pool.Exec(f.ctx, `DELETE FROM role_permissions WHERE tenant_id=$1 AND role_id=$2 AND permission_id=(SELECT id FROM permissions WHERE resource='user' AND action='read')`, p.Tenant.ID, p.RoleID)
		isolatedMust(t, err)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "No", Password: onboardingPassword}, 409)
		f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1) AND (SELECT state='pending_admin' FROM tenant_onboarding WHERE tenant_id=$1)`, p.Tenant.ID)
	})
}
func platformIdentity(t *testing.T, f *platformRuntime) platformauth.Identity {
	t.Helper()
	id, err := f.tokens.Validate(f.ownerToken)
	isolatedMust(t, err)
	return id
}
