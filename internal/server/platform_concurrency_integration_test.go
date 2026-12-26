package server

import (
	"sync"
	"sync/atomic"
	"testing"

	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/invitation"
	platformtenant "github.com/uttam/multitenant-user-management/internal/platform/tenant"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
	"golang.org/x/crypto/bcrypt"
)

func testOnboardingConcurrency(t *testing.T, f *platformRuntime) {
	t.Run("concurrent acceptance has exactly one winner", func(t *testing.T) {
		p := f.pending(t, "http-accept-race", "accept-race@example.test")
		raw, proof := f.proof(t, p)
		var ok, denied, other atomic.Int32
		var wg sync.WaitGroup
		req := invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "Winner", Password: onboardingPassword}
		for range 6 {
			wg.Go(func() {
				switch f.request("POST", "/api/v1/onboarding/invitations/accept-new", "", req).Code {
				case 204:
					ok.Add(1)
				case 401:
					denied.Add(1)
				default:
					other.Add(1)
				}
			})
		}
		wg.Wait()
		if ok.Load() != 1 || denied.Load() != 5 || other.Load() != 0 {
			t.Fatal("concurrent acceptance did not consume once")
		}
		f.assertQuery(t, `SELECT count(*)=1 FROM tenant_users WHERE tenant_id=$1`, p.Tenant.ID)
	})
	t.Run("concurrent global email creation never silently attaches identity", func(t *testing.T) {
		a := f.pending(t, "http-global-race-a", "global-race@example.test")
		b := f.pending(t, "http-global-race-b", "global-race@example.test")
		ar, ap := f.proof(t, a)
		br, bp := f.proof(t, b)
		results := make(chan struct {
			p          provisioning.PendingResult
			raw, proof string
			status     int
		}, 2)
		for _, c := range []struct {
			p          provisioning.PendingResult
			raw, proof string
		}{{a, ar, ap}, {b, br, bp}} {
			go func() {
				w := f.request("POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: c.raw, VerificationToken: c.proof, FullName: "Winner", Password: onboardingPassword})
				results <- struct {
					p          provisioning.PendingResult
					raw, proof string
					status     int
				}{c.p, c.raw, c.proof, w.Code}
			}()
		}
		ok, conflict := 0, 0
		for range 2 {
			r := <-results
			if r.status == 204 {
				ok++
			} else if r.status == 409 {
				conflict++
				f.call(t, "POST", "/api/v1/onboarding/invitations/accept-existing", "", invitation.AcceptExisting{InvitationToken: r.raw, VerificationToken: r.proof, Password: onboardingPassword}, 401)
			} else {
				t.Fatalf("global identity race returned %d", r.status)
			}
		}
		if ok != 1 || conflict != 1 {
			t.Fatal("global identity race duplicated/attached a user")
		}
		f.assertQuery(t, `SELECT count(*)=1 FROM users WHERE email='global-race@example.test'`)
	})
	t.Run("concurrent revoke or acceptance is atomic", func(t *testing.T) {
		p := f.pending(t, "http-revoke-race", "revoke-race@example.test")
		raw, proof := f.proof(t, p)
		accepted, revoked := make(chan int, 1), make(chan int, 1)
		go func() {
			accepted <- f.request("POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "Race", Password: onboardingPassword}).Code
		}()
		go func() {
			revoked <- f.request("DELETE", "/api/platform/v1/tenants/"+p.Tenant.ID+"/invitations/"+p.InvitationID, f.ownerToken, invitation.RevokeRequest{ExpectedVersion: 1, ReasonCode: "security"}).Code
		}()
		a, r := <-accepted, <-revoked
		if !((a == 204 && r == 409) || (a == 401 && r == 204)) {
			t.Fatal("revoke/accept race had an invalid outcome")
		}
		f.assertQuery(t, `SELECT (accepted_at IS NULL)<>(revoked_at IS NULL) FROM tenant_invitations WHERE id=$1`, p.InvitationID)
	})

	t.Run("reissue or acceptance cannot mix generations", func(t *testing.T) {
		p := f.pending(t, "http-reissue-race", "reissue-race@example.test")
		raw, proof := f.proof(t, p)
		accepted, reissued := make(chan int, 1), make(chan int, 1)
		go func() {
			accepted <- f.request("POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "Race", Password: onboardingPassword}).Code
		}()
		go func() {
			reissued <- f.request("POST", "/api/platform/v1/tenants/"+p.Tenant.ID+"/invitations/"+p.InvitationID+"/reissue", f.ownerToken, invitation.ReissueRequest{ExpectedVersion: 1}).Code
		}()
		a, r := <-accepted, <-reissued
		if !((a == 204 && r == 409) || (a == 401 && r == 201)) {
			t.Fatal("reissue/accept race mixed capability generations")
		}
	})
	t.Run("suspension or acceptance remains blocked after status retry", func(t *testing.T) {
		p := f.pending(t, "http-suspend-race", "suspend-race@example.test")
		raw, proof := f.proof(t, p)
		meta := f.metadata(t, p.Tenant.ID)
		accepted, suspended := make(chan int, 1), make(chan int, 1)
		go func() {
			accepted <- f.request("POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "Race", Password: onboardingPassword}).Code
		}()
		go func() {
			suspended <- f.request("POST", "/api/platform/v1/tenants/"+p.Tenant.ID+"/suspend", f.ownerToken, platformtenant.LifecycleRequest{ExpectedUpdatedAt: meta.UpdatedAt, ReasonCode: "security"}).Code
		}()
		a, r := <-accepted, <-suspended
		if !((a == 204 && r == 409) || (a == 401 && r == 200)) {
			t.Fatal("suspend/accept race bypassed lifecycle version check")
		}
		if r == 409 {
			latest := f.metadata(t, p.Tenant.ID)
			f.call(t, "POST", "/api/platform/v1/tenants/"+p.Tenant.ID+"/suspend", f.ownerToken, platformtenant.LifecycleRequest{ExpectedUpdatedAt: latest.UpdatedAt, ReasonCode: "security"}, 200)
		}
		f.assertQuery(t, `SELECT status='suspended' FROM tenants WHERE id=$1`, p.Tenant.ID)
		f.call(t, "POST", "/api/v1/onboarding/invitations/inspect", "", invitation.TokenRequest{InvitationToken: raw}, 401)
	})
	t.Run("password and email snapshot changes suppress acceptance", func(t *testing.T) {
		p := f.pending(t, "http-credential-snapshot", "alpha@example.test")
		raw, proof := f.proof(t, p)
		var uid, hash, email string
		isolatedMust(t, f.pool.QueryRow(f.ctx, `SELECT id::text,password_hash,email FROM users WHERE email='alpha@example.test'`).Scan(&uid, &hash, &email))
		changed, err := bcrypt.GenerateFromPassword([]byte("replacement-password-for-test"), bcrypt.MinCost)
		isolatedMust(t, err)
		for _, column := range []string{"password_hash", "email"} {
			tx, err := f.pool.Begin(f.ctx)
			isolatedMust(t, err)
			defer access.Rollback(tx)
			var id string
			isolatedMust(t, tx.QueryRow(f.ctx, `SELECT id::text FROM users WHERE id=$1 FOR UPDATE`, uid).Scan(&id))
			done := make(chan int, 1)
			go func() {
				done <- f.request("POST", "/api/v1/onboarding/invitations/accept-existing", "", invitation.AcceptExisting{InvitationToken: raw, VerificationToken: proof, Password: onboardingPassword}).Code
			}()
			waitOnboardingLock(t, f.ctx, f, `SELECT id::text,email,password_hash%FOR UPDATE`)
			if column == "password_hash" {
				_, err = tx.Exec(f.ctx, `UPDATE users SET password_hash=$2 WHERE id=$1`, uid, string(changed))
			} else {
				_, err = tx.Exec(f.ctx, `UPDATE users SET email='renamed-snapshot@example.test' WHERE id=$1`, uid)
			}
			isolatedMust(t, err)
			isolatedMust(t, tx.Commit(f.ctx))
			if status := <-done; status != 401 {
				t.Fatal("changed global identity snapshot accepted")
			}
			_, err = f.pool.Exec(f.ctx, `UPDATE users SET password_hash=$2,email=$3 WHERE id=$1`, uid, hash, email)
			isolatedMust(t, err)
			f.assertQuery(t, `SELECT NOT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1)`, p.Tenant.ID)
		}
	})
	t.Run("deleted global identity is never registered or restored", func(t *testing.T) {
		p := f.pending(t, "http-deleted-collision", "deleted-collision@example.test")
		raw, proof := f.proof(t, p)
		hash, err := bcrypt.GenerateFromPassword([]byte(onboardingPassword), bcrypt.MinCost)
		isolatedMust(t, err)
		_, err = f.pool.Exec(f.ctx, `INSERT INTO users(email,full_name,password_hash,deleted_at) VALUES('deleted-collision@example.test','Deleted',$1,clock_timestamp())`, string(hash))
		isolatedMust(t, err)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-new", "", invitation.AcceptNew{InvitationToken: raw, VerificationToken: proof, FullName: "No", Password: onboardingPassword}, 409)
		f.call(t, "POST", "/api/v1/onboarding/invitations/accept-existing", "", invitation.AcceptExisting{InvitationToken: raw, VerificationToken: proof, Password: onboardingPassword}, 401)
		f.assertQuery(t, `SELECT deleted_at IS NOT NULL FROM users WHERE email='deleted-collision@example.test'`)
	})
}
