package invitation

import (
	"bytes"
	"context"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/identityproof"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
	"github.com/uttam/multitenant-user-management/internal/tenantpermissions"
)

func (s *Service) accept(ctx context.Context, invitationHash, verificationHash []byte, snapshot identityproof.Snapshot, name, newHash string) error {
	tid, err := s.repo.route(ctx, invitationHash)
	if err != nil {
		return err
	}
	err = s.repo.transaction(ctx, func(tx pgx.Tx) error {
		v, err := lockInvitation(ctx, tx, tid, "", invitationHash)
		if err != nil {
			return tokenError(err)
		}
		if err = eligible(ctx, tx, v); err != nil {
			return err
		}
		var proofID, expectedUser string
		var valid bool
		err = tx.QueryRow(ctx, `SELECT id::text,COALESCE(expected_user_id::text,''),revoked_at IS NULL AND consumed_at IS NULL AND expires_at>clock_timestamp() AND verifier_kind='development'
   FROM invitation_verifications WHERE invitation_id=$1 AND recipient_email=$2 AND token_hash=$3 FOR UPDATE`, v.ID, v.Recipient, verificationHash).Scan(&proofID, &expectedUser, &valid)
		if errors.Is(err, pgx.ErrNoRows) {
			return platformauth.ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if !valid {
			return platformauth.ErrUnauthorized
		}
		if err = verifyTemplate(ctx, tx, v); err != nil {
			return err
		}
		var current identityproof.Snapshot
		err = tx.QueryRow(ctx, `SELECT id::text,email,password_hash,deleted_at IS NOT NULL FROM users WHERE LOWER(email)=LOWER($1) FOR UPDATE`, v.Recipient).Scan(&current.ID, &current.Email, &current.PasswordHash, &current.Deleted)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		current.Exists = err == nil
		created := newHash != ""
		if created {
			if expectedUser != "" || current.Exists {
				return access.ErrConflict
			}
			if err = tx.QueryRow(ctx, `INSERT INTO users(email,full_name,password_hash) VALUES($1,$2,$3) RETURNING id::text`, v.Recipient, name, newHash).Scan(&current.ID); err != nil {
				return err
			}
		} else {
			if expectedUser == "" || !snapshot.Exists || snapshot.Deleted || !current.Exists || current.Deleted || expectedUser != snapshot.ID || current.ID != snapshot.ID || current.Email != snapshot.Email || current.PasswordHash != snapshot.PasswordHash {
				return platformauth.ErrUnauthorized
			}
			var sameEmail bool
			if err = tx.QueryRow(ctx, `SELECT LOWER($1::text)=LOWER($2::text)`, current.Email, v.Recipient).Scan(&sameEmail); err != nil {
				return err
			}
			if !sameEmail {
				return platformauth.ErrUnauthorized
			}
		}
		var historical bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=$1 AND user_id=$2) OR EXISTS(SELECT 1 FROM user_roles WHERE tenant_id=$1 AND user_id=$2)`, tid, current.ID).Scan(&historical); err != nil {
			return err
		}
		if historical {
			return access.ErrConflict
		}
		// Global identity/unique-key waits must not extend either capability lifetime.
		if err = tx.QueryRow(ctx, `SELECT i.expires_at>clock_timestamp() AND v.expires_at>clock_timestamp() FROM tenant_invitations i JOIN invitation_verifications v ON v.invitation_id=i.id WHERE i.id=$1 AND v.id=$2`, v.ID, proofID).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return platformauth.ErrUnauthorized
		}
		if _, err = tx.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2)`, tid, current.ID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, tid, current.ID, v.RoleID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE invitation_verifications SET consumed_at=clock_timestamp() WHERE id=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()`, proofID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return platformauth.ErrUnauthorized
		}
		tag, err = tx.Exec(ctx, `UPDATE tenant_invitations SET accepted_at=clock_timestamp(),accepted_by_user_id=$2,version=version+1 WHERE id=$1 AND revoked_at IS NULL AND accepted_at IS NULL AND expires_at>clock_timestamp()`, v.ID, current.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return platformauth.ErrUnauthorized
		}
		if _, err = tx.Exec(ctx, `UPDATE tenant_onboarding SET state='active',prepared_role_id=NULL,completed_by_user_id=$2,completed_at=clock_timestamp(),version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1`, tid, current.ID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE tenants SET status='active',updated_at=GREATEST(updated_at+INTERVAL '1 microsecond',clock_timestamp()) WHERE id=$1`, tid); err != nil {
			return err
		}
		var correlation string
		if err = tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&correlation); err != nil {
			return err
		}
		events := []struct{ action, kind, id, related string }{{"membership.create", "user", current.ID, ""}, {"user_role.assign", "user", current.ID, v.RoleID}, {"invitation.verification.consume", "verification", proofID, v.ID}, {"invitation.accept", "invitation", v.ID, proofID}, {"tenant.activate", "tenant", tid, ""}}
		if created {
			events = append([]struct{ action, kind, id, related string }{{"user.create", "user", current.ID, ""}}, events...)
		}
		for _, event := range events {
			eventID, err := audit.AppendEventTx(ctx, tx, audit.Event{ActorKind: "recipient", ActorID: current.ID, Action: "platform." + event.action, TargetType: event.kind, TargetID: event.id, TenantID: tid, CorrelationID: correlation, Details: audit.Details{Source: "development_onboarding", RelatedID: event.related}})
			if err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,actor_id,action,target_type,target_id,metadata) VALUES($1,$2,$3,$4,$5,jsonb_build_object('source','development_onboarding','platform_event_id',$6::text,'correlation_id',$7::text,'related_id',$8::text))`, tid, current.ID, event.action, event.kind, event.id, strconv.FormatInt(eventID, 10), correlation, event.related); err != nil {
				return err
			}
		}
		return nil
	})
	return mapped(err)
}
func verifyTemplate(ctx context.Context, tx pgx.Tx, v locked) error {
	var version int
	var digest []byte
	var roleID string
	if err := tx.QueryRow(ctx, `SELECT template_version,template_hash,admin_role_id::text FROM tenant_onboarding WHERE tenant_id=$1`, v.TenantID).Scan(&version, &digest, &roleID); err != nil {
		return err
	}
	if version != 1 || !bytes.Equal(digest, provisioning.TemplateHash()) || roleID != v.RoleID {
		return access.ErrConflict
	}
	var pristine bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1 AND id=$2 AND name='tenant-admin' AND description='Initial tenant administrator')`, v.TenantID, v.RoleID).Scan(&pristine); err != nil {
		return err
	}
	if !pristine {
		return access.ErrConflict
	}
	rows, err := tx.Query(ctx, `SELECT p.resource,p.action FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id WHERE rp.tenant_id=$1 AND rp.role_id=$2`, v.TenantID, v.RoleID)
	if err != nil {
		return err
	}
	defer rows.Close()
	expected := map[string]bool{}
	for _, p := range tenantpermissions.All() {
		expected[p.Resource+":"+p.Action] = true
	}
	for rows.Next() {
		var resource, action string
		if err = rows.Scan(&resource, &action); err != nil {
			return err
		}
		key := resource + ":" + action
		if !expected[key] {
			return access.ErrConflict
		}
		delete(expected, key)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	if len(expected) != 0 {
		return access.ErrConflict
	}
	return nil
}
