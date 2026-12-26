package provisioning

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
)

// invitationSeed is a transaction-local, hash-only boundary. There is deliberately
// no production factory or exported setter in Phase 10.5. Tests supply fixtures;
// a real factory/delivery lifecycle requires separate approval in Phase 10.7.
type invitationSeed func() ([]byte, error)

func (s *Service) provisionPending(ctx context.Context, actor platformauth.Identity, req PlatformRequest, key string, seed invitationSeed) (PendingResult, error) {
	return s.provisionPendingDelivery(ctx, actor, req, key, seed, nil)
}
func (s *Service) provisionPendingDelivery(ctx context.Context, actor platformauth.Identity, req PlatformRequest, key string, seed invitationSeed, queue func(pgx.Tx, string, string) error) (PendingResult, error) {
	if seed == nil {
		return PendingResult{}, ErrInvitationLifecycleUnavailable
	}
	req, err := normalizePlatform(req)
	if err != nil {
		return PendingResult{}, err
	}
	if !keyPattern.MatchString(key) {
		return PendingResult{}, access.ErrInvalid
	}
	keyHash := sha256.Sum256([]byte(key))
	var result PendingResult
	err = s.policy.WithTransaction(ctx, actor, []string{"platform_tenant:create", "platform_invitation:create"}, func(tx pgx.Tx) error {
		// PostgreSQL supplies exactly the same case normalization as the schema.
		if err := tx.QueryRow(ctx, `SELECT LOWER($1::text)`, req.InitialAdminEmail).Scan(&req.InitialAdminEmail); err != nil {
			return err
		}
		requestHash := fingerprint(req)
		// Delete only this actor/operation/key's expired replay row. This is normal
		// metadata retention, never tenant/invitation/audit deletion.
		if _, err := tx.Exec(ctx, `DELETE FROM platform_idempotency_records WHERE platform_user_id=$1 AND operation='provision' AND key_hash=$2 AND expires_at<=clock_timestamp()`, actor.PlatformUserID, keyHash[:]); err != nil {
			return err
		}
		tenantID, err := uuidTx(ctx, tx)
		if err != nil {
			return err
		}
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		var reservation string
		err = tx.QueryRow(ctx, `INSERT INTO platform_idempotency_records(platform_user_id,operation,key_hash,request_fingerprint,response_status,response_body,resource_type,resource_id,expires_at)
 VALUES($1,'provision',$2,$3,201,'{}','tenant',$4,$5) ON CONFLICT(platform_user_id,operation,key_hash) DO NOTHING RETURNING id::text`, actor.PlatformUserID, keyHash[:], requestHash, tenantID, now.Add(24*time.Hour)).Scan(&reservation)
		if errors.Is(err, pgx.ErrNoRows) {
			var storedHash, body []byte
			if err := tx.QueryRow(ctx, `SELECT request_fingerprint,response_body FROM platform_idempotency_records WHERE platform_user_id=$1 AND operation='provision' AND key_hash=$2 FOR UPDATE`, actor.PlatformUserID, keyHash[:]).Scan(&storedHash, &body); err != nil {
				return err
			}
			if !bytes.Equal(requestHash, storedHash) {
				return access.ErrConflict
			}
			if json.Unmarshal(body, &result) != nil || !access.UUID(result.Tenant.ID) || !access.UUID(result.RoleID) || !access.UUID(result.InvitationID) || result.Tenant.Status != "suspended" || result.OnboardingState != "pending_admin" || result.DeliveryState != "pending" {
				return ErrPersistence
			}
			return nil // Reauthorized before reading/replaying any metadata.
		}
		if err != nil {
			return err
		}
		result.Tenant, err = createTenantTx(ctx, tx, tenantID, req.Name, req.Code, "suspended")
		if err != nil {
			return err
		}
		correlationID, err := uuidTx(ctx, tx)
		if err != nil {
			return err
		}
		audit := platformAudit(actor.PlatformUserID, tenantID, correlationID)
		if err := audit(ctx, tx, "tenant.create", "tenant", tenantID, ""); err != nil {
			return err
		}
		roleID, err := uuidTx(ctx, tx)
		if err != nil {
			return err
		}
		result.RoleID = roleID
		if err := seedAdminRoleTx(ctx, tx, tenantID, roleID, audit); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_onboarding(tenant_id,admin_role_id,prepared_role_id,recipient_email,template_version,template_hash) VALUES($1,$2,$2,$3,$4,$5)`, tenantID, roleID, req.InitialAdminEmail, templateVersion, templateHash()); err != nil {
			return err
		}
		digest, err := seed()
		if err != nil {
			return ErrPersistence
		}
		if len(digest) != 32 {
			return access.ErrInvalid
		}
		invitationID, err := uuidTx(ctx, tx)
		if err != nil {
			return err
		}
		result.InvitationID = invitationID
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_invitations(id,tenant_id,role_id,recipient_email,generation,token_hash,created_by_platform_user_id,expires_at) VALUES($1,$2,$3,$4,1,$5,$6,$7)`, invitationID, tenantID, roleID, req.InitialAdminEmail, digest, actor.PlatformUserID, now.Add(s.invitationTTL)); err != nil {
			return err
		}
		if queue != nil {
			if err := queue(tx, invitationID, req.InitialAdminEmail); err != nil {
				return err
			}
		}
		if err := audit(ctx, tx, "invitation.issue", "invitation", invitationID, roleID); err != nil {
			return err
		}
		result.OnboardingState, result.DeliveryState = "pending_admin", "pending"
		body, err := json.Marshal(result)
		if err != nil {
			return ErrPersistence
		}
		if _, err := tx.Exec(ctx, `UPDATE platform_idempotency_records SET response_body=$2 WHERE id=$1`, reservation, body); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return PendingResult{}, translate(err)
	}
	return result, nil
}

func platformAudit(actorID, tenantID, correlationID string) auditWriter {
	return func(ctx context.Context, tx pgx.Tx, action, targetType, targetID, relatedID string) error {
		var eventID int64
		err := tx.QueryRow(ctx, `INSERT INTO platform_audit_logs(actor_kind,actor_platform_user_id,action,target_type,target_id,target_tenant_id,correlation_id,metadata)
 VALUES('platform_user',$1,$2,$3,$4,$5,$6,jsonb_build_object('source','platform_provisioning','related_id',$7::text)) RETURNING id`, actorID, "platform."+action, targetType, targetID, tenantID, correlationID, relatedID).Scan(&eventID)
		if err != nil {
			return err
		}
		// A platform identity is never written into audit_logs.actor_id (users FK).
		_, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,action,target_type,target_id,metadata) VALUES($1,$2,$3,$4,jsonb_build_object('source','platform_provisioning','platform_event_id',$5::text,'correlation_id',$6::text,'related_id',$7::text))`, tenantID, action, targetType, targetID, strconv.FormatInt(eventID, 10), correlationID, relatedID)
		return err
	}
}
