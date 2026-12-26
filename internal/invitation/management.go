package invitation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
)

var idempotencyKey = regexp.MustCompile(`^[\x21-\x7e]{16,128}$`)

func invitationStatus(s string) bool {
	return s == "" || s == "pending" || s == "expired" || s == "revoked" || s == "accepted"
}
func (s *Service) List(ctx context.Context, actor platformauth.Identity, tenantID string, page, size int, status string) (Page, error) {
	out := Page{Items: []Metadata{}, Page: page, PageSize: size}
	err := s.policy.WithTransaction(ctx, actor, []string{"platform_tenant:read"}, func(tx pgx.Tx) error {
		if !access.UUID(tenantID) || page < 1 || page > 1000000 || size < 1 || size > 100 || !invitationStatus(status) {
			return access.ErrInvalid
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE id=$1)`, tenantID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return access.ErrNotFound
		}
		filter := ` WHERE i.tenant_id=$1 AND ($2='' OR CASE WHEN i.accepted_at IS NOT NULL THEN 'accepted' WHEN i.revoked_at IS NOT NULL THEN 'revoked' WHEN i.expires_at<=clock_timestamp() THEN 'expired' ELSE 'pending' END=$2)`
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenant_invitations i`+filter, tenantID, status).Scan(&out.Total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, metadataSelect+filter+` ORDER BY i.created_at DESC,i.id DESC LIMIT $3 OFFSET $4`, tenantID, status, size, (page-1)*size)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scanMetadata(rows)
			if err != nil {
				return err
			}
			out.Items = append(out.Items, v)
		}
		return rows.Err()
	})
	if err != nil {
		return Page{}, mapped(err)
	}
	return out, nil
}
func (s *Service) Revoke(ctx context.Context, actor platformauth.Identity, tenantID, invitationID string, req RevokeRequest) error {
	err := s.policy.WithTransaction(ctx, actor, []string{"platform_invitation:revoke"}, func(tx pgx.Tx) error {
		if !validTarget(tenantID, invitationID) || req.ExpectedVersion < 1 || (req.ReasonCode != "administrative" && req.ReasonCode != "security") {
			return access.ErrInvalid
		}
		v, err := lockInvitation(ctx, tx, tenantID, invitationID, nil)
		if err != nil {
			return err
		}
		if v.Version != req.ExpectedVersion || v.Accepted || v.Revoked {
			return access.ErrConflict
		}
		if _, err = tx.Exec(ctx, `UPDATE tenant_invitations SET revoked_at=clock_timestamp(),revocation_reason=$2,version=version+1 WHERE id=$1`, invitationID, req.ReasonCode); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE invitation_verifications SET revoked_at=clock_timestamp() WHERE invitation_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, invitationID); err != nil {
			return err
		}
		_, err = audit.AppendEventTx(ctx, tx, audit.Event{ActorKind: "platform_user", ActorID: actor.PlatformUserID, Action: "platform.invitation.revoke", TargetType: "invitation", TargetID: invitationID, TenantID: tenantID, Details: audit.Details{Source: "platform_api", ReasonCode: req.ReasonCode}})
		return err
	})
	return mapped(err)
}
func (s *Service) Reissue(ctx context.Context, actor platformauth.Identity, tenantID, invitationID, key string, req ReissueRequest) (Metadata, error) {
	if !validTarget(tenantID, invitationID) || !idempotencyKey.MatchString(key) || req.ExpectedVersion < 1 {
		return Metadata{}, access.ErrInvalid
	}
	tenantID, invitationID = strings.ToLower(tenantID), strings.ToLower(invitationID)
	keyHash := sha256.Sum256([]byte(key))
	encoded, _ := json.Marshal(struct {
		Tenant, Invitation string
		Version            int64
		Template           []byte
	}{tenantID, invitationID, req.ExpectedVersion, provisioning.TemplateHash()})
	fp := sha256.Sum256(append([]byte("reissue:v1:"), encoded...))
	var out Metadata
	var send func(context.Context)
	err := s.policy.WithTransaction(ctx, actor, []string{"platform_invitation:create"}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM platform_idempotency_records WHERE platform_user_id=$1 AND operation='reissue' AND key_hash=$2 AND expires_at<=clock_timestamp()`, actor.PlatformUserID, keyHash[:]); err != nil {
			return err
		}
		var reservation, newID string
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&newID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `INSERT INTO platform_idempotency_records(platform_user_id,operation,key_hash,request_fingerprint,response_status,response_body,resource_type,resource_id,expires_at) VALUES($1,'reissue',$2,$3,201,'{}','invitation',$4,clock_timestamp()+interval '24 hours') ON CONFLICT(platform_user_id,operation,key_hash) DO NOTHING RETURNING id::text`, actor.PlatformUserID, keyHash[:], fp[:], newID).Scan(&reservation)
		if errors.Is(err, pgx.ErrNoRows) {
			var stored, body []byte
			if err = tx.QueryRow(ctx, `SELECT request_fingerprint,response_body FROM platform_idempotency_records WHERE platform_user_id=$1 AND operation='reissue' AND key_hash=$2 FOR UPDATE`, actor.PlatformUserID, keyHash[:]).Scan(&stored, &body); err != nil {
				return err
			}
			if !bytes.Equal(stored, fp[:]) {
				return access.ErrConflict
			}
			if json.Unmarshal(body, &out) != nil || !access.UUID(out.ID) || out.TenantID != tenantID || out.DeliveryState != "pending" {
				return platformauth.ErrPersistence
			}
			return nil
		}
		if err != nil {
			return err
		}
		v, err := lockInvitation(ctx, tx, tenantID, invitationID, nil)
		if err != nil {
			return err
		}
		if v.Version != req.ExpectedVersion || v.Accepted || v.State != "pending_admin" || v.Blocked || v.Status != "suspended" {
			return access.ErrConflict
		}
		var latest int64
		if err = tx.QueryRow(ctx, `SELECT MAX(generation) FROM tenant_invitations WHERE tenant_id=$1`, tenantID).Scan(&latest); err != nil {
			return err
		}
		if latest != v.Generation {
			return access.ErrConflict
		}
		if err = verifyTemplate(ctx, tx, v); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE invitation_verifications SET revoked_at=clock_timestamp() WHERE invitation_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, invitationID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE tenant_invitations SET revoked_at=clock_timestamp(),revocation_reason='reissued',version=version+1 WHERE id=$1 AND revoked_at IS NULL`, invitationID); err != nil {
			return err
		}
		raw, digest, err := s.NewInvitation()
		if err != nil {
			return err
		}
		var now time.Time
		if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO tenant_invitations(id,tenant_id,role_id,recipient_email,generation,token_hash,created_by_platform_user_id,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, newID, tenantID, v.RoleID, v.Recipient, v.Generation+1, digest, actor.PlatformUserID, now.Add(s.options.InvitationTTL)); err != nil {
			return err
		}
		send, err = s.QueueInvitationTx(ctx, tx, newID, v.Recipient, raw)
		if err != nil {
			return err
		}
		out, err = scanMetadata(tx.QueryRow(ctx, metadataSelect+` WHERE i.id=$1 AND i.tenant_id=$2`, newID, tenantID))
		if err != nil {
			return err
		}
		body, err := json.Marshal(out)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE platform_idempotency_records SET response_body=$2 WHERE id=$1`, reservation, body); err != nil {
			return err
		}
		_, err = audit.AppendEventTx(ctx, tx, audit.Event{ActorKind: "platform_user", ActorID: actor.PlatformUserID, Action: "platform.invitation.reissue", TargetType: "invitation", TargetID: newID, TenantID: tenantID, Details: audit.Details{Source: "platform_api", RelatedID: invitationID}})
		return err
	})
	if err != nil {
		return Metadata{}, mapped(err)
	}
	s.afterCommit(ctx, send)
	return out, nil
}
