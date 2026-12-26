package invitation

import (
	"bytes"
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/identityproof"
	"github.com/uttam/multitenant-user-management/internal/invitationdelivery"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
)

// QueueInvitationTx reserves only metadata in the caller's transaction. The raw
// capability is retained in memory solely by the returned post-commit closure.
func (s *Service) QueueInvitationTx(ctx context.Context, tx pgx.Tx, id, email, raw string) (func(context.Context), error) {
	if !s.Ready() {
		return nil, ErrUnavailable
	}
	return s.queueTx(ctx, tx, id, "", email, "invitation", raw)
}
func (s *Service) queueTx(ctx context.Context, tx pgx.Tx, id, verificationID, email, purpose, raw string) (func(context.Context), error) {
	prefix := "ti1_"
	if purpose == "mailbox_challenge" {
		prefix = "tv1_"
	} else if purpose != "invitation" {
		return nil, ErrUnavailable
	}
	digest, ok := identityproof.Digest(prefix, raw)
	if !ok {
		return nil, ErrUnavailable
	}
	var tenantID, frozenRecipient string
	var stored []byte
	var err error
	if verificationID == "" {
		err = tx.QueryRow(ctx, `SELECT tenant_id::text,recipient_email,token_hash FROM tenant_invitations WHERE id=$1`, id).Scan(&tenantID, &frozenRecipient, &stored)
	} else {
		err = tx.QueryRow(ctx, `SELECT i.tenant_id::text,i.recipient_email,v.token_hash FROM tenant_invitations i JOIN invitation_verifications v ON v.invitation_id=i.id AND v.recipient_email=i.recipient_email WHERE i.id=$1 AND v.id=$2`, id, verificationID).Scan(&tenantID, &frozenRecipient, &stored)
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(digest, stored) {
		return nil, ErrUnavailable
	}
	// Never trust a supplied delivery address, even from another internal caller.
	email = frozenRecipient
	var attemptID string
	err = tx.QueryRow(ctx, `INSERT INTO invitation_delivery_attempts(invitation_id,verification_id,attempt_number,purpose,adapter)
 SELECT $1,NULLIF($2,'')::uuid,COALESCE(MAX(attempt_number),0)+1,$3,'development' FROM invitation_delivery_attempts WHERE invitation_id=$1 RETURNING id::text`, id, verificationID, purpose).Scan(&attemptID)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) {
		var valid bool
		err := s.repo.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM invitation_delivery_attempts d JOIN tenant_invitations i ON i.id=d.invitation_id JOIN tenant_onboarding o ON o.tenant_id=i.tenant_id
   WHERE d.id=$1 AND d.state='pending' AND i.revoked_at IS NULL AND i.accepted_at IS NULL AND i.expires_at>clock_timestamp() AND o.state='pending_admin' AND NOT o.administratively_blocked
   AND (d.verification_id IS NULL OR EXISTS(SELECT 1 FROM invitation_verifications v WHERE v.id=d.verification_id AND v.invitation_id=i.id AND v.revoked_at IS NULL AND v.consumed_at IS NULL AND v.expires_at>clock_timestamp())))`, attemptID).Scan(&valid)
		state := "unknown"
		if err == nil && !valid {
			state = "failed"
		}
		if err == nil && valid {
			receipt, deliveryErr := s.delivery.Deliver(ctx, invitationdelivery.Message{InvitationID: id, Recipient: email, Purpose: purpose, Token: raw})
			switch receipt.State {
			case "sent", "failed", "unknown", "manual_required":
				state = receipt.State
			}
			if deliveryErr != nil && state == "sent" {
				state = "unknown"
			}
		}
		// Delivery/receipt failure never reverses provisioning or acceptance state.
		// Keep this independently bounded even when the delivery deadline expired.
		record, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
		recordErr := s.repo.transaction(record, func(tx pgx.Tx) error {
			tag, err := tx.Exec(record, `UPDATE invitation_delivery_attempts SET state=$2::varchar,finished_at=clock_timestamp(),error_code=CASE WHEN $2::varchar='sent' THEN NULL ELSE 'delivery_unconfirmed' END WHERE id=$1 AND state='pending'`, attemptID, state)
			if err != nil || tag.RowsAffected() != 1 {
				return err
			}
			_, err = audit.AppendEventTx(record, tx, audit.Event{ActorKind: "system", Action: "platform.invitation.delivery", TargetType: "invitation", TargetID: id, TenantID: tenantID, Details: audit.Details{Source: "development_delivery", DeliveryState: state}})
			return err
		})
		if recordErr != nil {
			s.logger.WarnContext(record, "invitation delivery receipt persistence failed", "action", "invitation.delivery.record")
		}
	}, nil
}
