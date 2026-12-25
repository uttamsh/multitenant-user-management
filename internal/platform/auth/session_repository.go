package auth

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func LockRequestSecurityTx(ctx context.Context, tx pgx.Tx) error {
	var revision int64
	return persistenceError(tx.QueryRow(ctx, `SELECT revision FROM platform_security_state WHERE id=1 FOR SHARE`).Scan(&revision))
}

// CheckIdentityTx must follow the platform security lock. Holding session SHARE
// also serializes protected writes with logout/replay revocation.
func CheckIdentityTx(ctx context.Context, tx pgx.Tx, id Identity) error {
	if !validID(id.PlatformUserID) || !validID(id.SessionID) || id.AuthEpoch < 1 {
		return ErrUnauthorized
	}
	var status string
	var epoch, sessionEpoch int64
	var active bool
	err := tx.QueryRow(ctx, `SELECT u.status,u.authentication_epoch,s.authentication_epoch,
 s.revoked_at IS NULL AND s.absolute_expires_at>clock_timestamp()
 FROM platform_users u JOIN platform_sessions s ON s.platform_user_id=u.id
 WHERE u.id=$1 AND s.id=$2 FOR SHARE OF u,s`, id.PlatformUserID, id.SessionID).Scan(&status, &epoch, &sessionEpoch, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	if err != nil {
		return persistenceError(err)
	}
	if status != "active" {
		return ErrForbidden
	}
	if !active || epoch != id.AuthEpoch || sessionEpoch != epoch {
		return ErrUnauthorized
	}
	return nil
}
func (r *Repository) requestTransaction(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return persistenceError(err)
	}
	defer rollbackPlatform(tx)
	if err := LockRequestSecurityTx(ctx, tx); err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		return err
	}
	return persistenceError(tx.Commit(ctx))
}
func rollbackPlatform(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}
func (r *Repository) ValidateIdentity(ctx context.Context, id Identity) error {
	return r.requestTransaction(ctx, func(tx pgx.Tx) error { return CheckIdentityTx(ctx, tx, id) })
}

func appendSessionAudit(ctx context.Context, tx pgx.Tx, id Identity, action string) error {
	if action == "platform.auth.login.success" {
		_, err := tx.Exec(ctx, `INSERT INTO platform_audit_logs(actor_kind,actor_platform_user_id,action,target_type,target_id,correlation_id,metadata) VALUES('platform_user',$1,$2,'platform_user',$1,gen_random_uuid(),jsonb_build_object('session_id',$3::text))`, id.PlatformUserID, action, id.SessionID)
		return persistenceError(err)
	}
	_, err := tx.Exec(ctx, `INSERT INTO platform_audit_logs(actor_kind,actor_platform_user_id,action,target_type,target_id,correlation_id)
 VALUES('platform_user',$1,$2,'platform_session',$3,gen_random_uuid())`, id.PlatformUserID, action, id.SessionID)
	return persistenceError(err)
}
func revokeFamily(ctx context.Context, tx pgx.Tx, id Identity, reason string) error {
	_, err := tx.Exec(ctx, `UPDATE platform_sessions SET revoked_at=clock_timestamp(),revocation_reason=$2 WHERE id=$1 AND revoked_at IS NULL`, id.SessionID, reason)
	if err != nil {
		return persistenceError(err)
	}
	_, err = tx.Exec(ctx, `UPDATE platform_refresh_tokens SET revoked_at=clock_timestamp() WHERE session_id=$1 AND revoked_at IS NULL`, id.SessionID)
	return persistenceError(err)
}
