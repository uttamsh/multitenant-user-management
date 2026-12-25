package auth

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type issuer func(Identity, time.Time) (TokenPair, []byte, error)

func (r *Repository) credentials(ctx context.Context, email string) (string, string, error) {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return "", "", persistenceError(err)
	}
	defer rollbackPlatform(tx)
	var userID, hash string
	err = tx.QueryRow(ctx, `SELECT id::text,password_hash FROM platform_users WHERE LOWER(email)=LOWER($1)`, email).Scan(&userID, &hash)
	return userID, hash, persistenceError(err)
}
func (r *Repository) createLoginSession(ctx context.Context, userID, hash string, lifetime time.Duration, issue issuer) (TokenPair, error) {
	var pair TokenPair
	err := r.requestTransaction(ctx, func(tx pgx.Tx) error {
		var currentHash, status string
		var epoch int64
		if err := tx.QueryRow(ctx, `SELECT password_hash,status,authentication_epoch FROM platform_users WHERE id=$1 FOR SHARE`, userID).Scan(&currentHash, &status, &epoch); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnauthorized
			}
			return persistenceError(err)
		}
		if currentHash != hash || status != "active" {
			return ErrUnauthorized
		}
		var sid string
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text,clock_timestamp()`).Scan(&sid, &now); err != nil {
			return persistenceError(err)
		}
		absolute := now.Add(lifetime)
		id := Identity{userID, sid, epoch}
		_, err := tx.Exec(ctx, `INSERT INTO platform_sessions(id,platform_user_id,authentication_epoch,authenticated_at,absolute_expires_at,created_at) VALUES($1,$2,$3,$4,$5,$4)`, sid, userID, epoch, now, absolute)
		if err != nil {
			return persistenceError(err)
		}
		var digest []byte
		pair, digest, err = issue(id, absolute)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO platform_refresh_tokens(session_id,token_hash,expires_at) VALUES($1,$2,$3)`, sid, digest, absolute); err != nil {
			return persistenceError(err)
		}
		return appendSessionAudit(ctx, tx, id, "platform.auth.login.success")
	})
	if err != nil {
		return TokenPair{}, err
	}
	return pair, nil
}
func (r *Repository) failureAudit(parent context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 2*time.Second)
	defer cancel()
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return
	}
	defer rollbackPlatform(tx)
	if _, err := tx.Exec(ctx, `INSERT INTO platform_audit_logs(actor_kind,action,target_type,correlation_id) VALUES('anonymous','platform.auth.login.failure','authentication',gen_random_uuid())`); err == nil {
		_ = tx.Commit(ctx)
	}
}
func (r *Repository) rotateOrLogout(ctx context.Context, digest []byte, logout bool, issue issuer) (TokenPair, error) {
	lookup, err := r.db.Begin(ctx)
	if err != nil {
		return TokenPair{}, persistenceError(err)
	}
	var userID, sid string
	err = lookup.QueryRow(ctx, `SELECT s.platform_user_id::text,s.id::text FROM platform_refresh_tokens rt JOIN platform_sessions s ON s.id=rt.session_id WHERE rt.token_hash=$1`, digest).Scan(&userID, &sid)
	rollbackPlatform(lookup)
	if errors.Is(err, pgx.ErrNoRows) {
		return TokenPair{}, ErrUnauthorized
	}
	if err != nil {
		return TokenPair{}, persistenceError(err)
	}
	var pair TokenPair
	rejected := false
	err = r.requestTransaction(ctx, func(tx pgx.Tx) error {
		var status string
		var epoch int64
		if err := tx.QueryRow(ctx, `SELECT status,authentication_epoch FROM platform_users WHERE id=$1 FOR SHARE`, userID).Scan(&status, &epoch); err != nil {
			return persistenceError(err)
		}
		var familyEpoch int64
		var absolute time.Time
		var active bool
		if err := tx.QueryRow(ctx, `SELECT authentication_epoch,absolute_expires_at,revoked_at IS NULL AND absolute_expires_at>clock_timestamp() FROM platform_sessions WHERE id=$1 AND platform_user_id=$2 FOR UPDATE`, sid, userID).Scan(&familyEpoch, &absolute, &active); err != nil {
			return persistenceError(err)
		}
		if status != "active" || !active || epoch != familyEpoch {
			return ErrUnauthorized
		}
		id := Identity{userID, sid, epoch}
		var oldID string
		var consumed, revoked, unexpired bool
		if err := tx.QueryRow(ctx, `SELECT id::text,consumed_at IS NOT NULL,revoked_at IS NOT NULL,expires_at>clock_timestamp() FROM platform_refresh_tokens WHERE token_hash=$1 AND session_id=$2 FOR UPDATE`, digest, sid).Scan(&oldID, &consumed, &revoked, &unexpired); err != nil {
			return persistenceError(err)
		}
		if consumed && !logout {
			if err := revokeFamily(ctx, tx, id, "refresh_replay"); err != nil {
				return err
			}
			if err := appendSessionAudit(ctx, tx, id, "platform.auth.refresh_replay"); err != nil {
				return err
			}
			rejected = true
			return nil
		}
		if consumed || revoked || !unexpired {
			return ErrUnauthorized
		}
		if logout {
			if err := revokeFamily(ctx, tx, id, "logout"); err != nil {
				return err
			}
			return appendSessionAudit(ctx, tx, id, "platform.auth.logout")
		}
		if _, err := tx.Exec(ctx, `UPDATE platform_refresh_tokens SET consumed_at=clock_timestamp() WHERE id=$1`, oldID); err != nil {
			return persistenceError(err)
		}
		var nextDigest []byte
		var err error
		pair, nextDigest, err = issue(id, absolute)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO platform_refresh_tokens(session_id,token_hash,parent_id,expires_at) VALUES($1,$2,$3,$4)`, sid, nextDigest, oldID, absolute); err != nil {
			return persistenceError(err)
		}
		return appendSessionAudit(ctx, tx, id, "platform.auth.refresh")
	})
	if err != nil {
		return TokenPair{}, err
	}
	if rejected {
		return TokenPair{}, ErrUnauthorized
	}
	return pair, nil
}
