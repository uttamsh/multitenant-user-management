package auth

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type PostgresRepository struct{ pool *pgxpool.Pool }

func NewRepository(pool *pgxpool.Pool) *PostgresRepository { return &PostgresRepository{pool: pool} }

const activeJoin = ` JOIN users u ON u.id = tu.user_id
 JOIN tenants t ON t.id = tu.tenant_id `
const activeWhere = ` u.deleted_at IS NULL AND t.status = 'active' AND tu.status = 'active' AND tu.removed_at IS NULL `

func (r *PostgresRepository) FindCredentials(ctx context.Context, email, tenantCode string) (Credentials, error) {
	var c Credentials
	err := r.pool.QueryRow(ctx, `SELECT u.id::text, t.id::text, u.password_hash,t.authentication_epoch,u.email FROM tenant_users tu`+activeJoin+
		`WHERE LOWER(u.email) = LOWER($1) AND t.code = $2 AND `+activeWhere, email, tenantCode).Scan(&c.UserID, &c.TenantID, &c.PasswordHash, &c.AuthEpoch, &c.Email)
	return c, repositoryError(err)
}

// CreateSession commits a fresh login session and its required success audit
// together. Call only after verifying the password; rotation uses insertSession.
func (r *PostgresRepository) CreateSession(ctx context.Context, id Identity, session RefreshSession) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	if err := lockTenantIdentity(ctx, tx, id); err != nil {
		return err
	}
	if session.expectedPasswordHash != "" || session.expectedEmail != "" {
		var hash, email string
		if err := tx.QueryRow(ctx, `SELECT password_hash,email FROM users WHERE id=$1`, id.UserID).Scan(&hash, &email); err != nil {
			return repositoryError(err)
		}
		if (session.expectedPasswordHash != "" && hash != session.expectedPasswordHash) || (session.expectedEmail != "" && email != session.expectedEmail) {
			return ErrUnauthorized
		}
	}
	if err := insertSession(ctx, tx, id, session); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_logs
 (tenant_id, actor_id, action, target_type, target_id)
 VALUES ($1, $2, 'auth.login.success', 'user', $2)`, id.TenantID, id.UserID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (r *PostgresRepository) Rotate(ctx context.Context, hash string, issue func(Identity) (RefreshSession, error)) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	id, err := refreshOwner(ctx, tx, hash)
	if err != nil {
		return err
	}
	if err := lockTenantIdentity(ctx, tx, id); err != nil {
		return err
	}
	if err := lockRefresh(ctx, tx, hash, id); err != nil {
		return err
	}
	session, err := issue(id)
	if err != nil {
		return err
	}
	// Recheck expiry after waiting for locks and generating credentials.
	tag, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = clock_timestamp()
 WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp()`, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnauthorized
	}
	if err = insertSession(ctx, tx, id, session); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func insertSession(ctx context.Context, tx pgx.Tx, id Identity, s RefreshSession) error {
	_, err := tx.Exec(ctx, `INSERT INTO refresh_tokens (user_id, tenant_id, token_hash, expires_at,authentication_epoch) VALUES ($1, $2, $3, $4,$5)`, id.UserID, id.TenantID, s.Hash, s.ExpiresAt, id.AuthEpoch)
	return err
}

func (r *PostgresRepository) Revoke(ctx context.Context, hash string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer rollback(tx)
	id, err := refreshOwner(ctx, tx, hash)
	if err != nil {
		return err
	}
	if err := lockTenantIdentity(ctx, tx, id); err != nil {
		return err
	}
	if err := lockRefresh(ctx, tx, hash, id); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=clock_timestamp() WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at>clock_timestamp()`, hash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrUnauthorized
	}
	return tx.Commit(ctx)
}

// refreshOwner is only a routing hint; identity and token are rechecked under
// tenant-first locks before any use. NULL means an irrevocably legacy session.
func refreshOwner(ctx context.Context, tx pgx.Tx, hash string) (Identity, error) {
	var id Identity
	var epoch *int64
	err := tx.QueryRow(ctx, `SELECT user_id::text,tenant_id::text,authentication_epoch FROM refresh_tokens WHERE token_hash=$1`, hash).Scan(&id.UserID, &id.TenantID, &epoch)
	if err != nil {
		return Identity{}, repositoryError(err)
	}
	if epoch == nil || *epoch < 1 {
		return Identity{}, ErrUnauthorized
	}
	id.AuthEpoch = *epoch
	return id, nil
}
func lockTenantIdentity(ctx context.Context, tx pgx.Tx, id Identity) error {
	if !validUUID(id.UserID) || !validUUID(id.TenantID) || id.AuthEpoch < 1 {
		return ErrUnauthorized
	}
	var status string
	var epoch int64
	if err := tx.QueryRow(ctx, `SELECT status,authentication_epoch FROM tenants WHERE id=$1 FOR SHARE`, id.TenantID).Scan(&status, &epoch); err != nil {
		return repositoryError(err)
	}
	if status != "active" || epoch != id.AuthEpoch {
		return ErrUnauthorized
	}
	var exists int
	err := tx.QueryRow(ctx, `SELECT 1 FROM users u JOIN tenant_users tu ON tu.user_id=u.id WHERE tu.tenant_id=$1 AND u.id=$2 AND u.deleted_at IS NULL AND tu.status='active' AND tu.removed_at IS NULL FOR SHARE OF u,tu`, id.TenantID, id.UserID).Scan(&exists)
	return repositoryError(err)
}
func lockRefresh(ctx context.Context, tx pgx.Tx, hash string, id Identity) error {
	var valid bool
	err := tx.QueryRow(ctx, `SELECT revoked_at IS NULL AND expires_at>clock_timestamp() FROM refresh_tokens WHERE token_hash=$1 AND tenant_id=$2 AND user_id=$3 AND authentication_epoch=$4 FOR UPDATE`, hash, id.TenantID, id.UserID, id.AuthEpoch).Scan(&valid)
	if err != nil {
		return repositoryError(err)
	}
	if !valid {
		return ErrUnauthorized
	}
	return nil
}

// AuditLoginFailure cannot assert identity from unverified submitted credentials.
// All identity/target fields remain NULL, and metadata contains no request data.
func (r *PostgresRepository) AuditLoginFailure(ctx context.Context) error {
	_, err := r.pool.Exec(ctx, `INSERT INTO audit_logs (action) VALUES ('auth.login.failure')`)
	return err
}

func repositoryError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	return err
}

func rollback(tx pgx.Tx) {
	// Rollback must still release the transaction when the request was canceled.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}
