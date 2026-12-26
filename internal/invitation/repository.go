package invitation

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
)

type Repository struct{ db *pgxpool.Pool }

func NewRepository(db *pgxpool.Pool) *Repository { return &Repository{db: db} }
func mapped(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return access.ErrNotFound
	}
	return access.DBError(err)
}

type locked struct {
	ID, TenantID, RoleID, Recipient, TenantName, TenantCode, State, Status string
	Generation, Version                                                    int64
	ExpiresAt                                                              time.Time
	Blocked, Revoked, Accepted                                             bool
}

func (r *Repository) transaction(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer access.Rollback(tx)
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// routing hints never grant authority. Acceptance rechecks every binding under
// tenant -> onboarding -> invitation -> verification -> global identity locks.
func (r *Repository) route(ctx context.Context, hash []byte) (string, error) {
	var id string
	err := r.db.QueryRow(ctx, `SELECT tenant_id::text FROM tenant_invitations WHERE token_hash=$1`, hash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", platformauth.ErrUnauthorized
	}
	return id, err
}
func lockTenant(ctx context.Context, tx pgx.Tx, tenantID string) error {
	var id string
	return mapped(tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&id))
}
func lockInvitation(ctx context.Context, tx pgx.Tx, tenantID, invitationID string, hash []byte) (locked, error) {
	var v locked
	if err := lockTenant(ctx, tx, tenantID); err != nil {
		return v, err
	}
	// Always lock onboarding first, even for a token lookup.
	var state string
	err := tx.QueryRow(ctx, `SELECT state FROM tenant_onboarding WHERE tenant_id=$1 FOR UPDATE`, tenantID).Scan(&state)
	if err != nil {
		return v, mapped(err)
	}
	err = tx.QueryRow(ctx, `SELECT i.id::text,i.tenant_id::text,i.role_id::text,i.recipient_email,i.generation,i.version,i.expires_at,i.revoked_at IS NOT NULL,i.accepted_at IS NOT NULL,
 t.name,t.code,t.status,o.state,o.administratively_blocked FROM tenant_invitations i JOIN tenants t ON t.id=i.tenant_id JOIN tenant_onboarding o ON o.tenant_id=i.tenant_id
 WHERE i.tenant_id=$1 AND (($2::text<>'' AND i.id=NULLIF($2,'')::uuid) OR ($2::text='' AND i.token_hash=$3)) FOR UPDATE OF i`, tenantID, invitationID, hash).Scan(&v.ID, &v.TenantID, &v.RoleID, &v.Recipient, &v.Generation, &v.Version, &v.ExpiresAt, &v.Revoked, &v.Accepted, &v.TenantName, &v.TenantCode, &v.Status, &v.State, &v.Blocked)
	return v, mapped(err)
}
func eligible(ctx context.Context, tx pgx.Tx, v locked) error {
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if v.Revoked || v.Accepted || !now.Before(v.ExpiresAt) || v.State != "pending_admin" || v.Blocked || v.Status != "suspended" {
		return platformauth.ErrUnauthorized
	}
	return nil
}
func mask(email string) string {
	if i := strings.LastIndexByte(email, '@'); i > 0 {
		return "***" + email[i:]
	}
	return "***"
}
func tokenError(err error) error {
	if errors.Is(err, access.ErrNotFound) {
		return platformauth.ErrUnauthorized
	}
	return err
}

const metadataSelect = `SELECT i.id::text,i.tenant_id::text,i.purpose,i.recipient_email,i.generation,
 CASE WHEN i.accepted_at IS NOT NULL THEN 'accepted' WHEN i.revoked_at IS NOT NULL THEN 'revoked' WHEN i.expires_at<=clock_timestamp() THEN 'expired' ELSE 'pending' END,
 i.expires_at,i.version,COALESCE((SELECT CASE WHEN d.state='pending' AND d.created_at<clock_timestamp()-interval '10 minutes' THEN 'manual_required' ELSE d.state END FROM invitation_delivery_attempts d WHERE d.invitation_id=i.id AND d.purpose='invitation' ORDER BY d.attempt_number DESC LIMIT 1),'pending') FROM tenant_invitations i `

func scanMetadata(row pgx.Row) (Metadata, error) {
	var v Metadata
	err := row.Scan(&v.ID, &v.TenantID, &v.Purpose, &v.RecipientHint, &v.Generation, &v.Status, &v.ExpiresAt, &v.Version, &v.DeliveryState)
	v.RecipientHint = mask(v.RecipientHint)
	return v, mapped(err)
}
