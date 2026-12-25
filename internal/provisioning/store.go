package provisioning

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/tenantpermissions"
)

type auditWriter func(context.Context, pgx.Tx, string, string, string, string) error

func translate(err error) error {
	if err == nil {
		return nil
	}
	mapped := access.DBError(err)
	for _, known := range []error{access.ErrInvalid, access.ErrConflict, access.ErrNotFound, platformauth.ErrUnauthorized, platformauth.ErrForbidden, context.Canceled, context.DeadlineExceeded, ErrInvitationLifecycleUnavailable} {
		if errors.Is(mapped, known) {
			return known
		}
	}
	return ErrPersistence
}
func createTenantTx(ctx context.Context, tx pgx.Tx, id, name, code, status string) (Tenant, error) {
	var t Tenant
	err := tx.QueryRow(ctx, `INSERT INTO tenants(id,name,code,status) VALUES($1,$2,$3,$4) RETURNING id::text,name,code,status,created_at,updated_at`, id, name, code, status).Scan(&t.ID, &t.Name, &t.Code, &t.Status, &t.CreatedAt, &t.UpdatedAt)
	return t, translate(err)
}
func uuidTx(ctx context.Context, tx pgx.Tx) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&id)
	return id, translate(err)
}

// EnsurePermissionTx also backs the existing RBAC endpoint's permission seeding.
// It never begins/commits or uses a pool instead of the supplied transaction.
func EnsurePermissionTx(ctx context.Context, tx pgx.Tx, resource, action string) (string, bool, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO permissions(resource,action) VALUES($1,$2) ON CONFLICT(resource,action) DO NOTHING`, resource, action)
	if err != nil {
		return "", false, err
	}
	var id string
	err = tx.QueryRow(ctx, `SELECT id::text FROM permissions WHERE resource=$1 AND action=$2`, resource, action).Scan(&id)
	return id, tag.RowsAffected() == 1, err
}
func seedAdminRoleTx(ctx context.Context, tx pgx.Tx, tenantID, roleID string, audit auditWriter) error {
	if _, err := tx.Exec(ctx, `INSERT INTO roles(id,tenant_id,name,description) VALUES($1,$2,'tenant-admin','Initial tenant administrator')`, roleID, tenantID); err != nil {
		return translate(err)
	}
	if err := audit(ctx, tx, "role.create", "role", roleID, ""); err != nil {
		return translate(err)
	}
	for _, permission := range tenantpermissions.All() {
		id, created, err := EnsurePermissionTx(ctx, tx, permission.Resource, permission.Action)
		if err != nil {
			return translate(err)
		}
		if created {
			if err := audit(ctx, tx, "permission.create", "permission", id, ""); err != nil {
				return translate(err)
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO role_permissions(tenant_id,role_id,permission_id) VALUES($1,$2,$3)`, tenantID, roleID, id); err != nil {
			return translate(err)
		}
		if err := audit(ctx, tx, "role_permission.assign", "role", roleID, id); err != nil {
			return translate(err)
		}
	}
	return nil
}
