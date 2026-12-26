package rbac

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/auth"
)

type permissionSource interface {
	revision(context.Context, auth.Identity) (int64, error)
	snapshot(context.Context, auth.Identity) (int64, permissionSet, error)
}

type postgresPermissions struct{ db queryer }

func identityError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.ErrForbidden
	}
	return err
}

// Epoch, activity, revision and (on misses) permissions come from one statement
// snapshot. No locally cached revision/epoch can replace this authoritative read.
func (p postgresPermissions) revision(ctx context.Context, id auth.Identity) (int64, error) {
	var revision, epoch int64
	var active bool
	err := p.db.QueryRow(ctx, `SELECT t.authorization_revision,t.authentication_epoch,(`+identityActive+`)`+identityRows, id.TenantID, id.UserID).Scan(&revision, &epoch, &active)
	if err != nil {
		return 0, identityError(err)
	}
	if err := auth.CheckEpoch(active, epoch, id.AuthEpoch); err != nil {
		return 0, err
	}
	return revision, nil
}
func (p postgresPermissions) snapshot(ctx context.Context, id auth.Identity) (int64, permissionSet, error) {
	var revision, epoch int64
	var active bool
	var actions []string
	err := p.db.QueryRow(ctx, `SELECT t.authorization_revision,t.authentication_epoch,(`+identityActive+`),ARRAY(
 SELECT DISTINCT p.resource||'.'||p.action FROM user_roles ur
 JOIN roles r ON r.tenant_id=ur.tenant_id AND r.id=ur.role_id
 JOIN role_permissions rp ON rp.tenant_id=r.tenant_id AND rp.role_id=r.id
 JOIN permissions p ON p.id=rp.permission_id WHERE ur.tenant_id=$1 AND ur.user_id=$2)`+identityRows, id.TenantID, id.UserID).Scan(&revision, &epoch, &active, &actions)
	if err != nil {
		return 0, 0, identityError(err)
	}
	if err := auth.CheckEpoch(active, epoch, id.AuthEpoch); err != nil {
		return 0, 0, err
	}
	return revision, permissionsFromActions(actions), nil
}
