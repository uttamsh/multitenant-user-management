package rbac

import (
	"context"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
)

type BootstrapRequest struct {
	Approved, ExistingTenant bool
	Name, Code, AdminUserID  string
}
type BootstrapResult struct{ TenantID, RoleID, AdminUserID string }

// Bootstrap retains the explicit, initial-only known-user CLI contract.
func Bootstrap(ctx context.Context, pool *pgxpool.Pool, req BootstrapRequest) (BootstrapResult, error) {
	v, err := provisioning.NewService(pool).LegacyBootstrap(ctx, provisioning.BootstrapRequest{Approved: req.Approved, ExistingTenant: req.ExistingTenant, Name: req.Name, Code: req.Code, AdminUserID: req.AdminUserID})
	if err != nil {
		return BootstrapResult{}, err
	}
	return BootstrapResult{TenantID: v.TenantID, RoleID: v.RoleID, AdminUserID: v.AdminUserID}, nil
}
