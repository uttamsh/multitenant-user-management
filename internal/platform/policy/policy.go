package policy

import (
	"context"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	catalog "github.com/uttam/multitenant-user-management/internal/platform/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
)

type Beginner interface {
	Begin(context.Context) (pgx.Tx, error)
}
type Policy struct{ db Beginner }

func NewPolicy(db Beginner) *Policy { return &Policy{db} }
func (p *Policy) Check(ctx context.Context, id platformauth.Identity, permissions ...string) error {
	return p.WithTransaction(ctx, id, permissions, func(pgx.Tx) error { return nil })
}

// WithTransaction checks live authority under SHARE security/session locks before
// invoking a write callback. Platform security writers take the exclusive lock.
func (p *Policy) WithTransaction(ctx context.Context, id platformauth.Identity, permissions []string, fn func(pgx.Tx) error) error {
	if fn == nil {
		return platformauth.ErrInvalid
	}
	for _, key := range permissions {
		parts := strings.Split(key, ":")
		if len(parts) != 2 || !catalog.Supported(catalog.Permission{Resource: parts[0], Action: parts[1]}) {
			return platformauth.ErrForbidden
		}
	}
	tx, err := p.db.Begin(ctx)
	if err != nil {
		return platformauth.ErrPersistence
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()
	if err := platformauth.LockRequestSecurityTx(ctx, tx); err != nil {
		return err
	}
	if err := platformauth.CheckIdentityTx(ctx, tx, id); err != nil {
		return err
	}
	for _, key := range permissions {
		parts := strings.Split(key, ":")
		var allowed bool
		err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM platform_user_roles ur JOIN platform_roles r ON r.id=ur.role_id
 JOIN platform_role_permissions rp ON rp.role_id=r.id JOIN platform_permissions p ON p.id=rp.permission_id
 WHERE ur.platform_user_id=$1 AND r.active AND p.resource=$2 AND p.action=$3)`, id.PlatformUserID, parts[0], parts[1]).Scan(&allowed)
		if err != nil {
			return platformauth.ErrPersistence
		}
		if !allowed {
			return platformauth.ErrForbidden
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	if tx.Commit(ctx) != nil {
		return platformauth.ErrPersistence
	}
	return nil
}
func Require(p *Policy, permissions ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, ok := platformauth.IdentityFromContext(c.Request.Context())
		if !ok {
			platformauth.HTTPError(c, platformauth.ErrUnauthorized)
			return
		}
		if err := p.Check(c.Request.Context(), id, permissions...); err != nil {
			platformauth.HTTPError(c, err)
			return
		}
		c.Next()
	}
}
