package auditapi

import (
	"context"
	"github.com/uttam/multitenant-user-management/internal/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"time"
)

type Service struct{ repo *Repository }

func NewService(r *Repository) *Service { return &Service{r} }

var actions = map[string]bool{
	"platform.tenant.rate_limit.configure": true,
	"platform.bootstrap":                   true, "platform.user.create": true, "platform.user.status": true, "platform.user_role.assign": true, "platform.user_role.remove": true,
	"platform.auth.login.success": true, "platform.auth.login.failure": true, "platform.auth.logout": true, "platform.auth.refresh": true, "platform.auth.refresh_replay": true,
	"platform.tenant.create": true, "platform.tenant.update": true, "platform.tenant.suspend": true, "platform.tenant.reactivate": true, "platform.tenant.activate": true,
	"platform.role.create": true, "platform.permission.create": true, "platform.role_permission.assign": true, "platform.invitation.issue": true, "platform.invitation.reissue": true, "platform.invitation.revoke": true, "platform.invitation.delivery": true,
	"platform.membership.create": true, "platform.invitation.accept": true, "platform.invitation.verification.request": true, "platform.invitation.verification.consume": true,
}

func (s *Service) List(ctx context.Context, id platformauth.Identity, q Query) (Page, error) {
	if q.To.IsZero() {
		q.To = time.Now().UTC()
	}
	if q.From.IsZero() {
		q.From = q.To.Add(-7 * 24 * time.Hour)
	}
	if q.Page < 1 || q.Page > 1000000 || q.PageSize < 1 || q.PageSize > 100 || (q.TenantID != "" && !access.UUID(q.TenantID)) || (q.ActorID != "" && !access.UUID(q.ActorID)) || (q.Action != "" && !actions[q.Action]) || !q.From.Before(q.To) || q.To.Sub(q.From) > 31*24*time.Hour {
		return Page{}, access.ErrInvalid
	}
	return s.repo.List(ctx, id, q)
}
