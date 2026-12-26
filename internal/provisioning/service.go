package provisioning

import (
	"context"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
)

type Beginner interface {
	Begin(context.Context) (pgx.Tx, error)
}
type Service struct {
	db            Beginner
	policy        *policy.Policy
	invitations   InvitationLifecycle
	invitationTTL time.Duration
}

func NewService(db Beginner) *Service {
	return &Service{db: db, policy: policy.NewPolicy(db), invitationTTL: 24 * time.Hour}
}
func (s *Service) legacyTransaction(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return translate(err)
	}
	defer access.Rollback(tx)
	if err := fn(tx); err != nil {
		return translate(err)
	}
	return translate(tx.Commit(ctx))
}

// LegacyCreate is operator-only through the existing CLI/service wrapper. It
// preserves an active tenant with no automatic user/role/invitation creation.
func (s *Service) LegacyCreate(ctx context.Context, name, code string) (Tenant, error) {
	name, code, err := NormalizeCreate(name, code)
	if err != nil {
		return Tenant{}, err
	}
	var tenant Tenant
	err = s.legacyTransaction(ctx, func(tx pgx.Tx) error {
		id, err := uuidTx(ctx, tx)
		if err != nil {
			return err
		}
		tenant, err = createTenantTx(ctx, tx, id, name, code, "active")
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,action,target_type,target_id,metadata) VALUES($1,'tenant.create','tenant',$1,'{"source":"administrative_cli"}')`, tenant.ID)
		return err
	})
	if err != nil {
		return Tenant{}, err
	}
	return tenant, nil
}

// LegacyBootstrap preserves the explicit known-user INITIAL-only CLI workflow.
func (s *Service) LegacyBootstrap(ctx context.Context, req BootstrapRequest) (BootstrapResult, error) {
	if !req.Approved || !access.UUID(req.AdminUserID) {
		return BootstrapResult{}, access.ErrInvalid
	}
	req.Code = strings.TrimSpace(req.Code)
	if req.Code == "" || !utf8.ValidString(req.Code) || utf8.RuneCountInString(req.Code) > 50 || strings.ContainsRune(req.Code, 0) {
		return BootstrapResult{}, access.ErrInvalid
	}
	if !req.ExistingTenant {
		name, code, err := NormalizeCreate(req.Name, req.Code)
		if err != nil {
			return BootstrapResult{}, err
		}
		req.Name, req.Code = name, code
	}
	var result BootstrapResult
	err := s.legacyTransaction(ctx, func(tx pgx.Tx) error {
		result.AdminUserID = req.AdminUserID
		if req.ExistingTenant {
			if err := tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE code=$1 AND status='active' FOR UPDATE`, req.Code).Scan(&result.TenantID); err != nil {
				return err
			}
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users u JOIN tenant_users tu ON tu.user_id=u.id WHERE tu.tenant_id=$1 AND u.id=$2 AND u.deleted_at IS NULL AND tu.status='active' AND tu.removed_at IS NULL)`, result.TenantID, req.AdminUserID).Scan(&exists); err != nil {
				return err
			}
			if !exists {
				return access.ErrNotFound
			}
		} else {
			id, err := uuidTx(ctx, tx)
			if err != nil {
				return err
			}
			tenant, err := createTenantTx(ctx, tx, id, req.Name, req.Code, "active")
			if err != nil {
				return err
			}
			result.TenantID = tenant.ID
			var userID string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE id=$1 AND deleted_at IS NULL FOR SHARE`, req.AdminUserID).Scan(&userID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$2)`, result.TenantID, req.AdminUserID); err != nil {
				return err
			}
		}
		var onboardingAvailable bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('tenant_onboarding') IS NOT NULL`).Scan(&onboardingAvailable); err != nil {
			return err
		}
		if onboardingAvailable {
			var pending bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_onboarding WHERE tenant_id=$1)`, result.TenantID).Scan(&pending); err != nil {
				return err
			}
			if pending {
				return access.ErrConflict
			}
		}
		var initialized bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM roles WHERE tenant_id=$1) OR EXISTS(SELECT 1 FROM user_roles WHERE tenant_id=$1) OR EXISTS(SELECT 1 FROM audit_logs WHERE tenant_id=$1 AND action='tenant.admin_bootstrap')`, result.TenantID).Scan(&initialized); err != nil {
			return err
		}
		if initialized {
			return access.ErrConflict
		}
		audit := func(ctx context.Context, tx pgx.Tx, action, targetType, targetID, relatedID string) error {
			_, err := tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,action,target_type,target_id,metadata) VALUES($1,$2,$3,$4,jsonb_build_object('source','administrative_cli','related_id',$5::text))`, result.TenantID, action, targetType, targetID, relatedID)
			return err
		}
		if !req.ExistingTenant {
			if err := audit(ctx, tx, "tenant.create", "tenant", result.TenantID, ""); err != nil {
				return err
			}
			if err := audit(ctx, tx, "membership.create", "user", req.AdminUserID, ""); err != nil {
				return err
			}
		}
		roleID, err := uuidTx(ctx, tx)
		if err != nil {
			return err
		}
		result.RoleID = roleID
		if err := seedAdminRoleTx(ctx, tx, result.TenantID, roleID, audit); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, result.TenantID, req.AdminUserID, roleID); err != nil {
			return err
		}
		if err := audit(ctx, tx, "user_role.assign", "user", req.AdminUserID, roleID); err != nil {
			return err
		}
		return audit(ctx, tx, "tenant.admin_bootstrap", "user", req.AdminUserID, roleID)
	})
	if err != nil {
		return BootstrapResult{}, err
	}
	return result, nil
}

// InvitationLifecycle is implemented by the reviewed capability boundary. It
// reserves delivery metadata in this transaction and sends only after commit.
type InvitationLifecycle interface {
	Ready() bool
	NewInvitation() (string, []byte, error)
	QueueInvitationTx(context.Context, pgx.Tx, string, string, string) (func(context.Context), error)
}

func NewPlatformService(db Beginner, lifecycle InvitationLifecycle, ttl time.Duration) (*Service, error) {
	if lifecycle == nil || !lifecycle.Ready() || ttl < time.Minute || ttl > 7*24*time.Hour {
		return nil, ErrInvitationLifecycleUnavailable
	}
	s := NewService(db)
	s.invitations = lifecycle
	s.invitationTTL = ttl
	return s, nil
}

// The legacy constructor stays gated; platform composition must explicitly supply
// a ready invitation lifecycle. Replay never creates or resends a capability.
func (s *Service) ProvisionPlatform(ctx context.Context, actor platformauth.Identity, req PlatformRequest, key string) (PendingResult, error) {
	if s.invitations == nil || !s.invitations.Ready() {
		return PendingResult{}, ErrInvitationLifecycleUnavailable
	}
	var raw string
	var send func(context.Context)
	seed := func() ([]byte, error) {
		var digest []byte
		var err error
		raw, digest, err = s.invitations.NewInvitation()
		return digest, err
	}
	queue := func(tx pgx.Tx, id, email string) error {
		var err error
		send, err = s.invitations.QueueInvitationTx(ctx, tx, id, email, raw)
		return err
	}
	result, err := s.provisionPendingDelivery(ctx, actor, req, key, seed, queue)
	raw = ""
	if err != nil {
		return PendingResult{}, err
	}
	if send != nil {
		bounded, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		send(bounded)
	}
	return result, nil
}
