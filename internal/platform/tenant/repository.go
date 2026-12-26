package platformtenant

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
)

type Repository struct {
	db     *pgxpool.Pool
	policy *policy.Policy
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db, policy: policy.NewPolicy(db)}
}

const tenantSelect = `SELECT t.id::text,t.name,t.code,t.status,t.created_at,t.updated_at,o.state FROM tenants t LEFT JOIN tenant_onboarding o ON o.tenant_id=t.id `

func scan(row pgx.Row) (Metadata, error) {
	var v Metadata
	err := row.Scan(&v.ID, &v.Name, &v.Code, &v.Status, &v.CreatedAt, &v.UpdatedAt, &v.OnboardingState)
	if errors.Is(err, pgx.ErrNoRows) {
		err = access.ErrNotFound
	}
	return v, err
}
func (r *Repository) Get(ctx context.Context, actor platformauth.Identity, id string) (Metadata, error) {
	var out Metadata
	err := r.policy.WithTransaction(ctx, actor, []string{"platform_tenant:read"}, func(tx pgx.Tx) error {
		var err error
		out, err = scan(tx.QueryRow(ctx, tenantSelect+` WHERE t.id=$1`, id))
		return err
	})
	if err != nil {
		return Metadata{}, access.DBError(err)
	}
	return out, nil
}
func (r *Repository) List(ctx context.Context, actor platformauth.Identity, q ListQuery) (Page, error) {
	out := Page{Items: []Metadata{}, Page: q.Page, PageSize: q.PageSize}
	err := r.policy.WithTransaction(ctx, actor, []string{"platform_tenant:read"}, func(tx pgx.Tx) error {
		filter := ` WHERE ($1='' OR t.status=$1) AND ($2='' OR t.code=$2) AND ($3='' OR strpos(LOWER(t.name),LOWER($3))>0 OR strpos(LOWER(t.code),LOWER($3))>0)`
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tenants t`+filter, q.Status, q.Code, q.Search).Scan(&out.Total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, tenantSelect+filter+` ORDER BY t.created_at DESC,t.id DESC LIMIT $4 OFFSET $5`, q.Status, q.Code, q.Search, q.PageSize, (q.Page-1)*q.PageSize)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scan(rows)
			if err != nil {
				return err
			}
			out.Items = append(out.Items, v)
		}
		return rows.Err()
	})
	if err != nil {
		return Page{}, access.DBError(err)
	}
	return out, nil
}
func (r *Repository) Update(ctx context.Context, actor platformauth.Identity, id string, req UpdateRequest) (Metadata, error) {
	var out Metadata
	err := r.policy.WithTransaction(ctx, actor, []string{"platform_tenant:update"}, func(tx pgx.Tx) error {
		v, err := scan(tx.QueryRow(ctx, tenantSelect+` WHERE t.id=$1 FOR UPDATE OF t`, id))
		if err != nil {
			return err
		}
		if !v.UpdatedAt.Equal(req.ExpectedUpdatedAt) {
			return access.ErrConflict
		}
		if _, err = tx.Exec(ctx, `UPDATE tenants SET name=$2,updated_at=GREATEST(updated_at+INTERVAL '1 microsecond',clock_timestamp()) WHERE id=$1`, id, req.Name); err != nil {
			return err
		}
		if _, err = audit.AppendEventTx(ctx, tx, audit.Event{ActorKind: "platform_user", ActorID: actor.PlatformUserID, Action: "platform.tenant.update", TargetType: "tenant", TargetID: id, TenantID: id, Details: audit.Details{Source: "platform_api"}}); err != nil {
			return err
		}
		out, err = scan(tx.QueryRow(ctx, tenantSelect+` WHERE t.id=$1`, id))
		return err
	})
	if err != nil {
		return Metadata{}, access.DBError(err)
	}
	return out, nil
}
func (r *Repository) Lifecycle(ctx context.Context, actor platformauth.Identity, id, status string, req LifecycleRequest) (Metadata, error) {
	permission, action := "platform_tenant:suspend", "platform.tenant.suspend"
	if status == "active" {
		permission, action = "platform_tenant:reactivate", "platform.tenant.reactivate"
	}
	var out Metadata
	err := r.policy.WithTransaction(ctx, actor, []string{permission}, func(tx pgx.Tx) error {
		v, err := scan(tx.QueryRow(ctx, tenantSelect+` WHERE t.id=$1 FOR UPDATE OF t`, id))
		if err != nil {
			return err
		}
		if !v.UpdatedAt.Equal(req.ExpectedUpdatedAt) {
			return access.ErrConflict
		}
		if v.OnboardingState != nil {
			var state string
			if err = tx.QueryRow(ctx, `SELECT state FROM tenant_onboarding WHERE tenant_id=$1 FOR UPDATE`, id).Scan(&state); err != nil {
				return err
			}
			if status == "active" && state != "active" {
				return access.ErrConflict
			}
			if status == "suspended" && state == "pending_admin" {
				if _, err = tx.Exec(ctx, `UPDATE tenant_onboarding SET administratively_blocked=TRUE,version=version+1,updated_at=clock_timestamp() WHERE tenant_id=$1`, id); err != nil {
					return err
				}
			}
		}
		if status == "suspended" {
			// Tenant is locked first. Serialize each invitation before its proof, matching
			// acceptance/reissue. Even an already-suspended pending tenant is blocked.
			rows, err := tx.Query(ctx, `SELECT id::text FROM tenant_invitations WHERE tenant_id=$1 AND accepted_at IS NULL AND revoked_at IS NULL ORDER BY id FOR UPDATE`, id)
			if err != nil {
				return err
			}
			var ids []string
			for rows.Next() {
				var inv string
				if err = rows.Scan(&inv); err != nil {
					rows.Close()
					return err
				}
				ids = append(ids, inv)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
			for _, inv := range ids {
				if _, err = tx.Exec(ctx, `UPDATE invitation_verifications SET revoked_at=clock_timestamp() WHERE invitation_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, inv); err != nil {
					return err
				}
				if _, err = tx.Exec(ctx, `UPDATE tenant_invitations SET revoked_at=clock_timestamp(),revocation_reason='tenant_suspended',version=version+1 WHERE id=$1`, inv); err != nil {
					return err
				}
				if _, err = audit.AppendEventTx(ctx, tx, audit.Event{ActorKind: "platform_user", ActorID: actor.PlatformUserID, Action: "platform.invitation.revoke", TargetType: "invitation", TargetID: inv, TenantID: id, Details: audit.Details{Source: "tenant_suspension", ReasonCode: req.ReasonCode}}); err != nil {
					return err
				}
			}
		}
		// Migration 006, required at startup, advances epoch/revokes all refresh rows
		// on actual active->suspended transitions. Reactivation never resets epoch.
		if _, err = tx.Exec(ctx, `UPDATE tenants SET status=$2,updated_at=GREATEST(updated_at+INTERVAL '1 microsecond',clock_timestamp()) WHERE id=$1`, id, status); err != nil {
			return err
		}
		if _, err = audit.AppendEventTx(ctx, tx, audit.Event{ActorKind: "platform_user", ActorID: actor.PlatformUserID, Action: action, TargetType: "tenant", TargetID: id, TenantID: id, Details: audit.Details{Source: "platform_api", ReasonCode: req.ReasonCode}}); err != nil {
			return err
		}
		out, err = scan(tx.QueryRow(ctx, tenantSelect+` WHERE t.id=$1`, id))
		return err
	})
	if err != nil {
		return Metadata{}, access.DBError(err)
	}
	return out, nil
}
