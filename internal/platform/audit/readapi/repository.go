package auditapi

import (
	"context"
	"encoding/json"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
)

type Repository struct{ policy *policy.Policy }

func NewRepository(db *pgxpool.Pool) *Repository { return &Repository{policy: policy.NewPolicy(db)} }
func (r *Repository) List(ctx context.Context, id platformauth.Identity, q Query) (Page, error) {
	out := Page{Items: []Event{}, Page: q.Page, PageSize: q.PageSize}
	err := r.policy.WithTransaction(ctx, id, []string{"platform_audit:read"}, func(tx pgx.Tx) error {
		filter := ` WHERE created_at>=$1 AND created_at<$2 AND ($3::text='' OR target_tenant_id=NULLIF($3,'')::uuid) AND ($4::text='' OR actor_platform_user_id=NULLIF($4,'')::uuid) AND ($5='' OR action=$5)`
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM platform_audit_logs`+filter, q.From, q.To, q.TenantID, q.ActorID, q.Action).Scan(&out.Total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id::text,actor_kind,actor_platform_user_id::text,actor_user_id::text,operator_ref,action,target_type,target_id::text,target_tenant_id::text,correlation_id::text,metadata,created_at FROM platform_audit_logs`+filter+` ORDER BY created_at DESC,id DESC LIMIT $6 OFFSET $7`, q.From, q.To, q.TenantID, q.ActorID, q.Action, q.PageSize, (q.Page-1)*q.PageSize)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v Event
			var raw []byte
			if err = rows.Scan(&v.ID, &v.ActorKind, &v.ActorPlatformUserID, &v.ActorUserID, &v.OperatorRef, &v.Action, &v.TargetType, &v.TargetID, &v.TargetTenantID, &v.CorrelationID, &raw, &v.CreatedAt); err != nil {
				return err
			}
			v.Metadata = safeMetadata(raw)
			out.Items = append(out.Items, v)
		}
		return rows.Err()
	})
	if err != nil {
		return Page{}, access.DBError(err)
	}
	return out, nil
}

// Unknown keys and unexpected values are omitted, rather than exposing arbitrary
// DB/provider/request material through an otherwise privileged audit endpoint.
func safeMetadata(raw []byte) map[string]string {
	out := map[string]string{}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return out
	}
	for key, value := range fields {
		var text string
		if json.Unmarshal(value, &text) != nil {
			continue
		}
		switch key {
		case "session_id", "role_id", "related_id", "correlation_id":
			if access.UUID(text) {
				out[key] = text
			}
		case "source":
			switch text {
			case "platform_api", "administrative_cli", "platform_provisioning", "development_onboarding", "development_delivery", "tenant_suspension":
				out[key] = text
			}
		case "reason_code":
			switch text {
			case "administrative", "security", "contract":
				out[key] = text
			}
		case "delivery_state":
			switch text {
			case "pending", "sent", "failed", "unknown", "manual_required":
				out[key] = text
			}
		}
	}
	return out
}
