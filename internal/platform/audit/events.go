package audit

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// Details is a closed metadata schema, never an arbitrary request/provider map.
type Details struct {
	Source        string `json:"source,omitempty"`
	ReasonCode    string `json:"reason_code,omitempty"`
	RelatedID     string `json:"related_id,omitempty"`
	DeliveryState string `json:"delivery_state,omitempty"`
}
type Event struct {
	ActorKind, ActorID, Action, TargetType, TargetID, TenantID, CorrelationID string
	Details                                                                   Details
}

func eventUUID(s string) bool {
	var id pgtype.UUID
	return len(s) == 36 && id.Scan(s) == nil && id.Valid && id.Bytes != [16]byte{}
}
func AppendEventTx(ctx context.Context, tx pgx.Tx, e Event) (int64, error) {
	if !eventUUID(e.TargetID) || !eventUUID(e.TenantID) || (e.CorrelationID != "" && !eventUUID(e.CorrelationID)) || len(e.Action) == 0 || len(e.Action) > 100 || len(e.TargetType) == 0 || len(e.TargetType) > 100 {
		return 0, errors.New("invalid audit event")
	}
	platformID, userID := "", ""
	switch e.ActorKind {
	case "platform_user":
		platformID = e.ActorID
	case "recipient":
		userID = e.ActorID
	case "system", "anonymous":
		if e.ActorID != "" {
			return 0, errors.New("invalid audit actor")
		}
	default:
		return 0, errors.New("invalid audit actor")
	}
	if e.ActorKind != "system" && e.ActorKind != "anonymous" && !eventUUID(e.ActorID) {
		return 0, errors.New("invalid audit actor")
	}
	b, err := json.Marshal(e.Details)
	if err != nil {
		return 0, err
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO platform_audit_logs(actor_kind,actor_platform_user_id,actor_user_id,action,target_type,target_id,target_tenant_id,correlation_id,metadata)
 VALUES($1,NULLIF($2,'')::uuid,NULLIF($3,'')::uuid,$4,$5,$6,$7,COALESCE(NULLIF($8,'')::uuid,gen_random_uuid()),$9) RETURNING id`, e.ActorKind, platformID, userID, e.Action, e.TargetType, e.TargetID, e.TenantID, e.CorrelationID, b).Scan(&id)
	return id, err
}
