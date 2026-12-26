// Package auditapi exposes only control-plane audit reads. It is separate from
// the low-level audit writer to avoid an auth -> audit -> auth dependency cycle.
package auditapi

import "time"

type Event struct {
	ID                  string            `json:"id"`
	ActorKind           string            `json:"actor_kind"`
	ActorPlatformUserID *string           `json:"actor_platform_user_id,omitempty"`
	ActorUserID         *string           `json:"actor_user_id,omitempty"`
	OperatorRef         *string           `json:"operator_ref,omitempty"`
	Action              string            `json:"action"`
	TargetType          string            `json:"target_type"`
	TargetID            *string           `json:"target_id,omitempty"`
	TargetTenantID      *string           `json:"target_tenant_id,omitempty"`
	CorrelationID       string            `json:"correlation_id"`
	Metadata            map[string]string `json:"metadata"`
	CreatedAt           time.Time         `json:"created_at"`
}
type Page struct {
	Items    []Event `json:"items"`
	Page     int     `json:"page"`
	PageSize int     `json:"page_size"`
	Total    int64   `json:"total"`
}
type Query struct {
	Page, PageSize            int
	TenantID, ActorID, Action string
	From, To                  time.Time
}
