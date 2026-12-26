// Package tenant manages control-plane metadata, never tenant business data.
package platformtenant

import (
	"github.com/uttam/multitenant-user-management/internal/provisioning"
	"time"
)

type Metadata struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Code            string    `json:"code"`
	Status          string    `json:"status"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	OnboardingState *string   `json:"onboarding_state"`
}
type Page struct {
	Items    []Metadata `json:"items"`
	Page     int        `json:"page"`
	PageSize int        `json:"page_size"`
	Total    int64      `json:"total"`
}
type ListQuery struct {
	Page, PageSize       int
	Status, Code, Search string
}
type CreateRequest struct {
	Name              string `json:"name"`
	Code              string `json:"code"`
	InitialAdminEmail string `json:"initial_admin_email"`
}
type UpdateRequest struct {
	Name              string    `json:"name"`
	ExpectedUpdatedAt time.Time `json:"expected_updated_at" example:"2026-01-02T03:04:05.123456Z"`
}
type LifecycleRequest struct {
	ExpectedUpdatedAt time.Time `json:"expected_updated_at" example:"2026-01-02T03:04:05.123456Z"`
	ReasonCode        string    `json:"reason_code" enums:"administrative,security,contract"`
}

type ProvisionResult = provisioning.PendingResult
