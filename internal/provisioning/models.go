// Package provisioning coordinates one transaction across tenant creation,
// fixed role seeding, audits and (future, gated) platform onboarding preparation.
package provisioning

import (
	"errors"
	"time"
)

var (
	ErrPersistence                    = errors.New("provisioning persistence failed; commit outcome may require reconciliation")
	ErrInvitationLifecycleUnavailable = errors.New("platform provisioning is unavailable until secure invitation lifecycle is ready")
)

type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
type BootstrapRequest struct {
	Approved, ExistingTenant bool
	Name, Code, AdminUserID  string
}
type BootstrapResult struct{ TenantID, RoleID, AdminUserID string }
type PlatformRequest struct{ Name, Code, InitialAdminEmail string }

// PendingResult is not an onboarded tenant or an authentication credential.
type PendingResult struct {
	Tenant          Tenant `json:"tenant"`
	RoleID          string `json:"role_id"`
	InvitationID    string `json:"invitation_id"`
	OnboardingState string `json:"onboarding_state"`
	DeliveryState   string `json:"delivery_state"`
}
