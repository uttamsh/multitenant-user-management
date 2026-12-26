// Package invitation implements capability-bound initial tenant onboarding.
package invitation

import (
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"log/slog"
	"time"
)

var ErrUnavailable = platformauth.ErrUnavailable

type Options struct {
	Logger                         *slog.Logger `json:"-"`
	Environment                    string
	DevelopmentProofs              bool
	InvitationTTL, VerificationTTL time.Duration
}
type Metadata struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	Purpose       string    `json:"purpose"`
	RecipientHint string    `json:"recipient_hint"`
	Generation    int64     `json:"generation"`
	Status        string    `json:"status"`
	ExpiresAt     time.Time `json:"expires_at"`
	Version       int64     `json:"version"`
	DeliveryState string    `json:"delivery_state"`
}
type Page struct {
	Items    []Metadata `json:"items"`
	Page     int        `json:"page"`
	PageSize int        `json:"page_size"`
	Total    int64      `json:"total"`
}
type TokenRequest struct {
	InvitationToken string `json:"invitation_token"`
}
type AcceptExisting struct {
	InvitationToken   string `json:"invitation_token"`
	VerificationToken string `json:"verification_token"`
	Password          string `json:"password"`
}
type AcceptNew struct {
	InvitationToken   string `json:"invitation_token"`
	VerificationToken string `json:"verification_token"`
	FullName          string `json:"full_name"`
	Password          string `json:"password"`
}
type InspectResult struct {
	TenantName    string    `json:"tenant_name"`
	TenantCode    string    `json:"tenant_code"`
	RecipientHint string    `json:"recipient_hint"`
	ExpiresAt     time.Time `json:"expires_at"`
}
type ReissueRequest struct {
	ExpectedVersion int64 `json:"expected_version"`
}
type RevokeRequest struct {
	ExpectedVersion int64  `json:"expected_version"`
	ReasonCode      string `json:"reason_code"`
}
type Accepted struct {
	Status string `json:"status"`
}
