// Package ratelimit implements tenant-scoped admission, not authentication or RBAC.
package ratelimit

import (
	"context"
	"errors"
	"time"

	"github.com/uttam/multitenant-user-management/internal/auth"
)

var (
	ErrCommitUncertain = errors.New("quota commit outcome is uncertain; inspect the current version before retrying")
	ErrInvalid         = errors.New("invalid tenant quota")
	ErrUnavailable     = errors.New("tenant rate enforcement unavailable")
	ErrCapacity        = errors.New("tenant rate bucket capacity reached")
	ErrStalePolicy     = errors.New("tenant rate policy snapshot is stale")
	ErrConflict        = errors.New("tenant quota version conflict")
	ErrNotFound        = errors.New("tenant quota resource not found")
)

type Policy struct {
	Enabled           bool  `json:"enabled"`
	RequestsPerMinute int64 `json:"requests_per_minute"`
	Burst             int   `json:"burst_capacity"`
	Version           int64 `json:"version"`
}

func (p Policy) Valid() bool {
	return p.Version >= 0 && p.RequestsPerMinute >= 1 && p.RequestsPerMinute <= 6000000 && p.Burst >= 1 && p.Burst <= 100000 && int64(p.Burst)*60 <= p.RequestsPerMinute*86400
}

type Configuration struct {
	TenantID string `json:"tenant_id"`
	Policy
	Persisted bool       `json:"persisted"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}
type Decision struct {
	Allowed    bool
	Exempt     bool
	RetryAfter time.Duration
}

// Backend may later be implemented by a shared atomic enforcement system. A key
// is a canonical authenticated tenant UUID, never an unverified client selector.
type Backend interface {
	Take(context.Context, string, Policy) (Decision, error)
}
type Source interface {
	Current(context.Context, auth.Identity) (Policy, error)
}
