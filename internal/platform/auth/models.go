// Package auth provides platform identity storage and trusted operator workflows.
// Platform HTTP components require the complete opt-in controlled-development bundle.
package auth

import (
	"errors"
	"time"
)

var (
	ErrInvalid      = errors.New("invalid platform request")
	ErrConflict     = errors.New("platform resource conflict or stale version")
	ErrNotFound     = errors.New("platform resource not found")
	ErrPersistence  = errors.New("platform persistence failed")
	ErrUnauthorized = errors.New("invalid platform authentication")
	ErrForbidden    = errors.New("platform access forbidden")
	ErrUnavailable  = errors.New("required platform capability unavailable")
)

// Development defaults do not establish production assurance.
const (
	DefaultAccessTokenTTL = 15 * time.Minute
	DefaultSessionTTL     = 24 * time.Hour
	DefaultInvitationTTL  = 24 * time.Hour
	InvitationEntropyBits = 256
	DefaultIdempotencyTTL = 24 * time.Hour
	DefaultPageSize       = 20
	MaxPageSize           = 100
)

// Identity cannot be used as the tenant auth.Identity.
type Identity struct {
	PlatformUserID string
	SessionID      string
	AuthEpoch      int64
}

type User struct {
	ID                  string
	Email               string
	DisplayName         string
	Status              string
	AuthenticationEpoch int64
	Version             int64
	CreatedAt           time.Time
	UpdatedAt           time.Time
	SuspendedAt         *time.Time
}

type Session struct {
	ID                  string
	PlatformUserID      string
	AuthenticationEpoch int64
	AbsoluteExpiresAt   time.Time
	RevokedAt           *time.Time
}

// RefreshRecord contains a digest only; it is not a credential or a wire DTO.
type RefreshRecord struct {
	ID        string
	SessionID string
	Hash      []byte `json:"-"`
	ParentID  *string
	ExpiresAt time.Time
}

type CreateUser struct {
	Email        string
	DisplayName  string
	PasswordHash []byte `json:"-"`
}
