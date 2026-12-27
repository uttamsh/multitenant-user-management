package ratelimit

import (
	"context"
	"errors"
	"strings"

	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
)

type Service struct {
	source  Source
	backend Backend
	metrics *Metrics
}

func NewService(source Source, backend Backend, metrics *Metrics) (*Service, error) {
	if source == nil || backend == nil || metrics == nil {
		return nil, ErrInvalid
	}
	return &Service{source: source, backend: backend, metrics: metrics}, nil
}
func (s *Service) Admit(ctx context.Context, id auth.Identity) (Decision, error) {
	if !access.UUID(id.TenantID) || !access.UUID(id.UserID) || id.AuthEpoch < 1 {
		return Decision{}, auth.ErrUnauthorized
	}
	for attempt := 0; attempt < 2; attempt++ {
		policy, err := s.source.Current(ctx, id)
		if err != nil {
			s.metrics.policyErrors.Add(1)
			return Decision{}, err
		}
		if !policy.Valid() {
			s.metrics.policyErrors.Add(1)
			return Decision{}, ErrUnavailable
		}
		decision, err := s.backend.Take(ctx, strings.ToLower(id.TenantID), policy)
		if errors.Is(err, ErrStalePolicy) {
			continue
		}
		if err != nil {
			if errors.Is(err, ErrCapacity) {
				s.metrics.capacityDenied.Add(1)
			}
			return Decision{}, err
		}
		if (decision.Exempt && !decision.Allowed) || (!decision.Allowed && decision.RetryAfter <= 0) {
			return Decision{}, ErrUnavailable
		}
		if decision.Exempt {
			s.metrics.exempt.Add(1)
		} else if decision.Allowed {
			s.metrics.allowed.Add(1)
		} else {
			s.metrics.throttled.Add(1)
		}
		return decision, nil
	}
	return Decision{}, ErrUnavailable
}

// OperatorService is a separate trusted administrative boundary. It never turns
// a platform or tenant identity into implicit quota-management authority.
type OperatorService struct{ repository *Repository }

func NewOperatorService(repository *Repository) (*OperatorService, error) {
	if repository == nil {
		return nil, ErrInvalid
	}
	return &OperatorService{repository: repository}, nil
}
func (s *OperatorService) Get(ctx context.Context, tenantID string) (Configuration, error) {
	if !access.UUID(tenantID) {
		return Configuration{}, ErrInvalid
	}
	return s.repository.Get(ctx, tenantID)
}
func (s *OperatorService) Configure(ctx context.Context, approved bool, operator audit.Operator, tenantID string, p Policy, expectedVersion int64) (Configuration, error) {
	if !approved || !operator.Valid() || !access.UUID(tenantID) || !p.Valid() || expectedVersion < 0 {
		return Configuration{}, ErrInvalid
	}
	return s.repository.Configure(ctx, operator, tenantID, p, expectedVersion)
}
func (s *OperatorService) Reset(ctx context.Context, approved bool, operator audit.Operator, tenantID string, expectedVersion int64) (Configuration, error) {
	if !approved || !operator.Valid() || !access.UUID(tenantID) || expectedVersion < 0 {
		return Configuration{}, ErrInvalid
	}
	return s.repository.Reset(ctx, operator, tenantID, expectedVersion)
}
