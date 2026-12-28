package tenant

import (
	"context"
	"github.com/uttam/multitenant-user-management/internal/telemetry"
	"strings"

	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
)

type Repository interface {
	Provision(context.Context, CreateRequest) (Tenant, error)
	Get(context.Context, auth.Identity) (Tenant, error)
	Update(context.Context, auth.Identity, UpdateRequest) (Tenant, error)
	SetStatus(context.Context, auth.Identity, StatusRequest) (Tenant, error)
}
type Service struct {
	repo   Repository
	policy access.Policy
}

func NewService(repo Repository, policy access.Policy) *Service {
	return &Service{repo: repo, policy: policy}
}

// Provision is for the explicit administrative CLI only; no HTTP route calls it.
func (s *Service) Provision(ctx context.Context, req CreateRequest) (Tenant, error) {
	ctx, finishSpan := telemetry.Start(ctx, "tenant.provision")
	defer finishSpan()
	req, err := NormalizeCreate(req)
	if err != nil {
		return Tenant{}, err
	}
	return s.repo.Provision(ctx, req)
}

func NormalizeCreate(req CreateRequest) (CreateRequest, error) {
	name, code, err := provisioning.NormalizeCreate(req.Name, req.Code)
	if err != nil {
		return CreateRequest{}, err
	}
	return CreateRequest{Name: name, Code: code}, nil
}
func validName(name string) bool { return provisioning.ValidName(name) }
func (s *Service) Get(ctx context.Context, id auth.Identity) (Tenant, error) {
	ctx, finishSpan := telemetry.Start(ctx, "tenant.get")
	defer finishSpan()
	if err := access.Check(ctx, s.policy, id, "tenant.read"); err != nil {
		return Tenant{}, err
	}
	ctx = access.Bind(ctx, s.policy, "tenant.read")
	return s.repo.Get(ctx, id)
}
func (s *Service) Update(ctx context.Context, id auth.Identity, req UpdateRequest) (Tenant, error) {
	ctx, finishSpan := telemetry.Start(ctx, "tenant.update")
	defer finishSpan()
	if err := access.Check(ctx, s.policy, id, "tenant.update"); err != nil {
		return Tenant{}, err
	}
	ctx = access.Bind(ctx, s.policy, "tenant.update")
	req.Name = strings.TrimSpace(req.Name)
	if !validName(req.Name) || req.ExpectedUpdatedAt.IsZero() {
		return Tenant{}, access.ErrInvalid
	}
	return s.repo.Update(ctx, id, req)
}
func (s *Service) SetStatus(ctx context.Context, id auth.Identity, req StatusRequest) (Tenant, error) {
	ctx, finishSpan := telemetry.Start(ctx, "tenant.setstatus")
	defer finishSpan()
	if err := access.Check(ctx, s.policy, id, "tenant.status"); err != nil {
		return Tenant{}, err
	}
	ctx = access.Bind(ctx, s.policy, "tenant.status")
	if !access.Status(req.Status) || req.ExpectedUpdatedAt.IsZero() {
		return Tenant{}, access.ErrInvalid
	}
	return s.repo.SetStatus(ctx, id, req)
}
