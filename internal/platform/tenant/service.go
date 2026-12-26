package platformtenant

import (
	"context"
	"github.com/uttam/multitenant-user-management/internal/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
	"strings"
	"unicode/utf8"
)

type Service struct {
	repo         *Repository
	provisioning *provisioning.Service
}

func NewService(repo *Repository, p *provisioning.Service) *Service {
	return &Service{repo: repo, provisioning: p}
}
func (s *Service) Create(ctx context.Context, id platformauth.Identity, req CreateRequest, key string) (provisioning.PendingResult, error) {
	return s.provisioning.ProvisionPlatform(ctx, id, provisioning.PlatformRequest{Name: req.Name, Code: req.Code, InitialAdminEmail: req.InitialAdminEmail}, key)
}
func (s *Service) Get(ctx context.Context, id platformauth.Identity, target string) (Metadata, error) {
	if !access.UUID(target) {
		return Metadata{}, access.ErrInvalid
	}
	return s.repo.Get(ctx, id, target)
}
func (s *Service) List(ctx context.Context, id platformauth.Identity, q ListQuery) (Page, error) {
	q.Search = strings.TrimSpace(q.Search)
	q.Code = strings.TrimSpace(q.Code)
	if q.Page < 1 || q.Page > 1000000 || q.PageSize < 1 || q.PageSize > 100 || (q.Status != "" && !access.Status(q.Status)) || !utf8.ValidString(q.Search) || strings.ContainsRune(q.Search, 0) || utf8.RuneCountInString(q.Search) > 200 {
		return Page{}, access.ErrInvalid
	}
	if q.Code != "" {
		if _, _, err := provisioning.NormalizeCreate("filter", q.Code); err != nil {
			return Page{}, err
		}
	}
	return s.repo.List(ctx, id, q)
}
func (s *Service) Update(ctx context.Context, id platformauth.Identity, target string, req UpdateRequest) (Metadata, error) {
	req.Name = strings.TrimSpace(req.Name)
	if !access.UUID(target) || !provisioning.ValidName(req.Name) || req.ExpectedUpdatedAt.IsZero() {
		return Metadata{}, access.ErrInvalid
	}
	return s.repo.Update(ctx, id, target, req)
}
func (s *Service) Lifecycle(ctx context.Context, id platformauth.Identity, target, status string, req LifecycleRequest) (Metadata, error) {
	if !access.UUID(target) || req.ExpectedUpdatedAt.IsZero() || !access.Status(status) || (req.ReasonCode != "administrative" && req.ReasonCode != "security" && req.ReasonCode != "contract") {
		return Metadata{}, access.ErrInvalid
	}
	return s.repo.Lifecycle(ctx, id, target, status, req)
}
