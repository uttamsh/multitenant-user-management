package tenant

import (
	"context"
	"errors"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/auth"
)

type tenantPolicy struct {
	only string
	seen []string
}

func (p *tenantPolicy) Check(_ context.Context, _ auth.Identity, a string) error {
	p.seen = append(p.seen, a)
	if a != p.only {
		return auth.ErrForbidden
	}
	return nil
}

type tenantRepo struct {
	calls   int
	id      auth.Identity
	request any
	err     error
}

func (r *tenantRepo) value() Tenant {
	return Tenant{ID: actor.TenantID, Name: "Tenant", Code: "tenant", Status: "active"}
}
func (r *tenantRepo) Provision(_ context.Context, q CreateRequest) (Tenant, error) {
	r.calls++
	r.request = q
	return r.value(), r.err
}
func (r *tenantRepo) Get(_ context.Context, id auth.Identity) (Tenant, error) {
	r.calls++
	r.id = id
	return r.value(), r.err
}
func (r *tenantRepo) Update(_ context.Context, id auth.Identity, q UpdateRequest) (Tenant, error) {
	r.calls++
	r.id = id
	r.request = q
	return r.value(), r.err
}
func (r *tenantRepo) SetStatus(_ context.Context, id auth.Identity, q StatusRequest) (Tenant, error) {
	r.calls++
	r.id = id
	r.request = q
	return r.value(), r.err
}
func TestTenantAuthorizedServiceContracts(t *testing.T) {
	v := time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)
	for _, tc := range []struct {
		action string
		call   func(*Service) (Tenant, error)
	}{
		{"tenant.read", func(s *Service) (Tenant, error) { return s.Get(context.Background(), actor) }},
		{"tenant.update", func(s *Service) (Tenant, error) {
			return s.Update(context.Background(), actor, UpdateRequest{Name: " Changed ", ExpectedUpdatedAt: v})
		}},
		{"tenant.status", func(s *Service) (Tenant, error) {
			return s.SetStatus(context.Background(), actor, StatusRequest{Status: "suspended", ExpectedUpdatedAt: v})
		}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			for _, failure := range []error{nil, access.ErrConflict, errors.New("database offline")} {
				r := &tenantRepo{err: failure}
				p := &tenantPolicy{only: tc.action}
				got, err := tc.call(NewService(r, p))
				if !errors.Is(err, failure) || r.calls != 1 || r.id != actor || !reflect.DeepEqual(p.seen, []string{tc.action}) {
					t.Fatal("lost permission, scope or repository error")
				}
				if err == nil && got.ID != actor.TenantID {
					t.Fatal("result not forwarded")
				}
				switch q := r.request.(type) {
				case UpdateRequest:
					if q.Name != "Changed" || !q.ExpectedUpdatedAt.Equal(v) {
						t.Fatal("normalization/version lost")
					}
				case StatusRequest:
					if q.Status != "suspended" || !q.ExpectedUpdatedAt.Equal(v) {
						t.Fatal("status/version lost")
					}
				}
			}
			r := &tenantRepo{}
			_, err := tc.call(NewService(r, &tenantPolicy{only: "unrelated.permission"}))
			if !errors.Is(err, auth.ErrForbidden) || r.calls != 0 {
				t.Fatal("wrong permission reached backend")
			}
		})
	}
	r := &tenantRepo{err: access.ErrConflict}
	_, err := NewService(r, nil).Provision(context.Background(), CreateRequest{Name: " Valid ", Code: " valid "})
	if !errors.Is(err, access.ErrConflict) || r.request.(CreateRequest).Code != "valid" {
		t.Fatal("CLI normalization/error lost")
	}
	for _, q := range []UpdateRequest{{Name: "Name"}, {Name: "a\x00b", ExpectedUpdatedAt: v}, {Name: strings.Repeat("界", 201), ExpectedUpdatedAt: v}} {
		r := &tenantRepo{}
		_, err := NewService(r, &tenantPolicy{only: "tenant.update"}).Update(context.Background(), actor, q)
		if !errors.Is(err, access.ErrInvalid) || r.calls != 0 {
			t.Fatal("invalid tenant update reached backend")
		}
	}
}
func TestTenantHTTPContracts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tokens, err := auth.NewTokens(strings.Repeat("tenant-key", 5), "test", time.Minute, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pair, _, err := tokens.Issue(actor)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path, action, body string }{{"GET", "/api/v1/tenant", "tenant.read", ""}, {"PATCH", "/api/v1/tenant", "tenant.update", `{"name":"Changed","expected_updated_at":"2026-01-02T03:04:05.123456Z"}`}, {"PATCH", "/api/v1/tenant/status", "tenant.status", `{"status":"suspended","expected_updated_at":"2026-01-02T03:04:05.123456Z"}`}} {
		t.Run(tc.path+tc.method, func(t *testing.T) {
			for _, failure := range []struct {
				err    error
				status int
			}{{nil, 200}, {access.ErrInvalid, 400}, {access.ErrConflict, 409}, {access.ErrNotFound, 404}, {errors.New("secret-driver"), 500}} {
				r := &tenantRepo{err: failure.err}
				p := &tenantPolicy{only: tc.action}
				router := gin.New()
				NewHandler(NewService(r, p), tokens, time.Second).Register(router)
				q := httptest.NewRequest(tc.method, tc.path+"?tenant_id=forged", strings.NewReader(tc.body))
				q.Header.Set("Authorization", "Bearer "+pair.AccessToken)
				q.Header.Set("X-Tenant-ID", "forged")
				q.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				router.ServeHTTP(w, q)
				if w.Code != failure.status || r.id != actor || r.calls != 1 {
					t.Fatal("status or trusted scope mismatch")
				}
				if !reflect.DeepEqual(p.seen, []string{tc.action, tc.action}) {
					t.Fatal("incorrect exact permission")
				}
				if strings.Contains(w.Body.String(), "secret-driver") {
					t.Fatal("driver detail escaped")
				}
			}
			if tc.body != "" {
				for _, body := range []string{"{", strings.TrimSuffix(tc.body, "}") + `,"tenant_id":"forged"}`} {
					r := &tenantRepo{}
					router := gin.New()
					NewHandler(NewService(r, &tenantPolicy{only: tc.action}), tokens, time.Second).Register(router)
					q := httptest.NewRequest(tc.method, tc.path, strings.NewReader(body))
					q.Header.Set("Authorization", "Bearer "+pair.AccessToken)
					q.Header.Set("Content-Type", "application/json")
					w := httptest.NewRecorder()
					router.ServeHTTP(w, q)
					if w.Code != 400 || r.calls != 0 {
						t.Fatal("invalid JSON/tenant selector reached backend")
					}
				}
			}
		})
	}
}
