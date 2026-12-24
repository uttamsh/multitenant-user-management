package rbac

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

const objectID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

var profileVersion = strings.Repeat("a", 64)

type exactPolicy struct {
	only string
	seen []string
}

func (p *exactPolicy) Check(_ context.Context, _ auth.Identity, a string) error {
	p.seen = append(p.seen, a)
	if a != p.only {
		return auth.ErrForbidden
	}
	return nil
}

type roleRepo struct {
	calls               int
	id                  auth.Identity
	target, related, op string
	request             any
	assign              bool
	err                 error
}

func (r *roleRepo) record(id auth.Identity, op, target string, q any) {
	r.calls++
	r.id = id
	r.op = op
	r.target = target
	r.request = q
}
func (r *roleRepo) value() Role { return Role{ID: objectID, Name: "Reader", Version: profileVersion} }
func (r *roleRepo) CreateRole(_ context.Context, id auth.Identity, q CreateRoleRequest) (Role, error) {
	r.record(id, "create", "", q)
	return r.value(), r.err
}
func (r *roleRepo) ListRoles(_ context.Context, id auth.Identity, p, n int) (RolePage, error) {
	r.record(id, "list", "", [2]int{p, n})
	return RolePage{Items: []Role{r.value()}, Page: p, PageSize: n, Total: 1}, r.err
}
func (r *roleRepo) GetRole(_ context.Context, id auth.Identity, target string) (Role, error) {
	r.record(id, "get", target, nil)
	return r.value(), r.err
}
func (r *roleRepo) UpdateRole(_ context.Context, id auth.Identity, target string, q UpdateRoleRequest) (Role, error) {
	r.record(id, "update", target, q)
	return r.value(), r.err
}
func (r *roleRepo) DeleteRole(_ context.Context, id auth.Identity, target string, q DeleteRoleRequest) error {
	r.record(id, "delete", target, q)
	return r.err
}
func (r *roleRepo) Catalog(_ context.Context, id auth.Identity) ([]Permission, error) {
	r.record(id, "catalog", "", nil)
	return []Permission{{Resource: "user", Action: "read"}}, r.err
}
func (r *roleRepo) RolePermissions(_ context.Context, id auth.Identity, target string) ([]Permission, error) {
	r.record(id, "permissions", target, nil)
	return []Permission{{Resource: "user", Action: "read"}}, r.err
}
func (r *roleRepo) ChangePermission(_ context.Context, id auth.Identity, target string, q PermissionRequest, b bool) error {
	r.record(id, "permission", target, q)
	r.assign = b
	return r.err
}
func (r *roleRepo) UserRoles(_ context.Context, id auth.Identity, target string) ([]Role, error) {
	r.record(id, "roles", target, nil)
	return []Role{r.value()}, r.err
}
func (r *roleRepo) ChangeUserRole(_ context.Context, id auth.Identity, target, related string, b bool) error {
	r.record(id, "assignment", target, nil)
	r.related = related
	r.assign = b
	return r.err
}
func (r *roleRepo) Effective(_ context.Context, id auth.Identity, target string) ([]Permission, error) {
	r.record(id, "effective", target, nil)
	return []Permission{{Resource: "user", Action: "read"}}, r.err
}

func TestRBACAuthorizedServiceContracts(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		action string
		call   func(*Service) error
	}{
		{"role.create", func(s *Service) error {
			_, e := s.CreateRole(ctx, testID, CreateRoleRequest{Name: " Reader ", Description: " Text "})
			return e
		}},
		{"role.read", func(s *Service) error { _, e := s.ListRoles(ctx, testID, 1, 100); return e }},
		{"role.read", func(s *Service) error { _, e := s.GetRole(ctx, testID, objectID); return e }},
		{"role.update", func(s *Service) error {
			_, e := s.UpdateRole(ctx, testID, objectID, UpdateRoleRequest{Name: " Reader ", Description: " Text ", ExpectedVersion: profileVersion})
			return e
		}},
		{"role.delete", func(s *Service) error { return s.DeleteRole(ctx, testID, objectID, DeleteRoleRequest{profileVersion}) }},
		{"permission.read", func(s *Service) error { _, e := s.Catalog(ctx, testID); return e }},
		{"role.read", func(s *Service) error { _, e := s.RolePermissions(ctx, testID, objectID); return e }},
		{"role_permission.assign", func(s *Service) error {
			return s.ChangePermission(ctx, testID, objectID, PermissionRequest{"user", "read"}, true)
		}},
		{"role_permission.remove", func(s *Service) error {
			return s.ChangePermission(ctx, testID, objectID, PermissionRequest{"user", "read"}, false)
		}},
		{"user_permission.read", func(s *Service) error { _, e := s.UserRoles(ctx, testID, objectID); return e }},
		{"user_role.assign", func(s *Service) error { return s.ChangeUserRole(ctx, testID, objectID, objectID, true) }},
		{"user_role.remove", func(s *Service) error { return s.ChangeUserRole(ctx, testID, objectID, objectID, false) }},
		{"user_permission.read", func(s *Service) error { _, e := s.Effective(ctx, testID, objectID, false); return e }},
		{"identity.active", func(s *Service) error { _, e := s.Effective(ctx, testID, objectID, true); return e }},
	} {
		t.Run(tc.action, func(t *testing.T) {
			for _, failure := range []error{nil, access.ErrConflict, access.ErrNotFound, errors.New("backend offline")} {
				r := &roleRepo{err: failure}
				p := &exactPolicy{only: tc.action}
				err := tc.call(NewService(r, p))
				if !errors.Is(err, failure) || r.calls != 1 || r.id != testID || !reflect.DeepEqual(p.seen, []string{tc.action}) {
					t.Fatal("permission/scope/result propagation mismatch")
				}
				switch q := r.request.(type) {
				case CreateRoleRequest:
					if q.Name != "Reader" || q.Description != "Text" {
						t.Fatal("create normalization failed")
					}
				case UpdateRoleRequest:
					if q.Name != "Reader" || q.Description != "Text" || q.ExpectedVersion != profileVersion {
						t.Fatal("update/version lost")
					}
				case DeleteRoleRequest:
					if q.ExpectedVersion != profileVersion {
						t.Fatal("delete version lost")
					}
				}
				if r.op == "assignment" && (r.related != objectID || r.assign != strings.HasSuffix(tc.action, "assign")) {
					t.Fatal("assignment target/direction changed")
				}
				if r.op == "permission" && r.assign != strings.HasSuffix(tc.action, "assign") {
					t.Fatal("grant/revoke direction changed")
				}
				if tc.action == "identity.active" && r.target != testID.UserID {
					t.Fatal("self permissions trusted submitted target")
				}
			}
			r := &roleRepo{}
			if e := tc.call(NewService(r, &exactPolicy{only: "unrelated.permission"})); !errors.Is(e, auth.ErrForbidden) || r.calls != 0 {
				t.Fatal("wrong permission reached backend")
			}
		})
	}
	for _, call := range []func(*Service) error{
		func(s *Service) error {
			_, e := s.UpdateRole(ctx, testID, objectID, UpdateRoleRequest{Name: "Name", ExpectedVersion: "bad"})
			return e
		},
		func(s *Service) error {
			_, e := s.UpdateRole(ctx, testID, objectID, UpdateRoleRequest{Name: "a\x00b", ExpectedVersion: profileVersion})
			return e
		},
		func(s *Service) error {
			return s.ChangePermission(ctx, testID, objectID, PermissionRequest{"role_permission", "read"}, true)
		},
		func(s *Service) error { return s.ChangeUserRole(ctx, testID, "bad", objectID, true) },
	} {
		r := &roleRepo{}
		if e := call(NewService(r, validationPolicy{})); !errors.Is(e, access.ErrInvalid) || r.calls != 0 {
			t.Fatal("invalid RBAC request reached repository")
		}
	}
}

type validationPolicy struct{}

func (validationPolicy) Check(context.Context, auth.Identity, string) error { return nil }

func TestRBACHTTPContractsAndSelectivePermissions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tokens, e := auth.NewTokens(strings.Repeat("rbac-key", 8), "test", time.Minute, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	pair, _, e := tokens.Issue(testID)
	if e != nil {
		t.Fatal(e)
	}
	rpath := "/roles/" + objectID
	upath := "/users/" + objectID
	for _, tc := range []struct {
		method, path, action, body string
		status                     int
	}{
		{"POST", "/roles", "role.create", `{"name":"Reader"}`, 201}, {"GET", "/roles?page=2&page_size=3", "role.read", "", 200},
		{"GET", rpath, "role.read", "", 200}, {"PATCH", rpath, "role.update", `{"name":"Reader","expected_version":"` + profileVersion + `"}`, 200},
		{"DELETE", rpath, "role.delete", `{"expected_version":"` + profileVersion + `"}`, 204}, {"GET", "/permissions", "permission.read", "", 200},
		{"GET", rpath + "/permissions", "role.read", "", 200}, {"POST", rpath + "/permissions", "role_permission.assign", `{"resource":"user","action":"read"}`, 204},
		{"DELETE", rpath + "/permissions", "role_permission.remove", `{"resource":"user","action":"read"}`, 204},
		{"GET", upath + "/roles", "user_permission.read", "", 200}, {"PUT", upath + "/roles/" + objectID, "user_role.assign", "", 204},
		{"DELETE", upath + "/roles/" + objectID, "user_role.remove", "", 204}, {"GET", upath + "/permissions", "user_permission.read", "", 200}, {"GET", "/me/permissions", "identity.active", "", 200},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			for _, failure := range []struct {
				err    error
				status int
			}{{nil, tc.status}, {access.ErrInvalid, 400}, {access.ErrNotFound, 404}, {access.ErrConflict, 409}, {errors.New("secret-driver"), 500}} {
				r := &roleRepo{err: failure.err}
				p := &exactPolicy{only: tc.action}
				router := gin.New()
				NewHandler(NewService(r, p), tokens, time.Second).Register(router)
				q := httptest.NewRequest(tc.method, "/api/v1"+tc.path, strings.NewReader(tc.body))
				q.Header.Set("Authorization", "Bearer "+pair.AccessToken)
				q.Header.Set("Content-Type", "application/json")
				q.Header.Set("X-Tenant-ID", objectID)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, q)
				if w.Code != failure.status || r.calls != 1 || r.id != testID {
					t.Fatalf("status/scope mismatch: %d want %d", w.Code, failure.status)
				}
				if !reflect.DeepEqual(p.seen, []string{tc.action, tc.action}) {
					t.Fatal("route/service permission mismatch")
				}
				if w.Code == 204 && w.Body.Len() != 0 {
					t.Fatal("204 contains body")
				}
				if strings.Contains(w.Body.String(), "secret-driver") {
					t.Fatal("driver details escaped")
				}
				if r.op == "list" && r.request != ([2]int{2, 3}) {
					t.Fatal("pagination not forwarded")
				}
				if tc.path == "/me/permissions" && r.target != testID.UserID {
					t.Fatal("self identity changed")
				}
			}
			if tc.body != "" {
				for _, body := range []string{"{", strings.TrimSuffix(tc.body, "}") + `,"tenant_id":"forged"}`} {
					r := &roleRepo{}
					router := gin.New()
					NewHandler(NewService(r, &exactPolicy{only: tc.action}), tokens, time.Second).Register(router)
					q := httptest.NewRequest(tc.method, "/api/v1"+tc.path, strings.NewReader(body))
					q.Header.Set("Authorization", "Bearer "+pair.AccessToken)
					q.Header.Set("Content-Type", "application/json")
					w := httptest.NewRecorder()
					router.ServeHTTP(w, q)
					if w.Code != 400 || r.calls != 0 {
						t.Fatal("invalid/tenant-selector body reached repository")
					}
				}
			}
		})
	}
}
