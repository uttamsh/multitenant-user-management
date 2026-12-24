package user

import (
	"context"
	"encoding/json"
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

var exactVersion = time.Date(2026, 1, 2, 3, 4, 5, 123456000, time.UTC)

const targetID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

type selective struct {
	only string
	seen []string
}

func (p *selective) Check(_ context.Context, _ auth.Identity, a string) error {
	p.seen = append(p.seen, a)
	if a != p.only {
		return auth.ErrForbidden
	}
	return nil
}

type recordingRepo struct {
	calls             int
	id                auth.Identity
	target, operation string
	request           any
	hash              *string
	err               error
}

func (r *recordingRepo) record(id auth.Identity, op, target string, request any) {
	r.calls++
	r.id = id
	r.operation = op
	r.target = target
	r.request = request
}
func (r *recordingRepo) value() User {
	return User{ID: targetID, Email: "member@example.test", FullName: "Member", UpdatedAt: exactVersion}
}
func (r *recordingRepo) Create(_ context.Context, id auth.Identity, q CreateRequest, h string) (User, error) {
	r.record(id, "create", "", q)
	r.hash = &h
	return r.value(), r.err
}
func (r *recordingRepo) List(_ context.Context, id auth.Identity, q ListQuery) (Page, error) {
	r.record(id, "list", "", q)
	return Page{Items: []User{r.value()}, Page: q.Page, PageSize: q.PageSize, Total: 1}, r.err
}
func (r *recordingRepo) Get(_ context.Context, id auth.Identity, u string) (User, error) {
	r.record(id, "get", u, nil)
	return r.value(), r.err
}
func (r *recordingRepo) Update(_ context.Context, id auth.Identity, u string, q UpdateRequest, h *string) (User, error) {
	r.record(id, "update", u, q)
	r.hash = h
	return r.value(), r.err
}
func (r *recordingRepo) SoftDelete(_ context.Context, id auth.Identity, u string, q VersionRequest) error {
	r.record(id, "delete", u, q)
	return r.err
}
func (r *recordingRepo) AddMembership(_ context.Context, id auth.Identity, q MembershipRequest) (Membership, error) {
	r.record(id, "attach", q.UserID, q)
	return Membership{UserID: q.UserID, Status: "active"}, r.err
}
func (r *recordingRepo) SetMembershipStatus(_ context.Context, id auth.Identity, u string, q MembershipStatusRequest) (Membership, error) {
	r.record(id, "status", u, q)
	return Membership{UserID: u, Status: q.Status}, r.err
}
func (r *recordingRepo) RemoveMembership(_ context.Context, id auth.Identity, u string, q VersionRequest) error {
	r.record(id, "remove", u, q)
	return r.err
}

func TestAuthorizedUserServiceContracts(t *testing.T) {
	for _, tc := range []struct {
		action string
		invoke func(*Service) error
	}{
		{"user.create", func(s *Service) error {
			_, e := s.Create(context.Background(), actor, CreateRequest{Email: " a@example.test ", FullName: " Name ", Password: "twelve-byte-password"})
			return e
		}},
		{"user.read", func(s *Service) error {
			_, e := s.List(context.Background(), actor, ListQuery{Page: 1, PageSize: 100, Search: " x ", MembershipStatus: "active"})
			return e
		}},
		{"user.read", func(s *Service) error { _, e := s.Get(context.Background(), actor, targetID); return e }},
		{"user.update", func(s *Service) error {
			email, name, password := " Changed@example.test ", " Changed ", "new-password-123"
			_, e := s.Update(context.Background(), actor, targetID, UpdateRequest{Email: &email, FullName: &name, Password: &password, ExpectedUpdatedAt: exactVersion})
			return e
		}},
		{"user.delete", func(s *Service) error {
			return s.SoftDelete(context.Background(), actor, targetID, VersionRequest{exactVersion})
		}},
		{"membership.create", func(s *Service) error {
			_, e := s.AddMembership(context.Background(), actor, MembershipRequest{targetID})
			return e
		}},
		{"membership.update", func(s *Service) error {
			_, e := s.SetMembershipStatus(context.Background(), actor, targetID, MembershipStatusRequest{Status: "suspended", ExpectedUpdatedAt: exactVersion})
			return e
		}},
		{"membership.delete", func(s *Service) error {
			return s.RemoveMembership(context.Background(), actor, targetID, VersionRequest{exactVersion})
		}},
	} {
		t.Run(tc.action, func(t *testing.T) {
			for _, failure := range []error{nil, access.ErrConflict, access.ErrNotFound, errors.New("repository offline")} {
				r := &recordingRepo{err: failure}
				p := &selective{only: tc.action}
				err := tc.invoke(NewService(r, p))
				if !errors.Is(err, failure) || r.calls != 1 || r.id != actor || !reflect.DeepEqual(p.seen, []string{tc.action}) {
					t.Fatal("service lost identity, permission or repository result")
				}
				switch q := r.request.(type) {
				case CreateRequest:
					if q.Password != "" || q.Email != "a@example.test" || q.FullName != "Name" || r.hash == nil || !auth.VerifyPassword(*r.hash, "twelve-byte-password") {
						t.Fatal("unsafe create boundary")
					}
				case UpdateRequest:
					if q.Password != nil || *q.Email != "Changed@example.test" || *q.FullName != "Changed" || !q.ExpectedUpdatedAt.Equal(exactVersion) || r.hash == nil || !auth.VerifyPassword(*r.hash, "new-password-123") {
						t.Fatal("unsafe update boundary")
					}
				case VersionRequest:
					if !q.ExpectedUpdatedAt.Equal(exactVersion) {
						t.Fatal("version precision lost")
					}
				case ListQuery:
					if q.Search != "x" || q.PageSize != 100 {
						t.Fatal("filter/page normalization lost")
					}
				case MembershipStatusRequest:
					if !q.ExpectedUpdatedAt.Equal(exactVersion) || q.Status != "suspended" {
						t.Fatal("membership version/status lost")
					}
				}
				denied := &recordingRepo{}
				if e := tc.invoke(NewService(denied, &selective{only: "unrelated.permission"})); !errors.Is(e, auth.ErrForbidden) || denied.calls != 0 {
					t.Fatal("incorrect permission allowed backend call")
				}
			}
		})
	}
}

func TestUserUpdateValidationAndByteBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name  string
		q     UpdateRequest
		valid bool
	}{
		{"email only", UpdateRequest{Email: ptr("ok@example.test"), ExpectedUpdatedAt: exactVersion}, true},
		{"name only", UpdateRequest{FullName: ptr("Name"), ExpectedUpdatedAt: exactVersion}, true},
		{"72 UTF8 bytes", UpdateRequest{Password: ptr(strings.Repeat("界", 24)), ExpectedUpdatedAt: exactVersion}, true},
		{"75 UTF8 bytes", UpdateRequest{Password: ptr(strings.Repeat("界", 25)), ExpectedUpdatedAt: exactVersion}, false},
		{"zero version", UpdateRequest{FullName: ptr("Name")}, false},
		{"invalid email", UpdateRequest{Email: ptr("not-email"), ExpectedUpdatedAt: exactVersion}, false},
		{"NUL name", UpdateRequest{FullName: ptr("a\x00b"), ExpectedUpdatedAt: exactVersion}, false},
		{"blank name", UpdateRequest{FullName: ptr(" "), ExpectedUpdatedAt: exactVersion}, false},
		{"short password", UpdateRequest{Password: ptr("short"), ExpectedUpdatedAt: exactVersion}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &recordingRepo{}
			_, err := NewService(r, &selective{only: "user.update"}).Update(context.Background(), actor, targetID, tc.q)
			if tc.valid {
				if err != nil || r.calls != 1 {
					t.Fatal("valid update rejected")
				}
			} else if !errors.Is(err, access.ErrInvalid) || r.calls != 0 {
				t.Fatal("invalid update reached repository")
			}
		})
	}
	for _, action := range []string{"user.delete", "membership.delete"} {
		r := &recordingRepo{}
		s := NewService(r, &selective{only: action})
		var err error
		if action == "user.delete" {
			err = s.SoftDelete(context.Background(), actor, targetID, VersionRequest{})
		} else {
			err = s.RemoveMembership(context.Background(), actor, targetID, VersionRequest{})
		}
		if !errors.Is(err, access.ErrInvalid) || r.calls != 0 {
			t.Fatal("missing version reached mutation")
		}
	}
}
func ptr(s string) *string { return &s }

func TestUserHTTPContractsAndExactPermissions(t *testing.T) {
	gin.SetMode(gin.TestMode)
	tokens, e := auth.NewTokens(strings.Repeat("unit-key", 8), "handlers", time.Minute, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	pair, _, e := tokens.Issue(actor)
	if e != nil {
		t.Fatal(e)
	}
	version := `"2026-01-02T03:04:05.123456Z"`
	for _, tc := range []struct {
		method, path, action, body string
		status                     int
	}{
		{"POST", "/users", "user.create", `{"email":"a@example.test","full_name":"A","password":"valid-password-12"}`, 201},
		{"GET", "/users?page=2&page_size=3&q=member&membership_status=active", "user.read", "", 200},
		{"GET", "/users/" + targetID, "user.read", "", 200},
		{"PATCH", "/users/" + targetID, "user.update", `{"full_name":"Changed","expected_updated_at":` + version + `}`, 200},
		{"DELETE", "/users/" + targetID, "user.delete", `{"expected_updated_at":` + version + `}`, 204},
		{"POST", "/memberships", "membership.create", `{"user_id":"` + targetID + `"}`, 201},
		{"PATCH", "/memberships/" + targetID, "membership.update", `{"status":"suspended","expected_updated_at":` + version + `}`, 200},
		{"DELETE", "/memberships/" + targetID, "membership.delete", `{"expected_updated_at":` + version + `}`, 204},
	} {
		t.Run(tc.method+tc.path, func(t *testing.T) {
			for _, failure := range []struct {
				err    error
				status int
			}{{nil, tc.status}, {access.ErrInvalid, 400}, {access.ErrNotFound, 404}, {access.ErrConflict, 409}, {errors.New("secret-driver-detail"), 500}} {
				r := &recordingRepo{err: failure.err}
				p := &selective{only: tc.action}
				router := gin.New()
				NewHandler(NewService(r, p), tokens, time.Second).Register(router)
				req := httptest.NewRequest(tc.method, "/api/v1"+tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Authorization", "Bearer "+pair.AccessToken)
				req.Header.Set("X-Tenant-ID", targetID)
				w := httptest.NewRecorder()
				router.ServeHTTP(w, req)
				if w.Code != failure.status || r.calls != 1 || r.id != actor {
					t.Fatalf("HTTP/scope mismatch: %d want %d", w.Code, failure.status)
				}
				if !reflect.DeepEqual(p.seen, []string{tc.action, tc.action}) {
					t.Fatal("middleware/service permission mismatch")
				}
				if w.Code == 204 && w.Body.Len() != 0 {
					t.Fatal("204 must have no body")
				}
				if w.Code >= 400 {
					var envelope struct {
						Error struct {
							Code string `json:"code"`
						} `json:"error"`
					}
					if json.Unmarshal(w.Body.Bytes(), &envelope) != nil || envelope.Error.Code == "" {
						t.Fatal("inconsistent error envelope")
					}
				}
				if strings.Contains(w.Body.String(), "secret-driver-detail") || strings.Contains(w.Body.String(), "password_hash") {
					t.Fatal("sensitive response")
				}
				if r.operation == "list" {
					q := r.request.(ListQuery)
					if q.Page != 2 || q.PageSize != 3 || q.Search != "member" {
						t.Fatal("query parameters not forwarded")
					}
				}
			}
			if tc.body != "" {
				for _, bad := range []string{"{", `{} {}`, strings.TrimSuffix(tc.body, "}") + `,"tenant_id":"` + targetID + `"}`} {
					r := &recordingRepo{}
					router := gin.New()
					NewHandler(NewService(r, &selective{only: tc.action}), tokens, time.Second).Register(router)
					q := httptest.NewRequest(tc.method, "/api/v1"+tc.path, strings.NewReader(bad))
					q.Header.Set("Authorization", "Bearer "+pair.AccessToken)
					q.Header.Set("Content-Type", "application/json")
					w := httptest.NewRecorder()
					router.ServeHTTP(w, q)
					if w.Code != 400 || r.calls != 0 {
						t.Fatal("malformed/unknown body reached repository")
					}
				}
			}
		})
	}
	r := &recordingRepo{}
	router := gin.New()
	NewHandler(NewService(r, &selective{only: "user.read"}), tokens, time.Second).Register(router)
	for _, query := range []string{"page=no", "page_size=101", "tenant_id=" + targetID} {
		req := httptest.NewRequest("GET", "/api/v1/users?"+query, nil)
		req.Header.Set("Authorization", "Bearer "+pair.AccessToken)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != 400 {
			t.Fatal("invalid query accepted")
		}
	}
	if r.calls != 0 {
		t.Fatal("invalid pagination/tenant selector reached backend")
	}

}
