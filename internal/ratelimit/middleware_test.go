package ratelimit

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/httpapi"
)

type policyFunc func(context.Context, auth.Identity, string) error

func (f policyFunc) Check(c context.Context, id auth.Identity, a string) error { return f(c, id, a) }
func testCodec(t *testing.T) (*auth.Tokens, string) {
	t.Helper()
	codec, e := auth.NewTokens(strings.Repeat("unit-only-signing-key-", 3), "rate-test", time.Minute, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	pair, _, e := codec.Issue(testIdentity)
	if e != nil {
		t.Fatal("token issuance failed")
	}
	return codec, pair.AccessToken
}
func TestMiddlewareRetryAfterAndUnavailable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	codec, token := testCodec(t)
	for _, tc := range []struct {
		name   string
		delay  time.Duration
		err    error
		status int
		retry  string
	}{
		{"nanosecond", 1, nil, 429, "1"}, {"whole", time.Second, nil, 429, "1"}, {"round-up", time.Second + 1, nil, 429, "2"}, {"minute", time.Minute, nil, 429, "60"}, {"capacity", 0, ErrCapacity, 503, ""}, {"database", 0, ErrUnavailable, 503, ""}, {"stale-session", 0, auth.ErrUnauthorized, 401, ""}, {"inactive", 0, auth.ErrForbidden, 403, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := NewService(sourceFunc(func(_ context.Context, id auth.Identity) (Policy, error) {
				if id != testIdentity {
					t.Fatal("untrusted selector")
				}
				if tc.err != nil {
					return Policy{}, tc.err
				}
				return Policy{true, 60, 1, 0}, nil
			}), backendFunc(func(context.Context, string, Policy) (Decision, error) { return Decision{RetryAfter: tc.delay}, nil }), &Metrics{})
			m, _ := NewMiddleware(s, slog.New(slog.NewTextHandler(io.Discard, nil)))
			r := gin.New()
			m.Register(r)
			r.GET("/protected", auth.Authenticate(codec), httpapi.Require(policyFunc(func(context.Context, auth.Identity, string) error { return nil }), "user:read"), func(c *gin.Context) { t.Error("rejected request reached handler") })
			req := httptest.NewRequest("GET", "/protected?tenant_id=forged", nil)
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("X-Tenant-ID", "forged")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != tc.status || w.Header().Get("Retry-After") != tc.retry {
				t.Fatalf("status=%d retry=%s", w.Code, w.Header().Get("Retry-After"))
			}
			if strings.Contains(w.Body.String(), token) {
				t.Fatal("token leak")
			}
		})
	}
}
func TestMiddlewareAuthorizationOrderingAndSingleCharge(t *testing.T) {
	codec, token := testCodec(t)
	calls := 0
	permissionErr := error(nil)
	source := sourceFunc(func(context.Context, auth.Identity) (Policy, error) { calls++; return Policy{true, 60, 1, 0}, nil })
	s, _ := NewService(source, backendFunc(func(context.Context, string, Policy) (Decision, error) { return Decision{Allowed: true}, nil }), &Metrics{})
	m, _ := NewMiddleware(s, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r := gin.New()
	m.Register(r)
	p := policyFunc(func(_ context.Context, _ auth.Identity, a string) error {
		if a != "user:read" {
			t.Error("incorrect permission")
		}
		return permissionErr
	})
	r.GET("/protected", auth.Authenticate(codec), httpapi.Require(p, "user:read"), httpapi.Require(p, "user:read"), func(c *gin.Context) { c.Status(204) })
	r.GET("/health", func(c *gin.Context) { c.Status(200) })
	request := func(path, credential string) int {
		q := httptest.NewRequest("GET", path, nil)
		if credential != "" {
			q.Header.Set("Authorization", "Bearer "+credential)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, q)
		return w.Code
	}
	if request("/health", "") != 200 || request("/protected", "") != 401 || request("/protected", "invalid") != 401 || calls != 0 {
		t.Fatal("unauthenticated/public request charged")
	}
	permissionErr = auth.ErrForbidden
	if request("/protected", token) != 403 || calls != 0 {
		t.Fatal("RBAC denied request charged")
	}
	permissionErr = nil
	if request("/protected", token) != 204 || calls != 1 {
		t.Fatal("successful request charged more than once")
	}
	// Absence of the opt-in hook preserves the original route behavior.
	disabled := gin.New()
	disabled.GET("/protected", auth.Authenticate(codec), httpapi.Require(p, "user:read"), func(c *gin.Context) { c.Status(204) })
	for i := 0; i < 3; i++ {
		q := httptest.NewRequest("GET", "/protected", nil)
		q.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		disabled.ServeHTTP(w, q)
		if w.Code != 204 {
			t.Fatal("disabled limiter affected request " + strconv.Itoa(i))
		}
	}
	if calls != 1 {
		t.Fatal("disabled feature queried quota")
	}
}
func TestWorkerIdempotentStop(t *testing.T) {
	m, _ := clockMemory(t, 1)
	stop, e := Start(context.Background(), m, m.metrics, slog.New(slog.NewTextHandler(io.Discard, nil)), time.Second, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	stop()
	stop()
	if _, e := Start(context.Background(), m, m.metrics, slog.Default(), 0, time.Second); e == nil {
		t.Fatal("invalid worker timings")
	}
}
