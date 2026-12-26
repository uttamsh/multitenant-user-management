package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	tenantauth "github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/invitation"
	"github.com/uttam/multitenant-user-management/internal/invitationdelivery"
	"github.com/uttam/multitenant-user-management/internal/platform/abuse"
	auditapi "github.com/uttam/multitenant-user-management/internal/platform/audit/readapi"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
	platformtenant "github.com/uttam/multitenant-user-management/internal/platform/tenant"
	"github.com/uttam/multitenant-user-management/internal/provisioning"
	"github.com/uttam/multitenant-user-management/internal/rbac"
	"github.com/uttam/multitenant-user-management/internal/tenant"
	"github.com/uttam/multitenant-user-management/internal/user"
)

const onboardingPassword = "isolated-onboarding-test-password"

type memoryDelivery struct {
	mu          sync.Mutex
	pool        *pgxpool.Pool
	messages    []invitationdelivery.Message
	fail        bool
	uncommitted bool
}

func (m *memoryDelivery) Kind() string { return "development" }
func (m *memoryDelivery) Deliver(ctx context.Context, msg invitationdelivery.Message) (invitationdelivery.Receipt, error) {
	committed := true
	if m.pool != nil {
		err := m.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenant_invitations WHERE id=$1)`, msg.InvitationID).Scan(&committed)
		if err != nil {
			return invitationdelivery.Receipt{}, errors.New("test delivery unavailable")
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.uncommitted = m.uncommitted || !committed
	m.messages = append(m.messages, msg)
	if m.fail {
		return invitationdelivery.Receipt{State: "unknown"}, errors.New("test delivery unconfirmed")
	}
	return invitationdelivery.Receipt{State: "sent"}, nil
}
func (m *memoryDelivery) token(t *testing.T, id, purpose string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.messages) - 1; i >= 0; i-- {
		if m.messages[i].InvitationID == id && m.messages[i].Purpose == purpose {
			return m.messages[i].Token
		}
	}
	t.Fatal("missing isolated delivery")
	return ""
}
func (m *memoryDelivery) count() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.messages) }

type unavailableBudget struct{}

func (unavailableBudget) Consume(context.Context, string, string, string) error {
	return abuse.ErrUnavailable
}

type platformRuntime struct {
	pool         *pgxpool.Pool
	ctx          context.Context
	ownerID      string
	router       *gin.Engine
	sink         *memoryDelivery
	service      *invitation.Service
	provision    *provisioning.Service
	auth         *platformauth.Service
	tokens       *platformauth.Tokens
	tenantTokens *tenantauth.Tokens
	ownerToken   string
	peer         atomic.Uint32
}

func isolatedMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		var pg *pgconn.PgError
		if errors.As(err, &pg) {
			t.Fatalf("isolated SQLSTATE %s", pg.Code)
		}
		t.Fatal("isolated operation failed")
	}
}
func newPlatformRuntime(t *testing.T, pool *pgxpool.Pool) *platformRuntime {
	t.Helper()
	gin.SetMode(gin.TestMode)
	f := &platformRuntime{ctx: context.Background(), pool: pool, sink: &memoryDelivery{pool: pool}}
	var err error
	f.tokens, err = platformauth.NewTokens(platformauth.TokenConfig{Secret: strings.Repeat("p", 48), Issuer: "platform-http", Audience: "platform-control-api", TenantSecret: strings.Repeat("t", 48), TenantIssuer: "tenant-http", AccessTTL: 15 * time.Minute, SessionTTL: 24 * time.Hour})
	isolatedMust(t, err)
	f.tenantTokens, err = tenantauth.NewTokens(strings.Repeat("t", 48), "tenant-http", 15*time.Minute, 24*time.Hour)
	isolatedMust(t, err)
	platformRepo := platformauth.NewRepository(pool)
	f.auth, err = platformauth.NewService(platformRepo, f.tokens)
	isolatedMust(t, err)
	var budget platformauth.AttemptLimiter = unavailableBudget{}
	if pool != nil {
		budget, err = abuse.NewLimiter(pool, strings.Repeat("a", 48))
		isolatedMust(t, err)
	}
	authHandler, err := platformauth.NewHandler(f.auth, budget, "test", []string{"127.0.0.0/8"})
	isolatedMust(t, err)
	f.service, err = invitation.NewService(invitation.NewRepository(pool), f.sink, invitation.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Environment: "test", DevelopmentProofs: true, InvitationTTL: 24 * time.Hour, VerificationTTL: 15 * time.Minute})
	isolatedMust(t, err)
	f.provision, err = provisioning.NewPlatformService(pool, f.service, 24*time.Hour)
	isolatedMust(t, err)
	authority := policy.NewPolicy(pool)
	exposure, err := platformauth.ControlledExposure("test", []string{"127.0.0.0/8"})
	isolatedMust(t, err)
	bundle := &PlatformBundle{Exposure: exposure, Timeout: 10 * time.Second, Tokens: f.tokens, Validator: platformRepo, Auth: authHandler, Tenants: platformtenant.NewHandler(platformtenant.NewService(platformtenant.NewRepository(pool), f.provision), f.service, authority), Invitations: invitation.NewHandler(f.service, budget), Audit: auditapi.NewHandler(auditapi.NewService(auditapi.NewRepository(pool)), authority)}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ts, err := tenantauth.NewService(tenantauth.NewRepository(pool), f.tenantTokens, logger)
	isolatedMust(t, err)
	tenantPolicy := rbac.NewPolicy(pool)
	f.router = NewRouter(pool, 10*time.Second, logger, tenantauth.NewHandler(ts, 10*time.Second, logger), tenant.NewHandler(tenant.NewService(tenant.NewRepository(pool), tenantPolicy), f.tenantTokens, 10*time.Second), user.NewHandler(user.NewService(user.NewRepository(pool), tenantPolicy), f.tenantTokens, 10*time.Second), rbac.NewHandler(rbac.NewService(rbac.NewRepository(pool), tenantPolicy), f.tenantTokens, 10*time.Second), bundle, NewSwagger(true, true))
	return f
}
func (f *platformRuntime) request(method, path, bearer string, body any, key ...string) *httptest.ResponseRecorder {
	var b []byte
	if raw, ok := body.(string); ok {
		b = []byte(raw)
	} else if body != nil {
		b, _ = json.Marshal(body)
	}
	req := httptest.NewRequest(method, path, bytes.NewReader(b))
	req.RemoteAddr = "127.0.0." + strconv.FormatUint(uint64(f.peer.Add(1)%200+1), 10) + ":12345"
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	sum := sha256.Sum256(append([]byte(path), b...))
	value := fmt.Sprintf("isolated-%x", sum[:16])
	if len(key) == 1 {
		value = key[0]
	}
	req.Header.Set("Idempotency-Key", value)
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	return w
}
func (f *platformRuntime) call(t *testing.T, method, path, bearer string, body any, want int, key ...string) *httptest.ResponseRecorder {
	t.Helper()
	w := f.request(method, path, bearer, body, key...)
	if w.Code != want {
		t.Fatalf("%s %s returned %d, want %d", method, path, w.Code, want)
	}
	return w
}
func decodeResponse[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var out T
	if json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatal("invalid response shape")
	}
	return out
}

func TestPlatformSwaggerAndBoundaryRoutes(t *testing.T) {
	f := newPlatformRuntime(t, nil)
	doc := decodeResponse[map[string]json.RawMessage](t, f.call(t, "GET", "/swagger/doc.json", "", nil, 200))
	var paths map[string]map[string]json.RawMessage
	isolatedMust(t, json.Unmarshal(doc["paths"], &paths))
	actual := map[string]bool{}
	parameters := regexp.MustCompile(`:([A-Za-z_][A-Za-z0-9_]*)`)
	for _, r := range f.router.Routes() {
		if !strings.HasPrefix(r.Path, "/swagger/") {
			actual[strings.ToLower(r.Method)+" "+parameters.ReplaceAllString(r.Path, "{$1}")] = true
		}
	}
	count := 0
	for path, methods := range paths {
		for method, raw := range methods {
			count++
			if !actual[method+" "+path] {
				t.Error("documented operation is not registered")
			}
			delete(actual, method+" "+path)
			var op struct {
				Security []map[string][]string `json:"security"`
			}
			isolatedMust(t, json.Unmarshal(raw, &op))
			if strings.HasPrefix(path, "/api/platform/v1/") && !strings.Contains(path, "/auth/") {
				if len(op.Security) != 1 {
					t.Fatal("missing platform security")
				}
				if _, ok := op.Security[0]["PlatformBearer"]; !ok {
					t.Fatal("tenant security substituted for platform")
				}
			}
		}
	}
	if count != 48 || len(actual) != 0 {
		t.Fatal("conditional route/document inventory mismatch")
	}
	var defs map[string]json.RawMessage
	isolatedMust(t, json.Unmarshal(doc["definitions"], &defs))
	for key, raw := range defs {
		if strings.HasPrefix(key, "platform.") && strings.Contains(string(raw), "#/definitions/") && strings.Contains(string(raw), `"#/definitions/auth.`) {
			t.Fatal("cross-context model reference")
		}
	}
	f.call(t, "GET", "/api/platform/v1/tenants", "", nil, 401)
	pair, _, err := f.tenantTokens.Issue(tenantauth.Identity{UserID: "11111111-1111-4111-8111-111111111111", TenantID: "22222222-2222-4222-8222-222222222222", AuthEpoch: 1})
	isolatedMust(t, err)
	f.call(t, "GET", "/api/platform/v1/tenants", pair.AccessToken, nil, 401)
	req := httptest.NewRequest("GET", "/api/platform/v1/tenants", nil)
	req.RemoteAddr = "203.0.113.1:1234"
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal("forwarded address bypassed exposure")
	}
}

type claimedDelivery struct {
	*memoryDelivery
	kind string
}

func (d claimedDelivery) Kind() string { return d.kind }
func TestInvitationAssuranceCannotBeClaimed(t *testing.T) {
	for _, tc := range []struct {
		env, kind string
		dev       bool
	}{{"production", "development", true}, {"staging", "development", true}, {"test", "development", false}, {"test", "mailbox_provider", true}} {
		_, err := invitation.NewService(invitation.NewRepository(nil), claimedDelivery{&memoryDelivery{}, tc.kind}, invitation.Options{Environment: tc.env, DevelopmentProofs: tc.dev, InvitationTTL: 24 * time.Hour, VerificationTTL: 15 * time.Minute})
		if !errors.Is(err, invitation.ErrUnavailable) {
			t.Fatal("unverified or production recipient assurance enabled")
		}
	}
}
