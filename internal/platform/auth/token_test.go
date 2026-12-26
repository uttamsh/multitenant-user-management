package auth

import (
	"context"
	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	tenantauth "github.com/uttam/multitenant-user-management/internal/auth"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testTokens(t *testing.T) *Tokens {
	t.Helper()
	tokens, err := NewTokens(TokenConfig{Secret: strings.Repeat("p", 48), TenantSecret: strings.Repeat("t", 48), Issuer: "platform-test", TenantIssuer: "tenant-test", Audience: "platform-control-api", AccessTTL: 15 * time.Minute, SessionTTL: 24 * time.Hour})
	if err != nil {
		t.Fatal("test token setup failed")
	}
	return tokens
}

var testIdentity = Identity{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", 1}

func TestPlatformTokenValidation(t *testing.T) {
	tokens := testTokens(t)
	pair, digest, err := tokens.issue(testIdentity, time.Now().Add(time.Hour))
	if err != nil || len(digest) != 32 || !validPlatformRefresh(pair.RefreshToken) {
		t.Fatal("token issuance failed")
	}
	id, err := tokens.Validate(pair.AccessToken)
	if err != nil || id != testIdentity {
		t.Fatal("platform token rejected")
	}
	now := time.Now().UTC().Truncate(time.Second)
	base := func() Claims {
		return Claims{SessionID: testIdentity.SessionID, Epoch: 1, Version: 1, Context: "platform", RegisteredClaims: jwt.RegisteredClaims{Subject: testIdentity.PlatformUserID, Issuer: "platform-test", Audience: jwt.ClaimStrings{"platform-control-api"}, ID: "test-jti", IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute))}}
	}
	cases := map[string]func(*Claims){"missing sid": func(c *Claims) { c.SessionID = "" }, "missing epoch": func(c *Claims) { c.Epoch = 0 }, "wrong version": func(c *Claims) { c.Version = 2 }, "wrong context": func(c *Claims) { c.Context = "tenant" }, "tenant selector": func(c *Claims) { c.TenantID = testIdentity.PlatformUserID }, "missing subject": func(c *Claims) { c.Subject = "" }, "missing issuer": func(c *Claims) { c.Issuer = "" }, "missing expiry": func(c *Claims) { c.ExpiresAt = nil }, "missing iat": func(c *Claims) { c.IssuedAt = nil }, "missing jti": func(c *Claims) { c.ID = "" }, "wrong audience": func(c *Claims) { c.Audience = jwt.ClaimStrings{"tenant-api"} }, "mixed audience": func(c *Claims) { c.Audience = append(c.Audience, "tenant-api") }, "expired": func(c *Claims) {
		c.IssuedAt = jwt.NewNumericDate(now.Add(-time.Hour))
		c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Minute))
	}, "future iat": func(c *Claims) {
		c.IssuedAt = jwt.NewNumericDate(now.Add(time.Minute))
		c.ExpiresAt = jwt.NewNumericDate(now.Add(2 * time.Minute))
	}, "excessive lifetime": func(c *Claims) { c.ExpiresAt = jwt.NewNumericDate(now.Add(2 * time.Hour)) }}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := base()
			change(&c)
			signed := jwt.NewWithClaims(jwt.SigningMethodHS256, c)
			signed.Header["typ"] = "platform-access+jwt"
			raw, err := signed.SignedString([]byte(tokens.config.Secret))
			if err != nil {
				t.Fatal("fixture signing failed")
			}
			if _, err := tokens.Validate(raw); err == nil {
				t.Fatal("invalid platform claims accepted")
			}
		})
	}
	for _, method := range []jwt.SigningMethod{jwt.SigningMethodHS384, jwt.SigningMethodHS512} {
		signed := jwt.NewWithClaims(method, base())
		signed.Header["typ"] = "platform-access+jwt"
		raw, _ := signed.SignedString([]byte(tokens.config.Secret))
		if _, err := tokens.Validate(raw); err == nil {
			t.Fatal("wrong algorithm accepted")
		}
	}
	if _, err := tokens.Validate(strings.Repeat("x", 4097)); err == nil {
		t.Fatal("oversized JWT accepted")
	}
	tenant, _ := tenantauth.NewTokens(tokens.config.TenantSecret, tokens.config.TenantIssuer, time.Minute, time.Hour)
	tenantPair, _, _ := tenant.Issue(tenantauth.Identity{UserID: testIdentity.PlatformUserID, TenantID: testIdentity.SessionID, AuthEpoch: 1})
	if _, err := tokens.Validate(tenantPair.AccessToken); err == nil {
		t.Fatal("tenant JWT substituted into platform")
	}
	if _, err := tenant.Validate(pair.AccessToken); err == nil {
		t.Fatal("platform JWT substituted into tenant")
	}
	for _, raw := range []string{"", strings.TrimPrefix(pair.RefreshToken, "pr1_"), "pr1_" + strings.Repeat("!", 43)} {
		if validPlatformRefresh(raw) {
			t.Fatal("invalid refresh accepted")
		}
	}
	config := tokens.config
	config.Secret = config.TenantSecret
	if _, err := NewTokens(config); err == nil {
		t.Fatal("shared realm key accepted")
	}
	config = tokens.config
	config.Issuer = config.TenantIssuer
	if _, err := NewTokens(config); err == nil {
		t.Fatal("shared issuer accepted")
	}
}
func TestPlatformExposureAndPrivateContext(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, environment := range []string{"production", "staging"} {
		if _, err := ControlledExposure(environment, nil); err == nil {
			t.Fatal("non-development exposure allowed")
		}
	}
	for _, cidr := range []string{"0.0.0.0/0", "::/0", "8.8.8.0/24", "10.0.0.0/7"} {
		if _, err := ControlledExposure("test", []string{cidr}); err == nil {
			t.Fatal("unsafe network prefix allowed")
		}
	}
	guard, err := ControlledExposure("test", nil)
	if err != nil {
		t.Fatal(err)
	}
	r := gin.New()
	r.GET("/protected", guard, func(c *gin.Context) { c.Status(204) })
	for remote, want := range map[string]int{"127.0.0.1:1234": 204, "[::1]:1234": 204, "192.0.2.1:1234": 403, "invalid": 403} {
		req := httptest.NewRequest("GET", "/protected", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatal("network guard trusted forwarding or rejected loopback")
		}
	}
	if _, ok := IdentityFromContext(context.Background()); ok {
		t.Fatal("platform identity invented")
	}
	tokens := testTokens(t)
	pair, _, _ := tokens.issue(testIdentity, time.Now().Add(time.Hour))
	tenant, _ := tenantauth.NewTokens(tokens.config.TenantSecret, tokens.config.TenantIssuer, time.Minute, time.Hour)
	rr := gin.New()
	rr.GET("/identity", Authenticate(tokens, validIdentity{}), func(c *gin.Context) {
		if _, ok := tenantauth.IdentityFromContext(c.Request.Context()); ok {
			t.Error("platform identity crossed into tenant context")
		}
		if _, ok := IdentityFromContext(c.Request.Context()); !ok {
			t.Error("platform identity missing")
		}
		c.Status(204)
	})
	req := httptest.NewRequest("GET", "/identity", nil)
	req.Header.Set("Authorization", "Bearer "+pair.AccessToken)
	w := httptest.NewRecorder()
	rr.ServeHTTP(w, req)
	if w.Code != 204 {
		t.Fatal("platform middleware failed")
	}
	_ = tenant
}

type validIdentity struct{}

func (validIdentity) ValidateIdentity(context.Context, Identity) error { return nil }

func TestConfiguredTenantAudienceSeparation(t *testing.T) {
	c := TokenConfig{Secret: strings.Repeat("p", 48), TenantSecret: strings.Repeat("t", 48), Issuer: "platform", TenantIssuer: "tenant", Audience: "tenant-api", TenantAudience: "tenant-custom", AccessTTL: time.Minute, SessionTTL: time.Hour}
	if _, err := NewTokens(c); err != nil {
		t.Fatal("distinct configured audiences rejected")
	}
	c.Audience = c.TenantAudience
	if _, err := NewTokens(c); err == nil {
		t.Fatal("identical configured audiences accepted")
	}
}
