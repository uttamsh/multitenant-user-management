package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type TokenConfig struct {
	Secret, Issuer, Audience   string
	TenantSecret, TenantIssuer string
	TenantAudience             string
	AccessTTL, SessionTTL      time.Duration
}
type Tokens struct{ config TokenConfig }
type Claims struct {
	SessionID string `json:"sid"`
	Epoch     int64  `json:"authentication_epoch"`
	Version   int    `json:"token_version"`
	Context   string `json:"context"`
	TenantID  string `json:"tenant_id,omitempty"`
	jwt.RegisteredClaims
}

func (c Claims) Validate() error {
	if !validID(c.Subject) || !validID(c.SessionID) || c.Epoch < 1 || c.Version != 1 || c.Context != "platform" || c.TenantID != "" || c.IssuedAt == nil || c.ExpiresAt == nil || !c.ExpiresAt.After(c.IssuedAt.Time) || strings.TrimSpace(c.ID) == "" || len(c.ID) > 128 {
		return ErrUnauthorized
	}
	return nil
}
func NewTokens(c TokenConfig) (*Tokens, error) {
	if c.TenantAudience == "" {
		c.TenantAudience = "tenant-api"
	}
	if len(strings.TrimSpace(c.Secret)) < 32 || strings.Contains(strings.ToUpper(c.Secret), "REPLACE") || len(c.TenantSecret) < 32 || c.Secret == c.TenantSecret || strings.TrimSpace(c.Issuer) == "" || c.Issuer == c.TenantIssuer || strings.TrimSpace(c.TenantIssuer) == "" || strings.TrimSpace(c.Audience) == "" || c.Audience == c.TenantAudience || c.AccessTTL < time.Second || c.AccessTTL > time.Hour || c.SessionTTL <= c.AccessTTL || c.SessionTTL > 24*time.Hour {
		return nil, ErrInvalid
	}
	return &Tokens{c}, nil
}

type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

func (t *Tokens) issue(id Identity, absolute time.Time) (TokenPair, []byte, error) {
	if !validID(id.PlatformUserID) || !validID(id.SessionID) || id.AuthEpoch < 1 {
		return TokenPair{}, nil, ErrUnauthorized
	}
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(t.config.AccessTTL).Truncate(time.Second)
	if absolute.Before(expiry) {
		expiry = absolute.UTC().Truncate(time.Second)
	}
	if !expiry.After(now) {
		return TokenPair{}, nil, ErrUnauthorized
	}
	opaque, err := randomSecret()
	if err != nil {
		return TokenPair{}, nil, ErrPersistence
	}
	jti, err := randomSecret()
	if err != nil {
		return TokenPair{}, nil, ErrPersistence
	}
	claims := Claims{SessionID: id.SessionID, Epoch: id.AuthEpoch, Version: 1, Context: "platform", RegisteredClaims: jwt.RegisteredClaims{Subject: id.PlatformUserID, Issuer: t.config.Issuer, Audience: jwt.ClaimStrings{t.config.Audience}, ID: jti, IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(expiry)}}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["typ"] = "platform-access+jwt"
	raw, err := token.SignedString([]byte(t.config.Secret))
	if err != nil {
		return TokenPair{}, nil, ErrPersistence
	}
	refresh := "pr1_" + opaque
	return TokenPair{raw, refresh, "Bearer", int64(expiry.Sub(now).Seconds())}, HashRefresh(refresh), nil
}
func (t *Tokens) Validate(raw string) (Identity, error) {
	if len(raw) > 4096 {
		return Identity{}, ErrUnauthorized
	}
	claims := new(Claims)
	parsed, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 || token.Header["typ"] != "platform-access+jwt" {
			return nil, ErrUnauthorized
		}
		return []byte(t.config.Secret), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(t.config.Issuer), jwt.WithAudience(t.config.Audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithLeeway(30*time.Second))
	if err != nil || !parsed.Valid || len(claims.Audience) != 1 || claims.Audience[0] != t.config.Audience || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > t.config.AccessTTL {
		return Identity{}, ErrUnauthorized
	}
	return Identity{claims.Subject, claims.SessionID, claims.Epoch}, nil
}
func randomSecret() (string, error) {
	var value [32]byte
	_, err := rand.Read(value[:])
	return base64.RawURLEncoding.EncodeToString(value[:]), err
}
func HashRefresh(raw string) []byte {
	h := sha256.Sum256([]byte("platform-refresh-v1\x00" + raw))
	return h[:]
}
func validPlatformRefresh(raw string) bool {
	if !strings.HasPrefix(raw, "pr1_") || len(raw) != 47 {
		return false
	}
	v, err := base64.RawURLEncoding.Strict().DecodeString(raw[4:])
	return err == nil && len(v) == 32
}
