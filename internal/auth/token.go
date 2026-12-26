package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type Claims struct {
	TenantID  string `json:"tenant_id"`
	AuthEpoch int64  `json:"authentication_epoch"`
	Version   int    `json:"token_version"`
	Context   string `json:"context"`
	jwt.RegisteredClaims
}

func (c Claims) Validate() error {
	if !validUUID(c.Subject) || !validUUID(c.TenantID) || c.AuthEpoch < 1 || c.Version != 2 || c.Context != "tenant" || strings.TrimSpace(c.ID) == "" || c.IssuedAt == nil || c.ExpiresAt == nil || !c.ExpiresAt.After(c.IssuedAt.Time) {
		return ErrUnauthorized
	}
	return nil
}

func validUUID(s string) bool {
	var id pgtype.UUID
	return len(s) == 36 && id.Scan(s) == nil && id.Valid && id.Bytes != [16]byte{}
}

type Tokens struct {
	secret     []byte
	issuer     string
	audience   string
	accessTTL  time.Duration
	refreshTTL time.Duration
}

func NewTokens(secret, issuer string, accessTTL, refreshTTL time.Duration) (*Tokens, error) {
	return NewTokensWithAudience(secret, issuer, "tenant-api", accessTTL, refreshTTL)
}
func NewTokensWithAudience(secret, issuer, audience string, accessTTL, refreshTTL time.Duration) (*Tokens, error) {
	if len(strings.TrimSpace(secret)) < 32 || strings.Contains(strings.ToUpper(secret), "REPLACE") || strings.TrimSpace(issuer) == "" || accessTTL < time.Second || accessTTL > time.Hour || refreshTTL <= accessTTL {
		return nil, errors.New("invalid JWT configuration: use a secret of at least 32 bytes, an issuer, access TTL between 1s and 1h, and a longer refresh TTL")
	}
	if strings.TrimSpace(audience) == "" {
		return nil, errors.New("tenant JWT audience is required")
	}
	return &Tokens{secret: []byte(secret), issuer: issuer, audience: audience, accessTTL: accessTTL, refreshTTL: refreshTTL}, nil
}

func (t *Tokens) Issue(id Identity) (TokenPair, RefreshSession, error) {
	if !validUUID(id.UserID) || !validUUID(id.TenantID) || id.AuthEpoch < 1 {
		return TokenPair{}, RefreshSession{}, ErrUnauthorized
	}
	raw, err := randomToken()
	if err != nil {
		return TokenPair{}, RefreshSession{}, err
	}
	jti, err := randomToken()
	if err != nil {
		return TokenPair{}, RefreshSession{}, err
	}
	now := time.Now().UTC()
	claims := Claims{TenantID: id.TenantID, AuthEpoch: id.AuthEpoch, Version: 2, Context: "tenant", RegisteredClaims: jwt.RegisteredClaims{
		Subject: id.UserID, Issuer: t.issuer, ID: jti,
		Audience: jwt.ClaimStrings{t.audience},
		IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(t.accessTTL)),
	}}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["typ"] = "tenant-access+jwt"
	access, err := token.SignedString(t.secret)
	if err != nil {
		return TokenPair{}, RefreshSession{}, err
	}
	return TokenPair{AccessToken: access, RefreshToken: raw, TokenType: "Bearer", ExpiresIn: int64(t.accessTTL.Seconds())}, RefreshSession{Hash: HashRefresh(raw), ExpiresAt: now.Add(t.refreshTTL)}, nil
}

func (t *Tokens) Validate(raw string) (Identity, error) {
	if len(raw) > 4096 {
		return Identity{}, ErrUnauthorized
	}
	claims := &Claims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if token.Method != jwt.SigningMethodHS256 || token.Header["typ"] != "tenant-access+jwt" {
			return nil, ErrUnauthorized
		}
		return t.secret, nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithIssuer(t.issuer), jwt.WithAudience(t.audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt())
	if err != nil || !token.Valid || len(claims.Audience) != 1 || claims.Audience[0] != t.audience || claims.ExpiresAt.Sub(claims.IssuedAt.Time) > t.accessTTL {
		return Identity{}, ErrUnauthorized
	}
	return Identity{UserID: claims.Subject, TenantID: claims.TenantID, AuthEpoch: claims.AuthEpoch}, nil
}

func randomToken() (string, error) {
	var data [32]byte
	if _, err := rand.Read(data[:]); err != nil {
		return "", errors.New("could not generate authentication token")
	}
	return base64.RawURLEncoding.EncodeToString(data[:]), nil
}

func HashRefresh(raw string) string {
	digest := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(digest[:])
}

func validRefresh(raw string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return err == nil && len(decoded) == 32 && len(raw) == 43
}
