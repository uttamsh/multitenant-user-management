// Package identityproof verifies one global account for invitation acceptance.
// It never creates an authentication context or a general-purpose access token.
package identityproof

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

type Queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}
type Snapshot struct {
	ID, Email       string
	PasswordHash    string `json:"-"`
	Exists, Deleted bool
}
type Verifier struct {
	db    Queryer
	dummy []byte
}

func NewVerifier(db Queryer) (*Verifier, error) {
	dummy, err := bcrypt.GenerateFromPassword([]byte("invitation-dummy-account-not-a-password"), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	return &Verifier{db: db, dummy: dummy}, nil
}
func (v *Verifier) Lookup(ctx context.Context, email string) (Snapshot, error) {
	var s Snapshot
	err := v.db.QueryRow(ctx, `SELECT id::text,email,password_hash,deleted_at IS NOT NULL FROM users WHERE LOWER(email)=LOWER($1)`, email).Scan(&s.ID, &s.Email, &s.PasswordHash, &s.Deleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return Snapshot{}, nil
	}
	s.Exists = err == nil
	return s, err
}
func (v *Verifier) Verify(ctx context.Context, email, password string) (Snapshot, bool, error) {
	s, err := v.Lookup(ctx, email)
	if err != nil {
		return Snapshot{}, false, err
	}
	hash := v.dummy
	if s.Exists {
		hash = []byte(s.PasswordHash)
	}
	if len(password) == 0 || len(password) > 72 {
		return s, false, nil
	}
	ok := bcrypt.CompareHashAndPassword(hash, []byte(password)) == nil
	return s, ok && s.Exists && !s.Deleted, nil
}
func Mint(prefix string) (string, []byte, error) {
	if prefix != "ti1_" && prefix != "tv1_" {
		return "", nil, errors.New("invalid invitation token purpose")
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, err
	}
	raw := prefix + base64.RawURLEncoding.EncodeToString(b[:])
	digest, _ := Digest(prefix, raw)
	return raw, digest, nil
}
func Digest(prefix, raw string) ([]byte, bool) {
	if (prefix != "ti1_" && prefix != "tv1_") || !strings.HasPrefix(raw, prefix) || len(raw) != 47 {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(raw[4:])
	if err != nil || len(b) != 32 {
		return nil, false
	}
	sum := sha256.Sum256([]byte("onboarding:" + prefix + "\x00" + raw))
	return sum[:], true
}
