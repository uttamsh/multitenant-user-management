package identityproof

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
	"strings"
	"testing"
)

func TestCapabilitiesArePurposeBound(t *testing.T) {
	seen := map[string]bool{}
	for _, prefix := range []string{"ti1_", "tv1_"} {
		for range 32 {
			raw, sum, err := Mint(prefix)
			if err != nil || len(raw) != 47 || len(sum) != 32 || seen[raw] {
				t.Fatal("invalid/duplicate capability")
			}
			seen[raw] = true
			got, ok := Digest(prefix, raw)
			if !ok || !bytes.Equal(got, sum) {
				t.Fatal("digest mismatch")
			}
			other := "ti1_"
			if prefix == other {
				other = "tv1_"
			}
			if _, ok := Digest(other, raw); ok {
				t.Fatal("cross-purpose token accepted")
			}
		}
	}
	for _, raw := range []string{"", "ti1_" + strings.Repeat("A", 42), "ti1_" + strings.Repeat("A", 42) + "B", "ti1_" + strings.Repeat("A", 42) + "=", "tv1_" + strings.Repeat("A", 43)} {
		if _, ok := Digest("ti1_", raw); ok {
			t.Fatal("malformed capability accepted")
		}
	}
	if _, _, err := Mint("other_"); err == nil {
		t.Fatal("unknown purpose accepted")
	}
}

type fakeQuery func(context.Context, string, ...any) pgx.Row

func (f fakeQuery) QueryRow(c context.Context, s string, a ...any) pgx.Row { return f(c, s, a...) }

type fakeRow func(...any) error

func (f fakeRow) Scan(a ...any) error { return f(a...) }
func TestGlobalIdentityVerifierFailsClosed(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("identity-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	failure := errors.New("database failure")
	for _, tc := range []struct {
		name                  string
		deleted, missing, bad bool
		err                   error
		ok                    bool
	}{{name: "existing without membership", ok: true}, {name: "deleted", deleted: true}, {name: "missing", missing: true}, {name: "wrong password", bad: true}, {name: "database failure", err: failure}} {
		t.Run(tc.name, func(t *testing.T) {
			db := fakeQuery(func(_ context.Context, sql string, args ...any) pgx.Row {
				if len(args) != 1 || args[0] != "identity@example.test" || strings.Contains(sql, "tenant_users") {
					t.Fatal("verification depends on tenant membership or wrong identity binding")
				}
				return fakeRow(func(a ...any) error {
					if tc.err != nil {
						return tc.err
					}
					if tc.missing {
						return pgx.ErrNoRows
					}
					*a[0].(*string) = "11111111-1111-4111-8111-111111111111"
					*a[1].(*string) = "identity@example.test"
					*a[2].(*string) = string(hash)
					*a[3].(*bool) = tc.deleted
					return nil
				})
			})
			v, err := NewVerifier(db)
			if err != nil {
				t.Fatal(err)
			}
			password := "identity-test-password"
			if tc.bad {
				password = "wrong"
			}
			snapshot, ok, err := v.Verify(context.Background(), "identity@example.test", password)
			if ok != tc.ok || !errors.Is(err, tc.err) {
				t.Fatal("identity verification did not fail closed")
			}
			b, _ := json.Marshal(snapshot)
			if bytes.Contains(b, hash) {
				t.Fatal("snapshot exposed a password hash")
			}
		})
	}
}
