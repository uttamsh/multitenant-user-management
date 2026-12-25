package auth

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	"golang.org/x/crypto/bcrypt"
)

type testRow struct{ err error }

func (r testRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*dest[0].(*int64) = 0
	return nil
}

type testTx struct {
	pgx.Tx
	lockErr, commitErr error
	committed, rolled  bool
}

func (tx *testTx) QueryRow(context.Context, string, ...any) pgx.Row { return testRow{tx.lockErr} }
func (tx *testTx) Commit(context.Context) error                     { tx.committed = true; return tx.commitErr }
func (tx *testTx) Rollback(ctx context.Context) error {
	if ctx.Err() != nil {
		return errors.New("cleanup used cancelled context")
	}
	tx.rolled = true
	return nil
}

type testDB struct {
	tx  *testTx
	err error
}

func (db testDB) Begin(context.Context) (pgx.Tx, error) { return db.tx, db.err }

func TestOperatorTransactionFailureBoundaries(t *testing.T) {
	callbackFailure := errors.New("callback failure")
	for _, tc := range []struct {
		name                          string
		begin, lock, callback, commit error
		called, committed             bool
		want                          error
	}{
		{"begin", errors.New("private DSN"), nil, nil, nil, false, false, ErrPersistence},
		{"lock", nil, errors.New("private query"), nil, nil, false, false, ErrPersistence},
		{"callback", nil, nil, callbackFailure, nil, true, false, callbackFailure},
		{"commit", nil, nil, nil, errors.New("private commit details"), true, true, ErrPersistence},
		{"success", nil, nil, nil, nil, true, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := &testTx{lockErr: tc.lock, commitErr: tc.commit}
			called := false
			err := NewRepository(testDB{tx, tc.begin}).OperatorTransaction(context.Background(), audit.Operator{Reference: "test-operator"}, func(pgx.Tx) error { called = true; return tc.callback })
			if !errors.Is(err, tc.want) || called != tc.called || tx.committed != tc.committed || (tc.begin == nil && !tx.rolled) {
				t.Fatal("incorrect transaction callback/commit/cleanup outcome")
			}
			if err != nil && strings.Contains(err.Error(), "private") {
				t.Fatal("driver details disclosed")
			}
		})
	}
}

func TestPlatformRepositoryErrorMapping(t *testing.T) {
	for _, tc := range []struct{ err, want error }{
		{nil, nil}, {pgx.ErrNoRows, ErrNotFound}, {context.Canceled, context.Canceled},
		{&pgconn.PgError{Code: "23505"}, ErrConflict}, {&pgconn.PgError{Code: "23503"}, ErrConflict},
		{&pgconn.PgError{Code: "40001"}, ErrConflict}, {&pgconn.PgError{Code: "40P01"}, ErrConflict},
		{&pgconn.PgError{Code: "23514"}, ErrInvalid}, {&pgconn.PgError{Code: "22P02"}, ErrInvalid},
		{&pgconn.PgError{Code: "22001"}, ErrInvalid}, {errors.New("sensitive query"), ErrPersistence},
	} {
		if !errors.Is(persistenceError(tc.err), tc.want) {
			t.Fatal("incorrect mapping")
		}
	}
}

func TestPlatformInputAndSecretBoundaries(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("test-only-long-password"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	good := CreateUser{Email: "staff@example.test", DisplayName: "Staff", PasswordHash: hash}
	if !validUser(good) {
		t.Fatal("valid input rejected")
	}
	for _, change := range []func(*CreateUser){
		func(u *CreateUser) { u.Email = "Name <staff@example.test>" }, func(u *CreateUser) { u.Email = " staff@example.test" },
		func(u *CreateUser) { u.Email = "invalid" }, func(u *CreateUser) { u.DisplayName = "" },
		func(u *CreateUser) { u.DisplayName = "\x00" }, func(u *CreateUser) { u.DisplayName = strings.Repeat("x", 201) },
		func(u *CreateUser) { u.PasswordHash = []byte("plaintext-is-not-a-hash") },
	} {
		input := good
		change(&input)
		if validUser(input) {
			t.Fatal("invalid credential input accepted")
		}
	}
	b, _ := json.Marshal(good)
	if strings.Contains(string(b), string(hash)) {
		t.Fatal("hash serialized")
	}
	raw, _ := json.Marshal(RefreshRecord{Hash: []byte("sensitive")})
	if strings.Contains(string(raw), "Hash") {
		t.Fatal("refresh digest serialized")
	}
	for _, ref := range []string{"", "operator\nforged", " secret ", strings.Repeat("x", 101)} {
		if (audit.Operator{Reference: ref}).Valid() {
			t.Fatal("unsafe provenance accepted")
		}
	}
	if validID("00000000-0000-0000-0000-000000000000") || validID("bad") {
		t.Fatal("invalid UUID accepted")
	}
	if DefaultAccessTokenTTL.Minutes() != 15 || DefaultSessionTTL.Hours() != 24 || DefaultInvitationTTL.Hours() != 24 || DefaultIdempotencyTTL.Hours() != 24 || InvitationEntropyBits != 256 || DefaultPageSize != 20 || MaxPageSize != 100 {
		t.Fatal("development defaults drifted")
	}
}

func TestUnapprovedOperatorCallsDoNotReachDatabase(t *testing.T) {
	r := NewRepository(nil)
	service := NewOperatorService(r)
	if _, err := service.Bootstrap(context.Background(), BootstrapRequest{}); !errors.Is(err, ErrInvalid) {
		t.Fatal("unapproved bootstrap accepted")
	}
	if _, err := service.SetStatus(context.Background(), false, "", "", 0, audit.Operator{}); !errors.Is(err, ErrInvalid) {
		t.Fatal("unapproved status accepted")
	}
	if err := r.OperatorTransaction(context.Background(), audit.Operator{}, func(pgx.Tx) error { return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatal("missing operator accepted")
	}
}
