package rbac

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/uttam/multitenant-user-management/internal/auth"
)

type scanRow func(...any) error

func (f scanRow) Scan(v ...any) error { return f(v...) }

type queryFunc func(context.Context, string, ...any) pgx.Row

func (f queryFunc) QueryRow(c context.Context, s string, a ...any) pgx.Row { return f(c, s, a...) }

func TestPostgresPermissionAdapter(t *testing.T) {
	failure := errors.New("scan conversion failure")
	sqlFailure := &pgconn.PgError{Code: "42P01", Message: "test missing relation"}
	for _, tc := range []struct {
		name     string
		actions  []string
		err      error
		want     error
		stale    bool
		inactive bool
	}{
		{name: "permission union", actions: []string{"user.read", "user.read", "user.update", "legacy.unhandled"}},
		{name: "empty permissions"}, {name: "inactive identity", err: pgx.ErrNoRows, want: auth.ErrForbidden},
		{name: "active stale epoch", stale: true, want: auth.ErrUnauthorized},
		{name: "inactive epoch remains forbidden", stale: true, inactive: true, want: auth.ErrForbidden},
		{name: "scan failure", err: failure, want: failure},
		{name: "SQL failure reported by row scan", err: sqlFailure, want: sqlFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := queryFunc(func(_ context.Context, sql string, args ...any) pgx.Row {
				if len(args) != 2 || args[0] != testID.TenantID || args[1] != testID.UserID {
					t.Fatal("incorrect tenant/user binding")
				}
				for _, guard := range []string{"t.authorization_revision", "tu.tenant_id=$1", "tu.user_id=$2", "t.status='active'", "tu.status='active'", "tu.removed_at IS NULL", "u.deleted_at IS NULL"} {
					if !strings.Contains(sql, guard) {
						t.Fatalf("missing identity guard %s", guard)
					}
				}
				if strings.Contains(sql, "ARRAY(") && !strings.Contains(sql, "ur.tenant_id=$1 AND ur.user_id=$2") {
					t.Fatal("unscoped grant union")
				}
				return scanRow(func(v ...any) error {
					// A scan may populate an earlier destination before failing.
					*v[0].(*int64) = 17
					if tc.err != nil {
						return tc.err
					}
					*v[1].(*int64) = 1
					if tc.stale {
						*v[1].(*int64) = testID.AuthEpoch + 1
					}
					*v[2].(*bool) = !tc.inactive
					if len(v) == 4 {
						*v[3].(*[]string) = tc.actions
					}
					return nil
				})
			})
			source := postgresPermissions{db}
			revision, err := source.revision(context.Background(), testID)
			if !errors.Is(err, tc.want) || (err == nil && revision != 17) {
				t.Fatal("revision/error mapping failed")
			}
			revision, set, err := source.snapshot(context.Background(), testID)
			if !errors.Is(err, tc.want) {
				t.Fatal("snapshot/error mapping failed")
			}
			if err == nil {
				if revision != 17 {
					t.Fatal("snapshot lost revision")
				}
				want := permissionSet(0)
				if len(tc.actions) > 0 {
					want = permissionBit("user.read") | permissionBit("user.update")
				}
				if set != want {
					t.Fatal("incorrect supported permission union")
				}
			} else if revision != 0 || set != 0 {
				t.Fatal("failed snapshot returned a partially scanned revision or grants")
			}
		})
	}
}

type identitySource struct {
	mu   sync.Mutex
	sets map[IdentityKey]sourceState
}
type IdentityKey struct{ tenant, user string }

func (s *identitySource) revision(_ context.Context, id auth.Identity) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sets[IdentityKey{id.TenantID, id.UserID}].revision, nil
}
func (s *identitySource) snapshot(_ context.Context, id auth.Identity) (int64, permissionSet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.sets[IdentityKey{id.TenantID, id.UserID}]
	return v.revision, v.set, nil
}

func TestCacheUsersWithinSameTenant(t *testing.T) {
	other := testID
	other.UserID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	source := &identitySource{sets: map[IdentityKey]sourceState{{testID.TenantID, testID.UserID}: {1, permissionBit("user.read")}, {other.TenantID, other.UserID}: {1, permissionBit("role.read")}}}
	p := &Policy{source, newPermissionCache(8)}
	for i := 0; i < 3; i++ {
		for _, tc := range []struct {
			id     auth.Identity
			action string
			deny   bool
		}{{testID, "user.read", false}, {testID, "role.read", true}, {other, "role.read", false}, {other, "user.read", true}} {
			err := p.Check(context.Background(), tc.id, tc.action)
			if tc.deny {
				if !errors.Is(err, auth.ErrForbidden) {
					t.Fatal("same-tenant user inherited another user's permission")
				}
			} else if err != nil {
				t.Fatal(err)
			}
		}
	}
}

type delayedSource struct {
	mu               sync.Mutex
	current          sourceState
	entered, release chan struct{}
	first            bool
}

func (s *delayedSource) revision(context.Context, auth.Identity) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.current.revision, nil
}
func (s *delayedSource) snapshot(context.Context, auth.Identity) (int64, permissionSet, error) {
	s.mu.Lock()
	v := s.current
	delay := !s.first
	s.first = true
	s.mu.Unlock()
	if delay {
		close(s.entered)
		<-s.release
	}
	return v.revision, v.set, nil
}
func TestLateStaleFillCannotOverwriteRevocation(t *testing.T) {
	s := &delayedSource{current: sourceState{1, permissionBit("user.read")}, entered: make(chan struct{}), release: make(chan struct{})}
	p := &Policy{s, newPermissionCache(8)}
	done := make(chan error, 1)
	go func() { done <- p.Check(context.Background(), testID, "user.read") }()
	var once sync.Once
	release := func() { once.Do(func() { close(s.release) }) }
	defer release()
	select {
	case <-s.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("population did not reach controlled barrier")
	}
	s.mu.Lock()
	s.current = sourceState{2, 0}
	s.mu.Unlock()
	if err := p.Check(context.Background(), testID, "user.read"); !errors.Is(err, auth.ErrForbidden) {
		t.Fatal("new revision did not revoke")
	}
	release()
	if err := <-done; err != nil {
		t.Fatal("pre-revocation in-flight snapshot unexpectedly rejected")
	}
	if err := p.Check(context.Background(), testID, "user.read"); !errors.Is(err, auth.ErrForbidden) {
		t.Fatal("late old fill resurrected revoked access")
	}
}
