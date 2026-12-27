package ratelimit

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uttam/multitenant-user-management/internal/auth"
)

const testTenant = "11111111-1111-4111-8111-111111111111"
const testUser = "22222222-2222-4222-8222-222222222222"

var testIdentity = auth.Identity{TenantID: testTenant, UserID: testUser, AuthEpoch: 1}

type sourceFunc func(context.Context, auth.Identity) (Policy, error)

func (f sourceFunc) Current(c context.Context, id auth.Identity) (Policy, error) { return f(c, id) }

type backendFunc func(context.Context, string, Policy) (Decision, error)

func (f backendFunc) Take(c context.Context, k string, p Policy) (Decision, error) { return f(c, k, p) }
func TestServiceSharedTenantAndDatabaseFailure(t *testing.T) {
	m, _ := clockMemory(t, 4)
	fail := false
	calls := 0
	s, _ := NewService(sourceFunc(func(_ context.Context, id auth.Identity) (Policy, error) {
		calls++
		if fail {
			return Policy{}, ErrUnavailable
		}
		return Policy{true, 60, 1, 0}, nil
	}), m, m.metrics)
	if d, e := s.Admit(context.Background(), testIdentity); e != nil || !d.Allowed {
		t.Fatal("cold admission")
	}
	other := testIdentity
	other.UserID = "33333333-3333-4333-8333-333333333333"
	if d, e := s.Admit(context.Background(), other); e != nil || d.Allowed {
		t.Fatal("different user bypassed shared tenant limit")
	}
	other.TenantID = other.UserID
	if d, e := s.Admit(context.Background(), other); e != nil || !d.Allowed {
		t.Fatal("different tenant shared bucket")
	}
	fail = true
	if _, e := s.Admit(context.Background(), testIdentity); !errors.Is(e, ErrUnavailable) || calls != 4 {
		t.Fatal("database failure fell back locally")
	}
	if _, e := s.Admit(context.Background(), auth.Identity{}); !errors.Is(e, auth.ErrUnauthorized) || calls != 4 {
		t.Fatal("untrusted identity reached source")
	}
	snap := m.metrics.Snapshot()
	if snap.Allowed != 2 || snap.Throttled != 1 || snap.PolicyErrors != 1 {
		t.Fatalf("metrics: %+v", snap)
	}
}
func TestStalePolicyRetryBoundedAndMalformedBackend(t *testing.T) {
	for _, tc := range []struct {
		name   string
		always bool
	}{{"recovers", false}, {"bounded", true}} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			s, _ := NewService(sourceFunc(func(context.Context, auth.Identity) (Policy, error) { return Policy{true, 60, 1, 1}, nil }), backendFunc(func(_ context.Context, key string, p Policy) (Decision, error) {
				calls++
				if key != testTenant {
					t.Fatal("wrong key")
				}
				if calls == 1 || tc.always {
					return Decision{}, ErrStalePolicy
				}
				return Decision{Allowed: true}, nil
			}), &Metrics{})
			d, e := s.Admit(context.Background(), testIdentity)
			if calls != 2 || (!tc.always && (e != nil || !d.Allowed)) || (tc.always && !errors.Is(e, ErrUnavailable)) {
				t.Fatal("stale policy handling")
			}
		})
	}
	for _, d := range []Decision{{}, {Exempt: true}, {RetryAfter: -time.Second}} {
		s, _ := NewService(sourceFunc(func(context.Context, auth.Identity) (Policy, error) { return Policy{true, 60, 1, 1}, nil }), backendFunc(func(context.Context, string, Policy) (Decision, error) { return d, nil }), &Metrics{})
		if _, e := s.Admit(context.Background(), testIdentity); !errors.Is(e, ErrUnavailable) {
			t.Fatal("malformed decision accepted")
		}
	}
}

// An older PostgreSQL snapshot that reaches the engine after a newer policy
// must reread; it must never replace the newer policy or grant a new burst.
func TestConcurrentStalePolicyRereads(t *testing.T) {
	m, _ := clockMemory(t, 2)
	old := Policy{true, 60, 1, 1}
	fresh := old
	fresh.Version = 2
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	source := sourceFunc(func(context.Context, auth.Identity) (Policy, error) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
			return old, nil
		}
		return fresh, nil
	})
	s, _ := NewService(source, m, m.metrics)
	result := make(chan error, 1)
	go func() {
		d, e := s.Admit(context.Background(), testIdentity)
		if e == nil && d.Allowed {
			e = errors.New("stale fill bypassed exhausted bucket")
		}
		result <- e
	}()
	<-entered
	if d, e := s.Admit(context.Background(), testIdentity); e != nil || !d.Allowed {
		t.Fatal("new policy admission")
	}
	close(release)
	if e := <-result; e != nil {
		t.Fatal(e)
	}
	if calls.Load() != 3 || m.buckets[testTenant].policy.Version != 2 {
		t.Fatal("stale policy not reread")
	}
}

func TestCapacityExhaustionFailsClosed(t *testing.T) {
	m, _ := clockMemory(t, 1)
	s, _ := NewService(sourceFunc(func(context.Context, auth.Identity) (Policy, error) { return Policy{true, 60, 1, 0}, nil }), m, m.metrics)
	if d, e := s.Admit(context.Background(), testIdentity); e != nil || !d.Allowed {
		t.Fatal("initial bucket")
	}
	other := testIdentity
	other.TenantID = testUser
	if _, e := s.Admit(context.Background(), other); !errors.Is(e, ErrCapacity) {
		t.Fatal("capacity did not fail closed")
	}
	if m.metrics.Snapshot().CapacityDenied != 1 || len(m.buckets) != 1 {
		t.Fatal("capacity metrics/state")
	}
}
