package ratelimit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func clockMemory(t *testing.T, max int) (*Memory, *time.Time) {
	t.Helper()
	m, err := NewMemory(max, time.Minute, &Metrics{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	m.now = func() time.Time { return now }
	return m, &now
}
func take(t *testing.T, m *Memory, key string, p Policy) Decision {
	t.Helper()
	d, e := m.Take(context.Background(), key, p)
	if e != nil {
		t.Fatal(e)
	}
	return d
}
func TestTokenRefillAndBurst(t *testing.T) {
	m, now := clockMemory(t, 10)
	p := Policy{true, 60, 2, 1}
	for i := 0; i < 2; i++ {
		if !take(t, m, "alpha", p).Allowed {
			t.Fatal("initial burst denied")
		}
	}
	if d := take(t, m, "alpha", p); d.Allowed || d.RetryAfter != time.Second {
		t.Fatalf("unexpected deficit: %+v", d)
	}
	*now = now.Add(250 * time.Millisecond)
	if d := take(t, m, "alpha", p); d.Allowed || d.RetryAfter != 750*time.Millisecond {
		t.Fatalf("fractional refill: %+v", d)
	}
	*now = now.Add(750 * time.Millisecond)
	if !take(t, m, "alpha", p).Allowed {
		t.Fatal("refill denied")
	}
	*now = now.Add(24 * time.Hour)
	for i := 0; i < 2; i++ {
		if !take(t, m, "alpha", p).Allowed {
			t.Fatal("full refill denied")
		}
	}
	if take(t, m, "alpha", p).Allowed {
		t.Fatal("refill exceeded burst")
	}
	if !take(t, m, "beta", p).Allowed {
		t.Fatal("tenant isolation broken")
	}
}
func TestConcurrentAdmission(t *testing.T) {
	m, _ := clockMemory(t, 2)
	p := Policy{true, 60, 17, 1}
	var allowed atomic.Int64
	var failed atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, e := m.Take(context.Background(), "alpha", p)
			if e != nil {
				failed.Store(true)
			}
			if d.Allowed {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if failed.Load() || allowed.Load() != 17 || len(m.buckets) != 1 || len(m.expiry) != 1 {
		t.Fatalf("concurrent burst: %d", allowed.Load())
	}
}
func TestPolicyUpdatesPreserveDebt(t *testing.T) {
	m, now := clockMemory(t, 2)
	p := Policy{true, 60, 1, 1}
	take(t, m, "alpha", p)
	*now = now.Add(500 * time.Millisecond)
	next := Policy{true, 120, 5, 2}
	d := take(t, m, "alpha", next)
	if d.Allowed || d.RetryAfter != 250*time.Millisecond {
		t.Fatalf("update reset debt or used new rate retroactively: %+v", d)
	}
	if _, e := m.Take(context.Background(), "alpha", p); !errors.Is(e, ErrStalePolicy) {
		t.Fatal("stale update accepted")
	}
	inconsistent := next
	inconsistent.Burst++
	if _, e := m.Take(context.Background(), "alpha", inconsistent); !errors.Is(e, ErrStalePolicy) {
		t.Fatal("same-version mutation accepted")
	}
	*now = now.Add(250 * time.Millisecond)
	if !take(t, m, "alpha", next).Allowed {
		t.Fatal("new rate not used")
	}
	disabled := next
	disabled.Version++
	disabled.Enabled = false
	if d := take(t, m, "alpha", disabled); !d.Allowed || !d.Exempt {
		t.Fatal("explicit exemption denied")
	}
	if d := take(t, m, "beta", disabled); !d.Exempt || len(m.buckets) != 1 {
		t.Fatal("exemption allocated bucket")
	}
	enabled := disabled
	enabled.Version++
	enabled.Enabled = true
	if take(t, m, "alpha", enabled).Allowed {
		t.Fatal("reenabling reset debt")
	}
}
func TestCleanupAndCapacityRetainDebt(t *testing.T) {
	m, now := clockMemory(t, 1)
	p := Policy{true, 1, 2, 1}
	take(t, m, "alpha", p)
	take(t, m, "alpha", p)
	*now = now.Add(time.Minute)
	m.Cleanup()
	if len(m.buckets) != 1 {
		t.Fatal("cleanup erased outstanding debt")
	}
	if _, e := m.Take(context.Background(), "beta", p); !errors.Is(e, ErrCapacity) {
		t.Fatal("capacity bypass")
	}
	*now = now.Add(time.Minute)
	m.Cleanup()
	if len(m.buckets) != 0 || m.metrics.Snapshot().Evicted != 1 {
		t.Fatal("full idle bucket not evicted")
	}
	take(t, m, "beta", p)
	*now = now.Add(2 * time.Minute)
	if !take(t, m, "gamma", p).Allowed || len(m.buckets) != 1 || len(m.expiry) != 1 {
		t.Fatal("capacity sweep failed")
	}
}
func TestCancelledAndInvalidAdmission(t *testing.T) {
	m, now := clockMemory(t, 1)
	p := Policy{true, 60, 1, 1}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := m.Take(ctx, "alpha", p); !errors.Is(e, context.Canceled) || len(m.buckets) != 0 {
		t.Fatal("cancelled request allocated")
	}
	if _, e := m.Take(context.Background(), "", p); !errors.Is(e, ErrInvalid) {
		t.Fatal("empty tenant accepted")
	}
	take(t, m, "alpha", p)
	*now = now.Add(-time.Second)
	if take(t, m, "alpha", p).Allowed {
		t.Fatal("backward clock generated credit")
	}
}
