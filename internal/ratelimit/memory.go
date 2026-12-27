package ratelimit

import (
	"container/heap"
	"context"
	"math"
	"sync"
	"time"
)

type bucket struct {
	key                    string
	policy                 Policy
	tokens                 float64
	updated, seen, evictAt time.Time
	index                  int
}
type expiryHeap []*bucket

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].evictAt.Before(h[j].evictAt) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].index = i; h[j].index = j }
func (h *expiryHeap) Push(x any)        { b := x.(*bucket); b.index = len(*h); *h = append(*h, b) }
func (h *expiryHeap) Pop() any {
	old := *h
	b := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	b.index = -1
	return b
}

type Memory struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	expiry  expiryHeap
	max     int
	idle    time.Duration
	metrics *Metrics
	now     func() time.Time
}

func NewMemory(max int, idle time.Duration, metrics *Metrics) (*Memory, error) {
	if max < 1 || max > 100000 || idle < time.Minute || idle > 24*time.Hour || metrics == nil {
		return nil, ErrInvalid
	}
	return &Memory{buckets: make(map[string]*bucket), max: max, idle: idle, metrics: metrics, now: time.Now}, nil
}
func waitFor(tokens float64, rpm int64) time.Duration {
	if tokens <= 0 {
		return 0
	}
	return time.Duration(math.Ceil(tokens * 60 / float64(rpm) * float64(time.Second)))
}
func (b *bucket) refill(now time.Time) {
	if now.After(b.updated) {
		b.tokens = math.Min(float64(b.policy.Burst), b.tokens+now.Sub(b.updated).Seconds()*float64(b.policy.RequestsPerMinute)/60)
		b.updated = now
	}
}
func (m *Memory) schedule(b *bucket, now time.Time) {
	b.evictAt = b.seen.Add(m.idle)
	full := now.Add(waitFor(float64(b.policy.Burst)-b.tokens, b.policy.RequestsPerMinute))
	if full.After(b.evictAt) {
		b.evictAt = full
	}
}
func (m *Memory) sweep(now time.Time, max int) {
	for n := 0; n < max && len(m.expiry) > 0; n++ {
		b := m.expiry[0]
		if b.evictAt.After(now) {
			break
		}
		b.refill(now)
		// Conservative rounding must never evict a bucket that still carries debt.
		if b.tokens < float64(b.policy.Burst) {
			m.schedule(b, now)
			heap.Fix(&m.expiry, b.index)
			continue
		}
		heap.Pop(&m.expiry)
		delete(m.buckets, b.key)
		m.metrics.evicted.Add(1)
	}
	m.metrics.buckets.Store(uint64(len(m.buckets)))
}
func (m *Memory) Cleanup() { m.mu.Lock(); defer m.mu.Unlock(); m.sweep(m.now(), 256) }
func (m *Memory) Take(ctx context.Context, key string, p Policy) (Decision, error) {
	if ctx.Err() != nil {
		return Decision{}, ctx.Err()
	}
	if key == "" || !p.Valid() {
		return Decision{}, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() != nil {
		return Decision{}, ctx.Err()
	}
	now := m.now()
	b := m.buckets[key]
	if b != nil {
		if p.Version < b.policy.Version {
			return Decision{}, ErrStalePolicy
		}
		if p.Version == b.policy.Version && (p.Enabled != b.policy.Enabled || p.RequestsPerMinute != b.policy.RequestsPerMinute || p.Burst != b.policy.Burst) {
			return Decision{}, ErrStalePolicy
		}
	}
	if b != nil {
		b.refill(now)
		if p.Version > b.policy.Version {
			b.policy = p
			b.seen = now
			b.tokens = math.Min(b.tokens, float64(p.Burst))
			m.schedule(b, now)
			heap.Fix(&m.expiry, b.index)
		}
	}
	if !p.Enabled {
		return Decision{Allowed: true, Exempt: true}, nil
	}
	if b == nil {
		if len(m.buckets) >= m.max {
			m.sweep(now, 64)
		}
		if len(m.buckets) >= m.max {
			return Decision{}, ErrCapacity
		}
		b = &bucket{key: key, policy: p, tokens: float64(p.Burst), updated: now, seen: now}
		m.buckets[key] = b
		m.schedule(b, now)
		heap.Push(&m.expiry, b)
		m.metrics.buckets.Store(uint64(len(m.buckets)))
	}
	result := Decision{}
	if b.tokens >= 1 {
		b.tokens--
		result.Allowed = true
	} else {
		result.RetryAfter = waitFor(1-b.tokens, b.policy.RequestsPerMinute)
		if result.RetryAfter < time.Nanosecond {
			result.RetryAfter = time.Nanosecond
		}
	}
	b.seen = now
	m.schedule(b, now)
	heap.Fix(&m.expiry, b.index)
	return result, nil
}
