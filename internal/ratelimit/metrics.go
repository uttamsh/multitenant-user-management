package ratelimit

import "sync/atomic"

type Metrics struct {
	allowed, throttled, exempt, unavailable, policyErrors, capacityDenied, evicted, buckets atomic.Uint64
}
type Snapshot struct {
	Allowed        uint64 `json:"allowed"`
	Throttled      uint64 `json:"throttled"`
	Exempt         uint64 `json:"exempt"`
	Unavailable    uint64 `json:"unavailable"`
	PolicyErrors   uint64 `json:"policy_errors"`
	CapacityDenied uint64 `json:"capacity_denied"`
	Evicted        uint64 `json:"evicted"`
	Buckets        uint64 `json:"buckets"`
}

func (m *Metrics) Snapshot() Snapshot {
	return Snapshot{Allowed: m.allowed.Load(), Throttled: m.throttled.Load(), Exempt: m.exempt.Load(), Unavailable: m.unavailable.Load(), PolicyErrors: m.policyErrors.Load(), CapacityDenied: m.capacityDenied.Load(), Evicted: m.evicted.Load(), Buckets: m.buckets.Load()}
}
