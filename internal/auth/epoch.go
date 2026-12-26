package auth

// CheckEpoch preserves inactive-identity 403 responses while rejecting a stale
// authentication generation with 401 after reactivation. Zero is never legacy 1.
func CheckEpoch(active bool, current, expected int64) error {
	if expected < 1 {
		return ErrUnauthorized
	}
	if !active {
		return ErrForbidden
	}
	if current != expected {
		return ErrUnauthorized
	}
	return nil
}
