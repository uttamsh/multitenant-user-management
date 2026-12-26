// Package abuse implements shared database attempt budgets. Application routes
// require the complete opt-in controlled-development bundle.
package abuse

import "time"

type Bucket struct {
	Operation   string
	Kind        string
	KeyHash     []byte `json:"-"`
	WindowStart time.Time
	Attempts    int
	ExpiresAt   time.Time
}
