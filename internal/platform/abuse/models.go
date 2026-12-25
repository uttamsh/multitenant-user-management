// Package abuse implements shared database attempt budgets. Application routes
// remain unregistered until the complete platform bundle is reviewed.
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
