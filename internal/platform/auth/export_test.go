package auth

import (
	"github.com/jackc/pgx/v5/pgxpool"
	"testing"
)

// FoundationDatabaseForTest exposes only the isolated-schema harness to this
// package's external integration tests; it is absent from production builds.
func FoundationDatabaseForTest(t *testing.T) *pgxpool.Pool { return foundationDatabase(t, 4) }
