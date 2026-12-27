// Command tenant-quota is a trusted operator workflow, never an HTTP auth bypass.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/config"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	"github.com/uttam/multitenant-user-management/internal/ratelimit"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		// All returned errors are intentionally credential/SQL-free.
		fmt.Fprintln(os.Stderr, "tenant quota command failed:", err)
		os.Exit(1)
	}
}
func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: tenant-quota get|set|reset --tenant-id UUID (writes also require --approved --operator-ref REF --expected-version N)")
	}
	action := args[0]
	if action != "get" && action != "set" && action != "reset" {
		return errors.New("unknown tenant quota operation")
	}
	fs := flag.NewFlagSet("tenant-quota", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	tenantID := fs.String("tenant-id", "", "Target tenant UUID, not an authentication context")
	var approved *bool
	var operatorRef *string
	var expected *int64
	var rpm *int64
	var burst *int
	var enabled *bool
	if action != "get" {
		approved = fs.Bool("approved", false, "Explicit operator approval")
		operatorRef = fs.String("operator-ref", "", "Trusted operator provenance, no credentials")
		expected = fs.Int64("expected-version", -1, "Exact latest version; zero is insert-only")
	}
	if action == "set" {
		rpm = fs.Int64("requests-per-minute", 0, "Positive sustained requests per minute")
		burst = fs.Int("burst", 0, "Positive burst capacity")
		enabled = fs.Bool("enabled", true, "False is an explicit tenant exemption")
	}
	if fs.Parse(args[1:]) != nil || len(fs.Args()) != 0 {
		return errors.New("invalid quota command arguments")
	}
	if !access.UUID(*tenantID) {
		return ratelimit.ErrInvalid
	}
	if action == "set" && !(ratelimit.Policy{Enabled: *enabled, RequestsPerMinute: *rpm, Burst: *burst}).Valid() {
		return ratelimit.ErrInvalid
	}
	if action != "get" && (!*approved || *expected < 0 || !(audit.Operator{Reference: *operatorRef}).Valid()) {
		return errors.New("explicit write approval, valid operator reference and expected version are required")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.DBTimeout)
	defer cancel()
	pool, err := database.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns, cfg.DBTimeout)
	if err != nil {
		return err
	}
	defer pool.Close()
	// Audit storage and tenant epoch deployment are prerequisites; no guard mutates DB.
	if err = database.RequirePlatformSchema(ctx, pool, cfg.DBTimeout); err != nil {
		return err
	}
	if err = database.RequireTenantEpochSchema(ctx, pool, cfg.DBTimeout); err != nil {
		return err
	}
	if err = database.RequireTenantRateLimitSchema(ctx, pool, cfg.DBTimeout); err != nil {
		return err
	}
	defaults := ratelimit.Policy{Enabled: true, RequestsPerMinute: cfg.RateLimit.RequestsPerMinute, Burst: cfg.RateLimit.Burst}
	repository, err := ratelimit.NewRepository(pool, defaults)
	if err != nil {
		return err
	}
	administration, err := ratelimit.NewOperatorService(repository)
	if err != nil {
		return err
	}
	var result ratelimit.Configuration
	switch action {
	case "get":
		result, err = administration.Get(ctx, *tenantID)
	case "set":
		result, err = administration.Configure(ctx, *approved, audit.Operator{Reference: *operatorRef}, *tenantID, ratelimit.Policy{Enabled: *enabled, RequestsPerMinute: *rpm, Burst: *burst}, *expected)
	case "reset":
		result, err = administration.Reset(ctx, *approved, audit.Operator{Reference: *operatorRef}, *tenantID, *expected)
	}
	if err != nil {
		return err
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		return errors.New("quota output could not be written; a write may already be committed")
	}
	return nil
}
