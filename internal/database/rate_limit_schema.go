package database

import (
	"context"
	"errors"
	"time"
)

// RequireTenantRateLimitSchema is read-only and invoked only by opt-in API
// composition or the explicit operator command. It never applies migration 007.
func RequireTenantRateLimitSchema(ctx context.Context, db schemaReader, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var ready bool
	err := db.QueryRow(ctx, `WITH columns(name,type,required) AS (VALUES('tenant_id','uuid',TRUE),('enabled','bool',TRUE),('requests_per_minute','int4',TRUE),('burst_capacity','int4',TRUE),('version','int8',TRUE),('created_at','timestamptz',TRUE),('updated_at','timestamptz',TRUE))
 SELECT NOT EXISTS(SELECT 1 FROM columns e WHERE NOT EXISTS(SELECT 1 FROM pg_attribute a WHERE a.attrelid=to_regclass('tenant_rate_limits') AND a.attname=e.name AND a.atttypid=to_regtype(e.type) AND a.attnotnull=e.required AND NOT a.attisdropped))
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid=to_regclass('tenant_rate_limits') AND tgname='tenant_rate_limits_guard' AND tgenabled IN ('O','A') AND NOT tgisinternal AND tgtype=27 AND tgfoid=to_regprocedure('tenant_rate_limit_guard()'))
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('tenant_rate_limits') AND contype='p' AND conkey=ARRAY[(SELECT attnum FROM pg_attribute WHERE attrelid=to_regclass('tenant_rate_limits') AND attname='tenant_id')]::smallint[])
 AND (SELECT count(*)=4 FROM pg_constraint WHERE conrelid=to_regclass('tenant_rate_limits') AND contype='c' AND convalidated AND conname IN ('tenant_rate_limits_rpm_check','tenant_rate_limits_burst_check','tenant_rate_limits_version_check','tenant_rate_limits_refill_check'))
 AND EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('tenant_rate_limits') AND contype='f' AND confrelid=to_regclass('tenants') AND confdeltype='r')`).Scan(&ready)
	if err != nil || !ready {
		return errors.New("tenant rate-limit schema is not ready: explicitly apply migration 007 after approved prerequisites before enabling")
	}
	return nil
}
