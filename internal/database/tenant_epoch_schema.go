package database

import (
	"context"
	"errors"
	"time"
)

// RequireTenantEpochSchema is read-only and mandatory for the new API binary.
// Applying 006 and cutting over sessions is a separate operator-approved action.
func RequireTenantEpochSchema(ctx context.Context, db schemaReader, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var ready bool
	err := db.QueryRow(ctx, `WITH expected(relation,name) AS (VALUES
 ('tenants','tenants_authentication_epoch'),('tenants','tenants_suspension_refresh'),('refresh_tokens','refresh_tokens_epoch'))
 SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('tenants') AND attname='authentication_epoch' AND atttypid='int8'::regtype AND attnotnull AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('refresh_tokens') AND attname='authentication_epoch' AND atttypid='int8'::regtype AND NOT attnotnull AND NOT atthasdef AND NOT attisdropped)
 AND NOT EXISTS(SELECT 1 FROM expected e WHERE NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=to_regclass(e.relation) AND t.tgname=e.name AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal))`).Scan(&ready)
	if err != nil || !ready {
		return errors.New("tenant epoch schema is not ready: explicitly apply migration 006 during the approved fresh-authentication cutover before starting this binary")
	}
	return nil
}
