package database

import (
	"context"
	"errors"
	"time"
)

// RequireOnboardingSchema is read-only. It is called only for the complete opt-in
// bundle and never makes baseline tenant APIs depend on partial platform schema.
func RequireOnboardingSchema(ctx context.Context, db schemaReader, timeout time.Duration) error {
	if err := RequirePlatformSchema(ctx, db, timeout); err != nil {
		return err
	}
	if err := RequireTenantEpochSchema(ctx, db, timeout); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var ready bool
	err := db.QueryRow(ctx, `WITH tables(name) AS (VALUES('tenant_onboarding'),('tenant_invitations'),('invitation_verifications'),('invitation_delivery_attempts'),('platform_idempotency_records')),
 triggers(relation,name) AS (VALUES('tenant_onboarding','tenant_onboarding_tenant_lock'),('tenant_onboarding','tenant_onboarding_identity'),('tenant_onboarding','onboarding_pending_state'),('tenants','onboarding_tenant_state'),('tenant_users','onboarding_membership_state'),('user_roles','onboarding_assignment_state'),('tenant_onboarding','onboarding_completed_state'),('tenant_invitations','tenant_invitations_identity'),('platform_idempotency_records','platform_idempotency_response'))
 SELECT NOT EXISTS(SELECT 1 FROM tables WHERE to_regclass(name) IS NULL)
 AND NOT EXISTS(SELECT 1 FROM triggers e WHERE NOT EXISTS(SELECT 1 FROM pg_trigger t WHERE t.tgrelid=to_regclass(e.relation) AND t.tgname=e.name AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal))
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('tenant_onboarding') AND attname='administratively_blocked' AND attnotnull AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('tenant_invitations') AND attname='token_hash' AND atttypid='bytea'::regtype AND attnotnull AND NOT attisdropped)
 AND EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid=to_regclass('invitation_verifications') AND attname='token_hash' AND atttypid='bytea'::regtype AND attnotnull AND NOT attisdropped)
 AND to_regclass('tenant_invitation_one_pending') IS NOT NULL AND to_regclass('invitation_verification_one_pending') IS NOT NULL`).Scan(&ready)
	if err != nil || !ready {
		return errors.New("onboarding schema is not ready: explicitly apply migrations 004-006 and retain onboarding constraints/triggers before enabling the bundle")
	}
	return nil
}
