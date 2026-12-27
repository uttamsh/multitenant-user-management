-- Optional Phase 11 quota configuration. Apply explicitly after 001-006.
-- No backfill, consumption ledger, tenant/session invalidation or auto-migration.
BEGIN;
CREATE TABLE tenant_rate_limits (
 tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE RESTRICT,
 enabled BOOLEAN NOT NULL DEFAULT TRUE,
 requests_per_minute INTEGER NOT NULL CONSTRAINT tenant_rate_limits_rpm_check CHECK(requests_per_minute BETWEEN 1 AND 6000000),
 burst_capacity INTEGER NOT NULL CONSTRAINT tenant_rate_limits_burst_check CHECK(burst_capacity BETWEEN 1 AND 100000),
 version BIGINT NOT NULL DEFAULT 1 CONSTRAINT tenant_rate_limits_version_check CHECK(version>=1),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 CONSTRAINT tenant_rate_limits_refill_check CHECK(burst_capacity::BIGINT*60 <= requests_per_minute::BIGINT*86400)
);
CREATE FUNCTION tenant_rate_limit_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'quota history must be retained; write a new default policy instead' USING ERRCODE='23514';
 END IF;
 IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.created_at IS DISTINCT FROM OLD.created_at
  OR NEW.version IS DISTINCT FROM OLD.version OR NEW.updated_at IS DISTINCT FROM OLD.updated_at THEN
  RAISE EXCEPTION 'quota identity and version are managed' USING ERRCODE='23514';
 END IF;
 NEW.version:=OLD.version+1;
 NEW.updated_at:=GREATEST(OLD.updated_at+INTERVAL '1 microsecond',clock_timestamp());
 RETURN NEW;
END;
$$;
CREATE TRIGGER tenant_rate_limits_guard BEFORE UPDATE OR DELETE ON tenant_rate_limits
 FOR EACH ROW EXECUTE FUNCTION tenant_rate_limit_guard();
COMMIT;
