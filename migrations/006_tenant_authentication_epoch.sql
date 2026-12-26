-- Controlled authentication upgrade after 001-005. Drain legacy API instances
-- before application; the server never applies migrations automatically.
-- Legacy refresh records remain NULL-bound and are rejected, never upgraded.
BEGIN;
ALTER TABLE tenants ADD COLUMN authentication_epoch BIGINT NOT NULL DEFAULT 1
 CONSTRAINT tenants_authentication_epoch_positive CHECK(authentication_epoch>=1);
ALTER TABLE refresh_tokens ADD COLUMN authentication_epoch BIGINT
 CONSTRAINT refresh_tokens_authentication_epoch_positive CHECK(authentication_epoch IS NULL OR authentication_epoch>=1);
CREATE INDEX idx_refresh_tokens_epoch ON refresh_tokens(tenant_id,authentication_epoch);

CREATE FUNCTION tenant_authentication_epoch_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF NEW.authentication_epoch IS DISTINCT FROM OLD.authentication_epoch THEN
  RAISE EXCEPTION 'tenant authentication epoch is transition managed' USING ERRCODE='23514';
 END IF;
 IF OLD.status='active' AND NEW.status='suspended' THEN
  NEW.authentication_epoch:=OLD.authentication_epoch+1;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER tenants_authentication_epoch BEFORE UPDATE ON tenants
 FOR EACH ROW EXECUTE FUNCTION tenant_authentication_epoch_guard();

CREATE FUNCTION tenant_suspension_refresh_revoke() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF OLD.status='active' AND NEW.status='suspended' THEN
  UPDATE refresh_tokens SET revoked_at=clock_timestamp() WHERE tenant_id=NEW.id AND revoked_at IS NULL;
 END IF;
 RETURN NULL;
END;
$$;
CREATE TRIGGER tenants_suspension_refresh AFTER UPDATE OF status ON tenants
 FOR EACH ROW EXECUTE FUNCTION tenant_suspension_refresh_revoke();

CREATE FUNCTION tenant_refresh_epoch_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE current_epoch BIGINT; current_status TEXT; member_status TEXT; removed TIMESTAMPTZ; deleted TIMESTAMPTZ;
BEGIN
 IF TG_OP='UPDATE' THEN
  IF ROW(NEW.authentication_epoch,NEW.tenant_id,NEW.user_id,NEW.token_hash,NEW.created_at)
   IS DISTINCT FROM ROW(OLD.authentication_epoch,OLD.tenant_id,OLD.user_id,OLD.token_hash,OLD.created_at) THEN
   RAISE EXCEPTION 'refresh identity and epoch binding are immutable' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
 END IF;
 SELECT authentication_epoch,status INTO current_epoch,current_status FROM tenants WHERE id=NEW.tenant_id FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'refresh tenant missing' USING ERRCODE='23503'; END IF;
 SELECT tu.status,tu.removed_at,u.deleted_at INTO member_status,removed,deleted
  FROM users u JOIN tenant_users tu ON tu.user_id=u.id
  WHERE tu.tenant_id=NEW.tenant_id AND tu.user_id=NEW.user_id FOR SHARE OF u,tu;
 IF NOT FOUND THEN RAISE EXCEPTION 'refresh membership missing' USING ERRCODE='23503'; END IF;
 IF NEW.authentication_epoch IS NULL OR NEW.authentication_epoch<>current_epoch OR current_status<>'active'
  OR member_status<>'active' OR removed IS NOT NULL OR deleted IS NOT NULL THEN
  RAISE EXCEPTION 'refresh epoch or identity invalid' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER refresh_tokens_epoch BEFORE INSERT OR UPDATE ON refresh_tokens
 FOR EACH ROW EXECUTE FUNCTION tenant_refresh_epoch_guard();
COMMIT;
