-- Onboarding/idempotency storage foundation, not an invitation API.
-- Apply explicitly after 001-004. Existing tenant sessions/data are unchanged.
BEGIN;

CREATE TABLE tenant_onboarding (
 tenant_id UUID PRIMARY KEY REFERENCES tenants(id),
 admin_role_id UUID NOT NULL,
 prepared_role_id UUID,
 recipient_email VARCHAR(255) NOT NULL CHECK (recipient_email=LOWER(BTRIM(recipient_email)) AND recipient_email<>''),
 template_version INTEGER NOT NULL CHECK (template_version>=1),
 template_hash BYTEA NOT NULL CHECK (OCTET_LENGTH(template_hash)=32),
 state VARCHAR(20) NOT NULL DEFAULT 'pending_admin' CHECK (state IN ('pending_admin','active','cancelled')),
 administratively_blocked BOOLEAN NOT NULL DEFAULT FALSE,
 completed_by_user_id UUID REFERENCES users(id),
 completed_at TIMESTAMPTZ,
 version BIGINT NOT NULL DEFAULT 1 CHECK (version>=1),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 FOREIGN KEY(tenant_id,prepared_role_id) REFERENCES roles(tenant_id,id),
 UNIQUE(tenant_id,recipient_email),
 CHECK ((state='pending_admin' AND prepared_role_id IS NOT NULL AND prepared_role_id=admin_role_id)
     OR (state<>'pending_admin' AND prepared_role_id IS NULL)),
 CHECK ((state='active' AND completed_by_user_id IS NOT NULL AND completed_at IS NOT NULL)
     OR (state<>'active' AND completed_by_user_id IS NULL AND completed_at IS NULL))
);
CREATE INDEX idx_tenant_onboarding_state ON tenant_onboarding(state,created_at,tenant_id);

CREATE TABLE tenant_invitations (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 tenant_id UUID NOT NULL,
 role_id UUID NOT NULL,
 recipient_email VARCHAR(255) NOT NULL,
 purpose VARCHAR(30) NOT NULL DEFAULT 'initial_admin' CHECK (purpose='initial_admin'),
 generation BIGINT NOT NULL CHECK (generation>=1),
 token_hash BYTEA NOT NULL UNIQUE CHECK (OCTET_LENGTH(token_hash)=32),
 created_by_platform_user_id UUID NOT NULL REFERENCES platform_users(id),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at>created_at),
 accepted_at TIMESTAMPTZ,
 accepted_by_user_id UUID REFERENCES users(id),
 revoked_at TIMESTAMPTZ,
 revocation_reason VARCHAR(50),
 version BIGINT NOT NULL DEFAULT 1 CHECK (version>=1),
 FOREIGN KEY(tenant_id,recipient_email) REFERENCES tenant_onboarding(tenant_id,recipient_email),
 UNIQUE(tenant_id,purpose,generation),
 UNIQUE(id,recipient_email),
 CHECK ((accepted_at IS NULL)=(accepted_by_user_id IS NULL)),
 CHECK (accepted_at IS NULL OR revoked_at IS NULL),
 CHECK ((revoked_at IS NULL)=(revocation_reason IS NULL)),
 CHECK (revocation_reason IS NULL OR BTRIM(revocation_reason)<>'')
);
CREATE UNIQUE INDEX tenant_invitation_one_pending ON tenant_invitations(tenant_id,purpose)
 WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_tenant_invitations_tenant ON tenant_invitations(tenant_id,created_at DESC,id);
CREATE INDEX idx_tenant_invitations_expiry ON tenant_invitations(expires_at,id);
CREATE INDEX idx_tenant_invitations_creator ON tenant_invitations(created_by_platform_user_id);

-- Schema only: verification, delivery and acceptance behavior belongs to 10.7.
CREATE TABLE invitation_verifications (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 invitation_id UUID NOT NULL,
 recipient_email VARCHAR(255) NOT NULL,
 expected_user_id UUID REFERENCES users(id),
 purpose VARCHAR(30) NOT NULL DEFAULT 'initial_admin_mailbox' CHECK (purpose='initial_admin_mailbox'),
 token_hash BYTEA NOT NULL UNIQUE CHECK (OCTET_LENGTH(token_hash)=32),
 verifier_kind VARCHAR(30) NOT NULL CHECK (verifier_kind IN ('development','mailbox_provider')),
 provider_ref VARCHAR(200),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at>created_at),
 consumed_at TIMESTAMPTZ,
 revoked_at TIMESTAMPTZ,
 FOREIGN KEY(invitation_id,recipient_email) REFERENCES tenant_invitations(id,recipient_email),
 CHECK (consumed_at IS NULL OR revoked_at IS NULL),
 UNIQUE(invitation_id,id)
);
CREATE UNIQUE INDEX invitation_verification_one_pending ON invitation_verifications(invitation_id)
 WHERE consumed_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_invitation_verifications_expiry ON invitation_verifications(expires_at,id);
CREATE INDEX idx_invitation_verifications_user ON invitation_verifications(expected_user_id);

CREATE TABLE invitation_delivery_attempts (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 invitation_id UUID NOT NULL REFERENCES tenant_invitations(id),
 verification_id UUID,
 attempt_number INTEGER NOT NULL CHECK (attempt_number>=1),
 purpose VARCHAR(30) NOT NULL CHECK (purpose IN ('invitation','mailbox_challenge')),
 adapter VARCHAR(30) NOT NULL CHECK (BTRIM(adapter)<>''),
 state VARCHAR(30) NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','sent','failed','unknown','manual_required')),
 error_code VARCHAR(50),
 provider_ref VARCHAR(200),
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 finished_at TIMESTAMPTZ,
 UNIQUE(invitation_id,attempt_number),
 FOREIGN KEY(invitation_id,verification_id) REFERENCES invitation_verifications(invitation_id,id),
 CHECK ((purpose='mailbox_challenge')=(verification_id IS NOT NULL)),
 CHECK ((state='pending')=(finished_at IS NULL))
);
CREATE INDEX idx_invitation_delivery_attempt ON invitation_delivery_attempts(invitation_id,created_at,id);
CREATE INDEX idx_invitation_delivery_pending ON invitation_delivery_attempts(created_at,id) WHERE state='pending';

CREATE TABLE platform_idempotency_records (
 id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
 platform_user_id UUID NOT NULL REFERENCES platform_users(id),
 operation VARCHAR(50) NOT NULL CHECK (operation IN ('provision','reissue')),
 key_hash BYTEA NOT NULL CHECK (OCTET_LENGTH(key_hash)=32),
 request_fingerprint BYTEA NOT NULL CHECK (OCTET_LENGTH(request_fingerprint)=32),
 response_status SMALLINT NOT NULL CHECK (response_status=201),
 response_body JSONB NOT NULL CHECK (JSONB_TYPEOF(response_body)='object' AND OCTET_LENGTH(response_body::text)<=8192),
 resource_type VARCHAR(30) NOT NULL CHECK (resource_type IN ('tenant','invitation')),
 resource_id UUID NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
 expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at>created_at),
 UNIQUE(platform_user_id,operation,key_hash)
);
CREATE INDEX idx_platform_idempotency_expiry ON platform_idempotency_records(expires_at,id);
CREATE INDEX idx_tenants_status_created ON tenants(status,created_at DESC,id DESC);

CREATE FUNCTION onboarding_tenant_lock() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF TG_OP='INSERT' AND NEW.state<>'pending_admin' THEN
  RAISE EXCEPTION 'onboarding must start pending' USING ERRCODE='23514';
 END IF;
 PERFORM 1 FROM tenants WHERE id=NEW.tenant_id FOR UPDATE;
 RETURN NEW;
END;
$$;
CREATE TRIGGER tenant_onboarding_tenant_lock BEFORE INSERT OR UPDATE ON tenant_onboarding FOR EACH ROW EXECUTE FUNCTION onboarding_tenant_lock();

CREATE FUNCTION onboarding_identity_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
 IF ROW(NEW.tenant_id,NEW.admin_role_id,NEW.recipient_email,NEW.template_version,NEW.template_hash,NEW.created_at)
 IS DISTINCT FROM ROW(OLD.tenant_id,OLD.admin_role_id,OLD.recipient_email,OLD.template_version,OLD.template_hash,OLD.created_at)
 OR (OLD.state IN ('active','cancelled') AND NEW.state<>OLD.state) THEN
  RAISE EXCEPTION 'immutable onboarding identity or terminal state' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER tenant_onboarding_identity BEFORE UPDATE ON tenant_onboarding FOR EACH ROW EXECUTE FUNCTION onboarding_identity_guard();

CREATE FUNCTION onboarding_pending_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE affected UUID; current_state TEXT;
BEGIN
 IF TG_TABLE_NAME='tenants' THEN affected:=NEW.id;
 ELSIF TG_OP='DELETE' THEN affected:=OLD.tenant_id;
 ELSE affected:=NEW.tenant_id; END IF;
 SELECT state INTO current_state FROM tenant_onboarding WHERE tenant_id=affected;
 IF current_state='pending_admin' AND (
  EXISTS(SELECT 1 FROM tenants WHERE id=affected AND status<>'suspended') OR
  EXISTS(SELECT 1 FROM tenant_users WHERE tenant_id=affected) OR
  EXISTS(SELECT 1 FROM user_roles WHERE tenant_id=affected)) THEN
  RAISE EXCEPTION 'pending onboarding cannot activate or assign identities' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER onboarding_pending_state AFTER INSERT OR UPDATE ON tenant_onboarding DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION onboarding_pending_guard();
CREATE CONSTRAINT TRIGGER onboarding_tenant_state AFTER INSERT OR UPDATE ON tenants DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION onboarding_pending_guard();
CREATE CONSTRAINT TRIGGER onboarding_membership_state AFTER INSERT OR UPDATE OR DELETE ON tenant_users DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION onboarding_pending_guard();
CREATE CONSTRAINT TRIGGER onboarding_assignment_state AFTER INSERT OR UPDATE OR DELETE ON user_roles DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION onboarding_pending_guard();

CREATE FUNCTION onboarding_completion_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE row_state tenant_onboarding%ROWTYPE;
BEGIN
 IF NEW.state='active' AND OLD.state='pending_admin' THEN
  SELECT * INTO row_state FROM tenant_onboarding WHERE tenant_id=NEW.tenant_id;
  IF row_state.administratively_blocked OR NOT EXISTS(
   SELECT 1 FROM tenants t JOIN tenant_users tu ON tu.tenant_id=t.id
    JOIN users u ON u.id=tu.user_id JOIN user_roles ur ON ur.tenant_id=t.id AND ur.user_id=u.id
   WHERE t.id=row_state.tenant_id AND t.status='active' AND tu.user_id=row_state.completed_by_user_id
    AND tu.status='active' AND tu.removed_at IS NULL AND u.deleted_at IS NULL AND ur.role_id=row_state.admin_role_id)
   OR NOT EXISTS(SELECT 1 FROM tenant_invitations i JOIN invitation_verifications v ON v.invitation_id=i.id
    WHERE i.tenant_id=row_state.tenant_id AND i.accepted_by_user_id=row_state.completed_by_user_id
    AND i.accepted_at IS NOT NULL AND i.revoked_at IS NULL AND v.consumed_at IS NOT NULL AND v.revoked_at IS NULL
    AND (v.expected_user_id IS NULL OR v.expected_user_id=row_state.completed_by_user_id)) THEN
   RAISE EXCEPTION 'incomplete onboarding activation' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER onboarding_completed_state AFTER UPDATE ON tenant_onboarding DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION onboarding_completion_guard();

CREATE FUNCTION invitation_identity_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE role_ref UUID; onboarding_state TEXT; blocked BOOLEAN;
BEGIN
 IF TG_OP='INSERT' THEN
  SELECT admin_role_id,state,administratively_blocked INTO role_ref,onboarding_state,blocked FROM tenant_onboarding WHERE tenant_id=NEW.tenant_id;
  IF FOUND AND (NEW.role_id<>role_ref OR onboarding_state<>'pending_admin' OR blocked) THEN
   RAISE EXCEPTION 'invitation must match eligible pending onboarding' USING ERRCODE='23514';
  END IF;
 ELSE
  IF ROW(NEW.id,NEW.tenant_id,NEW.role_id,NEW.recipient_email,NEW.purpose,NEW.generation,NEW.token_hash,NEW.created_by_platform_user_id,NEW.created_at,NEW.expires_at)
   IS DISTINCT FROM ROW(OLD.id,OLD.tenant_id,OLD.role_id,OLD.recipient_email,OLD.purpose,OLD.generation,OLD.token_hash,OLD.created_by_platform_user_id,OLD.created_at,OLD.expires_at)
   OR (OLD.accepted_at IS NOT NULL AND ROW(NEW.accepted_at,NEW.accepted_by_user_id) IS DISTINCT FROM ROW(OLD.accepted_at,OLD.accepted_by_user_id))
   OR (OLD.revoked_at IS NOT NULL AND ROW(NEW.revoked_at,NEW.revocation_reason) IS DISTINCT FROM ROW(OLD.revoked_at,OLD.revocation_reason)) THEN
    RAISE EXCEPTION 'immutable invitation identity or consumed state' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END;
$$;
CREATE TRIGGER tenant_invitations_identity BEFORE INSERT OR UPDATE ON tenant_invitations FOR EACH ROW EXECUTE FUNCTION invitation_identity_guard();

-- Deferred validation allows a transaction-local reservation, never a committed
-- in-progress response or a credential-bearing response object.
CREATE FUNCTION idempotency_response_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE payload JSONB; kind TEXT; resource UUID;
BEGIN
 SELECT response_body,operation,resource_id INTO payload,kind,resource FROM platform_idempotency_records WHERE id=NEW.id;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF kind='provision' AND (
  NOT (payload ?& ARRAY['tenant','role_id','invitation_id','onboarding_state','delivery_state']) OR
  EXISTS(SELECT 1 FROM jsonb_object_keys(payload) k WHERE k NOT IN ('tenant','role_id','invitation_id','onboarding_state','delivery_state')) OR
  jsonb_typeof(payload->'tenant') IS DISTINCT FROM 'object' OR
  NOT ((payload->'tenant') ?& ARRAY['id','name','code','status','created_at','updated_at']) OR
  EXISTS(SELECT 1 FROM jsonb_object_keys(payload->'tenant') k WHERE k NOT IN ('id','name','code','status','created_at','updated_at')) OR
  EXISTS(SELECT 1 FROM jsonb_each(payload->'tenant') field WHERE jsonb_typeof(field.value)<>'string') OR
  jsonb_typeof(payload->'role_id') IS DISTINCT FROM 'string' OR jsonb_typeof(payload->'invitation_id') IS DISTINCT FROM 'string' OR
  payload->'tenant'->>'id' IS DISTINCT FROM resource::text OR payload->'tenant'->>'status' IS DISTINCT FROM 'suspended' OR
  payload->>'onboarding_state' IS DISTINCT FROM 'pending_admin' OR payload->>'delivery_state' IS DISTINCT FROM 'pending') THEN
   RAISE EXCEPTION 'idempotency requires complete credential-free provisioning metadata' USING ERRCODE='23514';
 END IF;
 IF kind='provision' AND NOT EXISTS(SELECT 1 FROM tenant_invitations i JOIN tenant_onboarding o ON o.tenant_id=i.tenant_id
  WHERE i.id=(payload->>'invitation_id')::uuid AND i.tenant_id=resource AND o.admin_role_id=(payload->>'role_id')::uuid) THEN
  RAISE EXCEPTION 'idempotency response does not identify committed onboarding resources' USING ERRCODE='23514';
 END IF;
 IF kind='reissue' AND (NOT (payload ? 'id') OR EXISTS(SELECT 1 FROM jsonb_object_keys(payload) k WHERE k NOT IN ('id','tenant_id','purpose','recipient_hint','generation','status','expires_at','version','delivery_state'))) THEN
  RAISE EXCEPTION 'idempotency requires credential-free invitation metadata' USING ERRCODE='23514';
 END IF;
 RETURN NULL;
END;
$$;
CREATE CONSTRAINT TRIGGER platform_idempotency_response AFTER INSERT OR UPDATE ON platform_idempotency_records DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION idempotency_response_guard();

COMMIT;
