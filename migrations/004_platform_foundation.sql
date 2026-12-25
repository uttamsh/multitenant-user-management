-- Additive platform foundation only. Apply explicitly after 001-003.
-- No platform account is seeded; tenant sessions/schema are unchanged.
BEGIN;

CREATE TABLE platform_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL CHECK (email = BTRIM(email) AND email <> ''),
    password_hash TEXT NOT NULL CHECK (password_hash ~ '^\$2[aby]\$(1[0-9]|2[0-9]|3[01])\$[./A-Za-z0-9]{53}$'),
    display_name VARCHAR(200) NOT NULL CHECK (BTRIM(display_name) <> ''),
    status VARCHAR(20) NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
    authentication_epoch BIGINT NOT NULL DEFAULT 1 CHECK (authentication_epoch >= 1),
    version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    suspended_at TIMESTAMPTZ,
    CHECK ((status = 'suspended') = (suspended_at IS NOT NULL))
);
CREATE UNIQUE INDEX platform_users_email_unique ON platform_users(LOWER(email));
CREATE INDEX idx_platform_users_status ON platform_users(status,id);

CREATE TABLE platform_security_state (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    revision BIGINT NOT NULL DEFAULT 0 CHECK (revision >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO platform_security_state(id) VALUES(1);

CREATE TABLE platform_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    code VARCHAR(50) NOT NULL UNIQUE CHECK (BTRIM(code) <> ''),
    name VARCHAR(100) NOT NULL UNIQUE CHECK (BTRIM(name) <> ''),
    description TEXT,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    version BIGINT NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE platform_permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    resource VARCHAR(100) NOT NULL,
    action VARCHAR(100) NOT NULL,
    UNIQUE(resource,action),
    CHECK ((resource = 'platform_tenant' AND action IN ('create','read','update','suspend','reactivate'))
        OR (resource = 'platform_invitation' AND action IN ('create','revoke'))
        OR (resource = 'platform_audit' AND action = 'read'))
);
CREATE TABLE platform_role_permissions (
    role_id UUID NOT NULL REFERENCES platform_roles(id),
    permission_id UUID NOT NULL REFERENCES platform_permissions(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(role_id,permission_id)
);
CREATE INDEX idx_platform_role_permissions_permission ON platform_role_permissions(permission_id,role_id);
CREATE TABLE platform_user_roles (
    platform_user_id UUID NOT NULL REFERENCES platform_users(id),
    role_id UUID NOT NULL REFERENCES platform_roles(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(platform_user_id,role_id)
);
CREATE INDEX idx_platform_user_roles_role ON platform_user_roles(role_id,platform_user_id);

CREATE TABLE platform_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    platform_user_id UUID NOT NULL REFERENCES platform_users(id),
    authentication_epoch BIGINT NOT NULL CHECK (authentication_epoch >= 1),
    assurance VARCHAR(20) NOT NULL DEFAULT 'password' CHECK (assurance = 'password'),
    authenticated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revocation_reason VARCHAR(50),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(id,platform_user_id),
    CHECK (absolute_expires_at > authenticated_at AND authenticated_at >= created_at),
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL)),
    CHECK (revoked_at IS NULL OR (revoked_at >= created_at AND BTRIM(revocation_reason) <> ''))
);
CREATE INDEX idx_platform_sessions_user ON platform_sessions(platform_user_id,revoked_at,absolute_expires_at);
CREATE TABLE platform_refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES platform_sessions(id),
    token_hash BYTEA NOT NULL UNIQUE CHECK (OCTET_LENGTH(token_hash) = 32),
    parent_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    UNIQUE(session_id,id),
    FOREIGN KEY(session_id,parent_id) REFERENCES platform_refresh_tokens(session_id,id),
    CHECK (parent_id IS NULL OR parent_id <> id),
    CHECK (expires_at > created_at),
    CHECK (consumed_at IS NULL OR consumed_at >= created_at),
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);
CREATE UNIQUE INDEX platform_refresh_one_child ON platform_refresh_tokens(parent_id) WHERE parent_id IS NOT NULL;
CREATE UNIQUE INDEX platform_refresh_one_current ON platform_refresh_tokens(session_id)
    WHERE consumed_at IS NULL AND revoked_at IS NULL;
CREATE INDEX idx_platform_refresh_session ON platform_refresh_tokens(session_id,created_at,id);
CREATE INDEX idx_platform_refresh_expiry ON platform_refresh_tokens(expires_at,id);

CREATE TABLE platform_audit_logs (
    id BIGSERIAL PRIMARY KEY,
    actor_kind VARCHAR(20) NOT NULL,
    actor_platform_user_id UUID REFERENCES platform_users(id),
    actor_user_id UUID REFERENCES users(id),
    operator_ref VARCHAR(100),
    action VARCHAR(100) NOT NULL CHECK (BTRIM(action) <> ''),
    target_type VARCHAR(100) NOT NULL CHECK (BTRIM(target_type) <> ''),
    target_id UUID,
    target_tenant_id UUID REFERENCES tenants(id),
    correlation_id UUID NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (JSONB_TYPEOF(metadata) = 'object' AND OCTET_LENGTH(metadata::text) <= 4096),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
      (actor_kind = 'platform_user' AND actor_platform_user_id IS NOT NULL AND actor_user_id IS NULL AND operator_ref IS NULL)
      OR (actor_kind = 'recipient' AND actor_platform_user_id IS NULL AND actor_user_id IS NOT NULL AND operator_ref IS NULL)
      OR (actor_kind = 'operator' AND actor_platform_user_id IS NULL AND actor_user_id IS NULL AND operator_ref IS NOT NULL AND BTRIM(operator_ref) <> '')
      OR (actor_kind IN ('anonymous','system') AND actor_platform_user_id IS NULL AND actor_user_id IS NULL AND operator_ref IS NULL)
    )
);
CREATE INDEX idx_platform_audit_created ON platform_audit_logs(created_at DESC,id DESC);
CREATE INDEX idx_platform_audit_tenant ON platform_audit_logs(target_tenant_id,created_at DESC,id DESC);
CREATE INDEX idx_platform_audit_actor ON platform_audit_logs(actor_platform_user_id,created_at DESC,id DESC);
CREATE INDEX idx_platform_audit_recipient ON platform_audit_logs(actor_user_id,created_at DESC,id DESC);
CREATE INDEX idx_platform_audit_correlation ON platform_audit_logs(correlation_id,id);

CREATE TABLE platform_abuse_buckets (
    operation VARCHAR(30) NOT NULL CHECK (operation IN ('platform_login','platform_refresh','invitation_proof')),
    kind VARCHAR(20) NOT NULL CHECK (kind IN ('global','ip','account')),
    key_hash BYTEA NOT NULL CHECK (OCTET_LENGTH(key_hash) = 32),
    window_start TIMESTAMPTZ NOT NULL,
    attempts INTEGER NOT NULL CHECK (attempts >= 0),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at > window_start),
    PRIMARY KEY(operation,kind,key_hash,window_start)
);
CREATE INDEX idx_platform_abuse_expiry ON platform_abuse_buckets(expires_at);

-- Fixed templates contain real grants, never role-name authorization bypasses.
INSERT INTO platform_permissions(resource,action) VALUES
 ('platform_tenant','create'),('platform_tenant','read'),('platform_tenant','update'),
 ('platform_tenant','suspend'),('platform_tenant','reactivate'),
 ('platform_invitation','create'),('platform_invitation','revoke'),('platform_audit','read');
INSERT INTO platform_roles(code,name,description) VALUES
 ('owner','Platform owner','All eight explicit platform permissions'),
 ('operator','Platform operator','Tenant lifecycle and invitation management'),
 ('auditor','Platform auditor','Tenant metadata and platform audit read');
INSERT INTO platform_role_permissions(role_id,permission_id)
 SELECT r.id,p.id FROM platform_roles r CROSS JOIN platform_permissions p
 WHERE r.code = 'owner' OR (r.code = 'operator' AND p.resource <> 'platform_audit')
 OR (r.code = 'auditor' AND p.resource IN ('platform_tenant','platform_audit') AND p.action = 'read');

-- Statement lock runs before row locks, including for direct SQL writers.
CREATE FUNCTION lock_platform_security_state() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    PERFORM 1 FROM platform_security_state WHERE id = 1 FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'platform security state missing' USING ERRCODE = '23514'; END IF;
    RETURN NULL;
END;
$$;
CREATE FUNCTION bump_platform_security_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    UPDATE platform_security_state SET revision = revision + 1, updated_at = clock_timestamp() WHERE id = 1;
    RETURN NULL;
END;
$$;
CREATE TRIGGER platform_users_security_lock BEFORE INSERT OR UPDATE OR DELETE ON platform_users
FOR EACH STATEMENT EXECUTE FUNCTION lock_platform_security_state();
CREATE TRIGGER platform_users_security_revision AFTER INSERT OR UPDATE OR DELETE ON platform_users
FOR EACH STATEMENT EXECUTE FUNCTION bump_platform_security_revision();
CREATE TRIGGER platform_roles_security_lock BEFORE INSERT OR UPDATE OR DELETE ON platform_roles
FOR EACH STATEMENT EXECUTE FUNCTION lock_platform_security_state();
CREATE TRIGGER platform_roles_security_revision AFTER INSERT OR UPDATE OR DELETE ON platform_roles
FOR EACH STATEMENT EXECUTE FUNCTION bump_platform_security_revision();
CREATE TRIGGER platform_permissions_security_lock BEFORE INSERT OR UPDATE OR DELETE ON platform_permissions
FOR EACH STATEMENT EXECUTE FUNCTION lock_platform_security_state();
CREATE TRIGGER platform_permissions_security_revision AFTER INSERT OR UPDATE OR DELETE ON platform_permissions
FOR EACH STATEMENT EXECUTE FUNCTION bump_platform_security_revision();
CREATE TRIGGER platform_role_permissions_security_lock BEFORE INSERT OR UPDATE OR DELETE ON platform_role_permissions
FOR EACH STATEMENT EXECUTE FUNCTION lock_platform_security_state();
CREATE TRIGGER platform_role_permissions_security_revision AFTER INSERT OR UPDATE OR DELETE ON platform_role_permissions
FOR EACH STATEMENT EXECUTE FUNCTION bump_platform_security_revision();
CREATE TRIGGER platform_user_roles_security_lock BEFORE INSERT OR UPDATE OR DELETE ON platform_user_roles
FOR EACH STATEMENT EXECUTE FUNCTION lock_platform_security_state();
CREATE TRIGGER platform_user_roles_security_revision AFTER INSERT OR UPDATE OR DELETE ON platform_user_roles
FOR EACH STATEMENT EXECUTE FUNCTION bump_platform_security_revision();

CREATE FUNCTION platform_user_credentials_changed() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'platform identity binding is immutable' USING ERRCODE = '23514';
    END IF;
    IF NEW.authentication_epoch IS DISTINCT FROM OLD.authentication_epoch THEN
        RAISE EXCEPTION 'platform epoch is trigger managed' USING ERRCODE = '23514';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status OR NEW.password_hash IS DISTINCT FROM OLD.password_hash
       OR NEW.email IS DISTINCT FROM OLD.email THEN
        NEW.authentication_epoch := OLD.authentication_epoch + 1;
        UPDATE platform_sessions SET revoked_at = clock_timestamp(), revocation_reason = 'identity_changed'
          WHERE platform_user_id = OLD.id AND revoked_at IS NULL;
        UPDATE platform_refresh_tokens rt SET revoked_at = clock_timestamp()
          FROM platform_sessions s WHERE rt.session_id = s.id AND s.platform_user_id = OLD.id AND rt.revoked_at IS NULL;
    END IF;
    NEW.version := OLD.version + 1;
    NEW.updated_at := clock_timestamp();
    RETURN NEW;
END;
$$;
CREATE TRIGGER platform_users_credentials BEFORE UPDATE ON platform_users
FOR EACH ROW EXECUTE FUNCTION platform_user_credentials_changed();

CREATE FUNCTION platform_session_validity() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE current_epoch BIGINT; current_status TEXT;
BEGIN
    SELECT authentication_epoch,status INTO current_epoch,current_status FROM platform_users
      WHERE id = NEW.platform_user_id FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'platform identity missing' USING ERRCODE = '23503'; END IF;
    IF NEW.authentication_epoch <> current_epoch OR current_status <> 'active' THEN
        RAISE EXCEPTION 'inactive platform identity or stale epoch' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER platform_sessions_validity BEFORE INSERT ON platform_sessions
FOR EACH ROW EXECUTE FUNCTION platform_session_validity();

CREATE FUNCTION platform_refresh_validity() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
DECLARE family platform_sessions%ROWTYPE;
BEGIN
    SELECT * INTO family FROM platform_sessions WHERE id = NEW.session_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'platform session missing' USING ERRCODE = '23503'; END IF;
    IF family.revoked_at IS NOT NULL OR family.absolute_expires_at <= clock_timestamp()
       OR NEW.expires_at > family.absolute_expires_at THEN
        RAISE EXCEPTION 'invalid platform refresh lifetime' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER platform_refresh_tokens_validity BEFORE INSERT ON platform_refresh_tokens
FOR EACH ROW EXECUTE FUNCTION platform_refresh_validity();

CREATE FUNCTION platform_session_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF ROW(NEW.id,NEW.platform_user_id,NEW.authentication_epoch,NEW.assurance,
           NEW.authenticated_at,NEW.absolute_expires_at,NEW.created_at)
       IS DISTINCT FROM ROW(OLD.id,OLD.platform_user_id,OLD.authentication_epoch,OLD.assurance,
           OLD.authenticated_at,OLD.absolute_expires_at,OLD.created_at)
       OR (OLD.revoked_at IS NOT NULL AND ROW(NEW.revoked_at,NEW.revocation_reason)
           IS DISTINCT FROM ROW(OLD.revoked_at,OLD.revocation_reason)) THEN
        RAISE EXCEPTION 'platform session history is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER platform_sessions_history BEFORE UPDATE ON platform_sessions
FOR EACH ROW EXECUTE FUNCTION platform_session_history_guard();

CREATE FUNCTION platform_refresh_history_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF ROW(NEW.id,NEW.session_id,NEW.token_hash,NEW.parent_id,NEW.created_at,NEW.expires_at)
       IS DISTINCT FROM ROW(OLD.id,OLD.session_id,OLD.token_hash,OLD.parent_id,OLD.created_at,OLD.expires_at)
       OR (OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at)
       OR (OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at) THEN
        RAISE EXCEPTION 'platform refresh history is immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER platform_refresh_tokens_history BEFORE UPDATE ON platform_refresh_tokens
FOR EACH ROW EXECUTE FUNCTION platform_refresh_history_guard();

CREATE FUNCTION platform_security_state_guard() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.revision <> OLD.revision + 1 THEN
        RAISE EXCEPTION 'platform security revision must advance' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER platform_security_state_monotonic BEFORE UPDATE ON platform_security_state
FOR EACH ROW EXECUTE FUNCTION platform_security_state_guard();

-- History is append-only through ordinary DML, including accidental TRUNCATE.
-- A database owner can still change/drop triggers; least-privilege roles remain required.
CREATE FUNCTION protect_platform_history() RETURNS trigger
LANGUAGE plpgsql SET search_path FROM CURRENT AS $$
BEGIN
    RAISE EXCEPTION 'platform history is retained' USING ERRCODE = '23514';
END;
$$;
CREATE TRIGGER platform_audit_logs_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON platform_audit_logs
FOR EACH STATEMENT EXECUTE FUNCTION protect_platform_history();
CREATE TRIGGER platform_security_state_retained BEFORE DELETE OR TRUNCATE ON platform_security_state
FOR EACH STATEMENT EXECUTE FUNCTION protect_platform_history();

COMMIT;
