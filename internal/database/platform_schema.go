package database

import (
	"context"
	"errors"
	"time"
)

// RequirePlatformSchema is opt-in for platform operator workflows only. The
// existing tenant API still requires only 001-003. This never executes DDL.
func RequirePlatformSchema(ctx context.Context, db schemaReader, timeout time.Duration) error {
	if err := RequireAuthorizationSchema(ctx, db, timeout); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var ready bool
	err := db.QueryRow(ctx, `WITH expected_columns(relation,name,type,required) AS (VALUES
 ('platform_users','id','uuid',true),('platform_users','email','varchar',true),
 ('platform_users','password_hash','text',true),('platform_users','status','varchar',true),
 ('platform_users','authentication_epoch','int8',true),('platform_users','version','int8',true),
 ('platform_security_state','revision','int8',true),('platform_roles','id','uuid',true),
 ('platform_permissions','resource','varchar',true),('platform_permissions','action','varchar',true),
 ('platform_role_permissions','role_id','uuid',true),('platform_role_permissions','permission_id','uuid',true),
 ('platform_user_roles','platform_user_id','uuid',true),('platform_user_roles','role_id','uuid',true),
 ('platform_sessions','authentication_epoch','int8',true),('platform_sessions','platform_user_id','uuid',true),
 ('platform_refresh_tokens','token_hash','bytea',true),('platform_refresh_tokens','parent_id','uuid',false),
 ('platform_audit_logs','actor_kind','varchar',true),('platform_audit_logs','actor_platform_user_id','uuid',false),
 ('platform_abuse_buckets','key_hash','bytea',true)),
 expected_triggers(relation,name) AS (VALUES
 ('platform_users','platform_users_security_lock'),('platform_users','platform_users_security_revision'),
 ('platform_roles','platform_roles_security_lock'),('platform_roles','platform_roles_security_revision'),
 ('platform_permissions','platform_permissions_security_lock'),('platform_permissions','platform_permissions_security_revision'),
 ('platform_role_permissions','platform_role_permissions_security_lock'),('platform_role_permissions','platform_role_permissions_security_revision'),
 ('platform_user_roles','platform_user_roles_security_lock'),('platform_user_roles','platform_user_roles_security_revision'),
 ('platform_users','platform_users_credentials'),('platform_sessions','platform_sessions_validity'),
 ('platform_refresh_tokens','platform_refresh_tokens_validity'),
 ('platform_sessions','platform_sessions_history'),('platform_refresh_tokens','platform_refresh_tokens_history'),
 ('platform_security_state','platform_security_state_monotonic'),
 ('platform_audit_logs','platform_audit_logs_append_only'),('platform_security_state','platform_security_state_retained')),
 catalog(resource,action) AS (VALUES
 ('platform_tenant','create'),('platform_tenant','read'),('platform_tenant','update'),
 ('platform_tenant','suspend'),('platform_tenant','reactivate'),
 ('platform_invitation','create'),('platform_invitation','revoke'),('platform_audit','read')),
 templates(code,resource,action) AS (
 SELECT 'owner',resource,action FROM catalog UNION ALL
 SELECT 'operator',resource,action FROM catalog WHERE resource<>'platform_audit' UNION ALL
 SELECT 'auditor',resource,action FROM catalog WHERE resource IN ('platform_tenant','platform_audit') AND action='read'),
 actual_templates AS (SELECT r.code,p.resource,p.action FROM platform_roles r
 JOIN platform_role_permissions rp ON rp.role_id=r.id JOIN platform_permissions p ON p.id=rp.permission_id WHERE r.active)
 SELECT NOT EXISTS(SELECT 1 FROM expected_columns e WHERE NOT EXISTS(
 SELECT 1 FROM pg_attribute a WHERE a.attrelid=to_regclass(e.relation) AND a.attname=e.name
 AND a.atttypid=to_regtype(e.type) AND a.attnotnull=e.required AND NOT a.attisdropped))
 AND NOT EXISTS(SELECT 1 FROM expected_triggers e WHERE NOT EXISTS(
 SELECT 1 FROM pg_trigger t WHERE t.tgrelid=to_regclass(e.relation) AND t.tgname=e.name
 AND t.tgenabled IN ('O','A') AND NOT t.tgisinternal))
 AND EXISTS(SELECT 1 FROM platform_security_state WHERE id=1 AND revision>=0)
 AND NOT EXISTS((SELECT resource,action FROM catalog) EXCEPT (SELECT resource,action FROM platform_permissions))
 AND NOT EXISTS((SELECT resource,action FROM platform_permissions) EXCEPT (SELECT resource,action FROM catalog))
 AND NOT EXISTS((SELECT * FROM templates) EXCEPT (SELECT * FROM actual_templates))
 AND NOT EXISTS((SELECT * FROM actual_templates) EXCEPT (SELECT * FROM templates))`).Scan(&ready)
	if err != nil || !ready {
		return errors.New("platform schema is not ready: apply migration 004 explicitly and verify platform columns, catalog, templates and enabled security triggers")
	}
	return nil
}
