package ratelimit

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
)

type Database interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Begin(context.Context) (pgx.Tx, error)
}
type Repository struct {
	db       Database
	defaults Policy
}

func NewRepository(db Database, defaults Policy) (*Repository, error) {
	if db == nil || !defaults.Valid() || !defaults.Enabled || defaults.Version != 0 {
		return nil, ErrInvalid
	}
	return &Repository{db: db, defaults: defaults}, nil
}

// Current obtains quota and live identity state from one PostgreSQL statement.
// No absent/failed identity or database error may create a local bucket.
func (r *Repository) Current(ctx context.Context, id auth.Identity) (Policy, error) {
	if !access.UUID(id.TenantID) || !access.UUID(id.UserID) || id.AuthEpoch < 1 {
		return Policy{}, auth.ErrUnauthorized
	}
	var p Policy
	var epoch int64
	var active bool
	err := r.db.QueryRow(ctx, `SELECT t.authentication_epoch,(t.status='active' AND tu.status='active' AND tu.removed_at IS NULL AND u.deleted_at IS NULL),
 COALESCE(q.enabled,TRUE),COALESCE(q.requests_per_minute,$3::integer),COALESCE(q.burst_capacity,$4::integer),COALESCE(q.version,0)
 FROM tenants t JOIN tenant_users tu ON tu.tenant_id=t.id JOIN users u ON u.id=tu.user_id LEFT JOIN tenant_rate_limits q ON q.tenant_id=t.id
 WHERE t.id=$1 AND u.id=$2`, id.TenantID, id.UserID, r.defaults.RequestsPerMinute, r.defaults.Burst).Scan(&epoch, &active, &p.Enabled, &p.RequestsPerMinute, &p.Burst, &p.Version)
	if errors.Is(err, pgx.ErrNoRows) {
		return Policy{}, auth.ErrForbidden
	}
	if err != nil {
		return Policy{}, ErrUnavailable
	}
	if err = auth.CheckEpoch(active, epoch, id.AuthEpoch); err != nil {
		return Policy{}, err
	}
	if !p.Valid() {
		return Policy{}, ErrUnavailable
	}
	return p, nil
}
func (r *Repository) Get(ctx context.Context, tenantID string) (Configuration, error) {
	if !access.UUID(tenantID) {
		return Configuration{}, ErrInvalid
	}
	var c Configuration
	c.TenantID = strings.ToLower(tenantID)
	err := r.db.QueryRow(ctx, `SELECT COALESCE(q.enabled,TRUE),COALESCE(q.requests_per_minute,$2::integer),COALESCE(q.burst_capacity,$3::integer),COALESCE(q.version,0),q.tenant_id IS NOT NULL,q.updated_at
 FROM tenants t LEFT JOIN tenant_rate_limits q ON q.tenant_id=t.id WHERE t.id=$1`, c.TenantID, r.defaults.RequestsPerMinute, r.defaults.Burst).Scan(&c.Enabled, &c.RequestsPerMinute, &c.Burst, &c.Version, &c.Persisted, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Configuration{}, ErrNotFound
	}
	if err != nil || !c.Policy.Valid() {
		return Configuration{}, ErrUnavailable
	}
	return c, nil
}

// Configure is a trusted-operator boundary, not a tenant/platform JWT bypass.
// expectedVersion=0 permits initial insert only; resets never delete policy history.
func (r *Repository) Configure(ctx context.Context, operator audit.Operator, tenantID string, p Policy, expectedVersion int64) (Configuration, error) {
	if !operator.Valid() || !access.UUID(tenantID) || !p.Valid() || expectedVersion < 0 {
		return Configuration{}, ErrInvalid
	}
	tenantID = strings.ToLower(tenantID)
	tx, err := r.db.Begin(ctx)
	if err != nil {
		return Configuration{}, ErrUnavailable
	}
	defer access.Rollback(tx)
	var target string
	if err = tx.QueryRow(ctx, `SELECT id::text FROM tenants WHERE id=$1 FOR UPDATE`, tenantID).Scan(&target); errors.Is(err, pgx.ErrNoRows) {
		return Configuration{}, ErrNotFound
	} else if err != nil {
		return Configuration{}, ErrUnavailable
	}
	var current int64
	err = tx.QueryRow(ctx, `SELECT version FROM tenant_rate_limits WHERE tenant_id=$1 FOR UPDATE`, tenantID).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		current = 0
	} else if err != nil {
		return Configuration{}, ErrUnavailable
	}
	if current != expectedVersion {
		return Configuration{}, ErrConflict
	}
	var out Configuration
	out.TenantID = tenantID
	out.Persisted = true
	if current == 0 {
		err = tx.QueryRow(ctx, `INSERT INTO tenant_rate_limits(tenant_id,enabled,requests_per_minute,burst_capacity) VALUES($1,$2,$3,$4) RETURNING enabled,requests_per_minute,burst_capacity,version,updated_at`, tenantID, p.Enabled, p.RequestsPerMinute, p.Burst).Scan(&out.Enabled, &out.RequestsPerMinute, &out.Burst, &out.Version, &out.UpdatedAt)
	} else {
		err = tx.QueryRow(ctx, `UPDATE tenant_rate_limits SET enabled=$2,requests_per_minute=$3,burst_capacity=$4 WHERE tenant_id=$1 AND version=$5 RETURNING enabled,requests_per_minute,burst_capacity,version,updated_at`, tenantID, p.Enabled, p.RequestsPerMinute, p.Burst, current).Scan(&out.Enabled, &out.RequestsPerMinute, &out.Burst, &out.Version, &out.UpdatedAt)
	}
	if err != nil {
		return Configuration{}, ErrUnavailable
	}
	var eventID int64
	var correlation string
	if err = tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&correlation); err != nil {
		return Configuration{}, ErrUnavailable
	}
	err = tx.QueryRow(ctx, `INSERT INTO platform_audit_logs(actor_kind,operator_ref,action,target_type,target_id,target_tenant_id,correlation_id,metadata)
 VALUES('operator',$1,'platform.tenant.rate_limit.configure','tenant_rate_limit',$2,$2,$3,jsonb_build_object('source','administrative_cli','requests_per_minute',$4::bigint,'burst_capacity',$5::integer,'enabled',$6::boolean,'quota_version',$7::bigint)) RETURNING id`, operator.Reference, tenantID, correlation, out.RequestsPerMinute, out.Burst, out.Enabled, out.Version).Scan(&eventID)
	if err != nil {
		return Configuration{}, ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO audit_logs(tenant_id,action,target_type,target_id,metadata)
 VALUES($1,'tenant.rate_limit.configure','tenant_rate_limit',$1,jsonb_build_object('source','administrative_cli','platform_event_id',$2::text,'correlation_id',$3::text,'requests_per_minute',$4::bigint,'burst_capacity',$5::integer,'enabled',$6::boolean,'quota_version',$7::bigint))`, tenantID, strconv.FormatInt(eventID, 10), correlation, out.RequestsPerMinute, out.Burst, out.Enabled, out.Version); err != nil {
		return Configuration{}, ErrUnavailable
	}
	if err := tx.Commit(ctx); err != nil {
		var rejection *pgconn.PgError
		if errors.Is(err, pgx.ErrTxCommitRollback) || errors.As(err, &rejection) {
			return Configuration{}, ErrUnavailable
		}
		return Configuration{}, ErrCommitUncertain
	}
	return out, nil
}
func (r *Repository) Reset(ctx context.Context, operator audit.Operator, tenantID string, expectedVersion int64) (Configuration, error) {
	return r.Configure(ctx, operator, tenantID, r.defaults, expectedVersion)
}
