package observability

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/config"
	"github.com/uttam/multitenant-user-management/internal/database"
	"github.com/uttam/multitenant-user-management/internal/ratelimit"
	"github.com/uttam/multitenant-user-management/internal/rbac"
	"github.com/uttam/multitenant-user-management/internal/server"
	"github.com/uttam/multitenant-user-management/internal/user"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func observabilityDatabase(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("AUTH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("AUTH_TEST_DATABASE_URL required for isolated observability PostgreSQL suite")
	}
	cfg, e := pgxpool.ParseConfig(dsn)
	if e != nil {
		t.Fatal("invalid test configuration")
	}
	if h := cfg.ConnConfig.Host; h != "127.0.0.1" && h != "localhost" && h != "::1" {
		t.Fatal("loopback test database required")
	}
	ctx := context.Background()
	admin, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal("test database unavailable")
	}
	var random [12]byte
	if _, e = rand.Read(random[:]); e != nil {
		t.Fatal(e)
	}
	schema := "obs_test_" + hex.EncodeToString(random[:])
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, e = admin.Exec(ctx, "CREATE SCHEMA "+quoted); e != nil {
		admin.Close()
		t.Fatal("isolated schema unavailable")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		defer admin.Close()
		if _, e := admin.Exec(ctx, "DROP SCHEMA "+quoted+" CASCADE"); e != nil {
			t.Error("observability schema cleanup failed")
			return
		}
		var remains bool
		if admin.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname=$1)`, schema).Scan(&remains) != nil || remains {
			t.Error("owned schema remains")
		}
	})
	cfg = cfg.Copy()
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	cfg.MaxConns = 6
	cfg.ConnConfig.Tracer = database.SafeQueryTracer{}
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		t.Fatal("isolated pool unavailable")
	}
	t.Cleanup(pool.Close)
	var actual string
	if pool.QueryRow(ctx, `SELECT current_schema()`).Scan(&actual) != nil || actual != schema {
		t.Fatal("refusing public fallback")
	}
	files, e := filepath.Glob(filepath.Join("..", "..", "migrations", "*.sql"))
	if e != nil || len(files) != 7 {
		t.Fatal("unexpected migration inventory")
	}
	for _, file := range files {
		sql, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, string(sql)); e != nil {
			t.Fatalf("isolated migration %s failed", filepath.Base(file))
		}
	}
	return pool
}
func TestPostgresObservability(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	pool := observabilityDatabase(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	var tenant, other, uid, ordinary, foreign, role string
	must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('Telemetry','telemetry') RETURNING id::text`).Scan(&tenant))
	must(pool.QueryRow(ctx, `INSERT INTO tenants(name,code) VALUES('Other','telemetry-other') RETURNING id::text`).Scan(&other))
	for email, target := range map[string]*string{"telemetry@example.test": &uid, "ordinary@example.test": &ordinary, "foreign@example.test": &foreign} {
		must(pool.QueryRow(ctx, `INSERT INTO users(email,password_hash,full_name) VALUES($1,'unusable-test-hash','Test') RETURNING id::text`, email).Scan(target))
	}
	_, e := pool.Exec(ctx, `INSERT INTO tenant_users(tenant_id,user_id) VALUES($1,$3),($1,$4),($2,$5)`, tenant, other, uid, ordinary, foreign)
	must(e)
	must(pool.QueryRow(ctx, `INSERT INTO roles(tenant_id,name) VALUES($1,'reader') RETURNING id::text`, tenant).Scan(&role))
	_, e = pool.Exec(ctx, `INSERT INTO permissions(resource,action) VALUES('user','read')`)
	must(e)
	_, e = pool.Exec(ctx, `INSERT INTO role_permissions(tenant_id,role_id,permission_id) SELECT $1,$2,id FROM permissions WHERE resource='user' AND action='read'`, tenant, role)
	must(e)
	_, e = pool.Exec(ctx, `INSERT INTO user_roles(tenant_id,user_id,role_id) VALUES($1,$2,$3)`, tenant, uid, role)
	must(e)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	policy := rbac.NewPolicy(pool)
	limits := &ratelimit.Metrics{}
	r, e := New(ctx, config.Observability{Enabled: true, MetricsEnabled: true}, pool, policy, limits, true, logger)
	must(e)
	exporter := tracetest.NewInMemoryExporter()
	r.provider = sdktrace.NewTracerProvider(sdktrace.WithSampler(sdktrace.AlwaysSample()), sdktrace.WithSyncer(exporter))
	r.tracer = r.provider.Tracer("integration")
	r.cfg.TracingEnabled = true
	t.Cleanup(func() { _ = r.Shutdown(context.Background()) })
	source, e := ratelimit.NewRepository(pool, ratelimit.Policy{Enabled: true, RequestsPerMinute: 1, Burst: 5})
	must(e)
	memory, e := ratelimit.NewMemory(10, time.Minute, limits)
	must(e)
	admit, e := ratelimit.NewService(source, memory, limits)
	must(e)
	gate, e := ratelimit.NewMiddleware(admit, logger)
	must(e)
	codec, e := auth.NewTokens(strings.Repeat("telemetry-test-only-", 3), "telemetry-test", time.Minute, time.Hour)
	must(e)
	pair, _, e := codec.Issue(auth.Identity{TenantID: tenant, UserID: uid, AuthEpoch: 1})
	must(e)
	unprivileged, _, e := codec.Issue(auth.Identity{TenantID: tenant, UserID: ordinary, AuthEpoch: 1})
	must(e)
	gin.SetMode(gin.TestMode)
	router := server.NewRouter(pool, time.Second, logger, r, gate, user.NewHandler(user.NewService(user.NewRepository(pool), policy), codec, time.Second))
	handler := r.Wrap(router)
	request := func(path, token string) int {
		q := httptest.NewRequest("GET", path, nil)
		if token != "" {
			q.Header.Set("Authorization", "Bearer "+token)
		}
		q.Header.Set("X-Tenant-ID", other)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, q)
		return w.Code
	}
	t.Run("security_and_cache_counters", func(t *testing.T) {
		if request("/api/v1/users/"+uid, "") != 401 || request("/api/v1/users/"+uid, unprivileged.AccessToken) != 403 {
			t.Fatal("authentication semantics changed")
		}
		if request("/api/v1/users/"+uid, pair.AccessToken) != 200 || request("/api/v1/users/"+uid, pair.AccessToken) != 200 || request("/api/v1/users/"+foreign, pair.AccessToken) != 404 {
			t.Fatal("tenant access semantics changed")
		}
		stats := policy.CacheStats()
		if stats.Hits == 0 || stats.Misses == 0 || stats.Entries == 0 {
			t.Fatal("cache metrics not integrated")
		}
		for i := 0; i < 3; i++ {
			request("/api/v1/users/"+uid, pair.AccessToken)
		}
		if limits.Snapshot().Throttled == 0 || limits.Snapshot().Allowed != 5 {
			t.Fatal("limiter metrics not integrated")
		}
	})
	t.Run("pool_and_sensitive_data", func(t *testing.T) {
		body := gather(t, r)
		for _, name := range []string{"app_postgres_connections", "app_postgres_acquires_total", "app_permission_cache_lookups_total", "app_tenant_rate_limit_decisions_total", "app_http_request_duration_seconds"} {
			if !strings.Contains(body, name) {
				t.Fatal("missing metric", name)
			}
		}
		for _, private := range []string{tenant, other, uid, ordinary, foreign, "@example.test", pair.AccessToken, "unusable-test-hash"} {
			if strings.Contains(body, private) {
				t.Fatal("metric contains private identity/credential")
			}
		}
		if pool.Stat().AcquireCount() == 0 {
			t.Fatal("pool statistics not observed")
		}
		spans := exporter.GetSpans()
		names := map[string]bool{}
		for _, span := range spans {
			names[span.Name] = true
			for _, a := range span.Attributes {
				v := a.Value.AsString()
				for _, private := range []string{uid, "@example.test", "SELECT", "unusable-test-hash"} {
					if strings.Contains(v, private) && a.Key != "db.operation.name" {
						t.Fatal("unsafe database/service span")
					}
				}
			}
		}
		if !names["postgres.query"] || !names["user.get"] {
			t.Fatal("service/database spans absent")
		}
	})
	t.Run("database_failure_preserves_fail_closed", func(t *testing.T) {
		pool.Close()
		if request("/api/v1/users/"+uid, pair.AccessToken) != 500 {
			t.Fatal("database failure authorized from cache")
		}
		if body := gather(t, r); !strings.Contains(body, "app_postgres_connections") {
			t.Fatal("closed pool scrape failed")
		}
	})
}
