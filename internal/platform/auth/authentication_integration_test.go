package auth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"
	tenantauth "github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/abuse"
	"github.com/uttam/multitenant-user-management/internal/platform/audit"
	auth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
)

func TestPostgresPlatformAuthentication(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	pool := auth.FoundationDatabaseForTest(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal("isolated platform operation failed")
		}
	}
	repo := auth.NewRepository(pool)
	operator := audit.Operator{Reference: "platform-auth-test"}
	owner, err := auth.NewOperatorService(repo).Bootstrap(ctx, auth.BootstrapRequest{Approved: true, Email: "owner@example.test", DisplayName: "Owner", Password: []byte("platform-test-only-password"), Operator: operator})
	must(err)
	codec, err := auth.NewTokens(auth.TokenConfig{Secret: strings.Repeat("p", 48), Issuer: "platform-test", Audience: "platform-control-api", TenantSecret: strings.Repeat("t", 48), TenantIssuer: "tenant-test", AccessTTL: 15 * time.Minute, SessionTTL: 24 * time.Hour})
	must(err)
	service, err := auth.NewService(repo, codec)
	must(err)
	other, err := auth.NewService(auth.NewRepository(pool), codec)
	must(err)
	login := func() *auth.TokenPair {
		t.Helper()
		pair, err := service.Login(ctx, "OWNER@example.test", "platform-test-only-password")
		must(err)
		return &pair
	}
	t.Run("generic invalid credentials", func(t *testing.T) {
		for _, email := range []string{"unknown@example.test", "owner@example.test"} {
			pair, err := service.Login(ctx, email, "incorrect-password")
			if !errors.Is(err, auth.ErrUnauthorized) || pair.AccessToken != "" {
				t.Fatal("invalid credentials accepted or inconsistent")
			}
		}
	})
	first := login()
	id, err := codec.Validate(first.AccessToken)
	must(err)
	must(repo.ValidateIdentity(ctx, id))
	var actor, target, kind string
	must(pool.QueryRow(ctx, `SELECT actor_platform_user_id::text,target_id::text,target_type FROM platform_audit_logs WHERE action='platform.auth.login.success' ORDER BY id DESC LIMIT 1`).Scan(&actor, &target, &kind))
	if actor != owner.ID || target != owner.ID || kind != "platform_user" {
		t.Fatal("successful login actor/target incorrect")
	}
	authz := policy.NewPolicy(pool)
	must(authz.Check(ctx, id, "platform_tenant:create", "platform_audit:read"))

	t.Run("rotation replay commits family revocation across instances", func(t *testing.T) {
		next, err := other.Refresh(ctx, first.RefreshToken)
		must(err)
		nextID, err := codec.Validate(next.AccessToken)
		must(err)
		replay, err := service.Refresh(ctx, first.RefreshToken)
		if !errors.Is(err, auth.ErrUnauthorized) || replay.AccessToken != "" {
			t.Fatal("replay accepted")
		}
		if !errors.Is(repo.ValidateIdentity(ctx, id), auth.ErrUnauthorized) || !errors.Is(auth.NewRepository(pool).ValidateIdentity(ctx, nextID), auth.ErrUnauthorized) {
			t.Fatal("family replay did not invalidate existing JWTs")
		}
		var events int
		must(pool.QueryRow(ctx, `SELECT count(*) FROM platform_audit_logs WHERE action='platform.auth.refresh_replay'`).Scan(&events))
		if events != 1 {
			t.Fatal("replay audit rolled back")
		}
	})
	t.Run("concurrent refresh one response then revoked family", func(t *testing.T) {
		pair := login()
		identity, err := codec.Validate(pair.AccessToken)
		must(err)
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok, denied := 0, 0
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := other.Refresh(ctx, pair.RefreshToken)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					ok++
				} else if errors.Is(err, auth.ErrUnauthorized) {
					denied++
				} else {
					t.Error("unexpected refresh failure")
				}
			}()
		}
		wg.Wait()
		if ok != 1 || denied != 1 || !errors.Is(repo.ValidateIdentity(ctx, identity), auth.ErrUnauthorized) {
			t.Fatal("concurrent refresh replay invariant failed")
		}
	})
	t.Run("logout revokes same access JWT", func(t *testing.T) {
		pair := login()
		identity, err := codec.Validate(pair.AccessToken)
		must(err)
		must(service.Logout(ctx, pair.RefreshToken))
		if !errors.Is(repo.ValidateIdentity(ctx, identity), auth.ErrUnauthorized) {
			t.Fatal("logout retained access")
		}
		if _, err := other.Refresh(ctx, pair.RefreshToken); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatal("logout token reused")
		}
	})

	var staff auth.User
	must(repo.OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
		var hash, corr string
		if err := tx.QueryRow(ctx, `SELECT password_hash,gen_random_uuid()::text FROM platform_users WHERE id=$1`, owner.ID).Scan(&hash, &corr); err != nil {
			return err
		}
		var err error
		staff, err = auth.CreateUserTx(ctx, tx, auth.CreateUser{Email: "staff@example.test", DisplayName: "Staff", PasswordHash: []byte(hash)}, operator, corr)
		if err != nil {
			return err
		}
		return auth.AssignRoleTx(ctx, tx, staff.ID, "auditor", operator, corr)
	}))
	staffPair, err := service.Login(ctx, "staff@example.test", "platform-test-only-password")
	must(err)
	staffID, err := codec.Validate(staffPair.AccessToken)
	must(err)
	modifyRole := func(code string, grant bool) {
		t.Helper()
		must(repo.OperatorTransaction(ctx, operator, func(tx pgx.Tx) error {
			var corr string
			if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&corr); err != nil {
				return err
			}
			if grant {
				return auth.AssignRoleTx(ctx, tx, staff.ID, code, operator, corr)
			}
			return auth.RemoveRoleTx(ctx, tx, staff.ID, code, operator, corr)
		}))
	}
	t.Run("multiple roles immediate grant revocation and callback suppression", func(t *testing.T) {
		if !errors.Is(authz.Check(ctx, staffID, "platform_tenant:create"), auth.ErrForbidden) {
			t.Fatal("ordinary staff granted create")
		}
		must(authz.Check(ctx, staffID, "platform_audit:read"))
		modifyRole("operator", true)
		must(authz.Check(ctx, staffID, "platform_tenant:create", "platform_audit:read"))
		modifyRole("operator", false)
		called := false
		err := authz.WithTransaction(ctx, staffID, []string{"platform_tenant:create"}, func(pgx.Tx) error { called = true; return nil })
		if !errors.Is(err, auth.ErrForbidden) || called {
			t.Fatal("revocation did not suppress write callback")
		}
		sentinel := errors.New("reject write")
		err = authz.WithTransaction(ctx, staffID, []string{"platform_audit:read"}, func(tx pgx.Tx) error {
			_, e := tx.Exec(ctx, `INSERT INTO platform_audit_logs(actor_kind,action,target_type,correlation_id) VALUES('system','test.rollback','test',gen_random_uuid())`)
			if e != nil {
				return e
			}
			return sentinel
		})
		if !errors.Is(err, sentinel) {
			t.Fatal("callback error lost")
		}
		var n int
		must(pool.QueryRow(ctx, `SELECT count(*) FROM platform_audit_logs WHERE action='test.rollback'`).Scan(&n))
		if n != 0 {
			t.Fatal("write callback rollback failed")
		}
	})
	t.Run("staff suspension invalidates existing JWT and refresh", func(t *testing.T) {
		suspended, err := auth.NewOperatorService(repo).SetStatus(ctx, true, staff.ID, "suspended", staff.Version, operator)
		must(err)
		if !errors.Is(repo.ValidateIdentity(ctx, staffID), auth.ErrForbidden) {
			t.Fatal("suspended identity authorized")
		}
		if _, err := service.Refresh(ctx, staffPair.RefreshToken); !errors.Is(err, auth.ErrUnauthorized) {
			t.Fatal("suspended refresh authorized")
		}
		_, err = auth.NewOperatorService(repo).SetStatus(ctx, true, staff.ID, "active", suspended.Version, operator)
		must(err)
		if !errors.Is(repo.ValidateIdentity(ctx, staffID), auth.ErrUnauthorized) {
			t.Fatal("reactivation resurrected access")
		}
	})
	t.Run("audit and deferred commit failures issue no credentials", func(t *testing.T) {
		for _, deferred := range []bool{false, true} {
			var before, after int
			must(pool.QueryRow(ctx, `SELECT count(*) FROM platform_sessions`).Scan(&before))
			ddl := `CREATE FUNCTION reject_platform_session_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test failure'; END $$;`
			if deferred {
				ddl += `CREATE CONSTRAINT TRIGGER reject_platform_session_audit AFTER INSERT ON platform_audit_logs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_platform_session_audit()`
			} else {
				ddl += `CREATE TRIGGER reject_platform_session_audit BEFORE INSERT ON platform_audit_logs FOR EACH ROW EXECUTE FUNCTION reject_platform_session_audit()`
			}
			_, err := pool.Exec(ctx, ddl)
			must(err)
			pair, err := service.Login(ctx, "owner@example.test", "platform-test-only-password")
			if !errors.Is(err, auth.ErrPersistence) || pair.AccessToken != "" || pair.RefreshToken != "" {
				t.Fatal("failed audit/commit returned credentials")
			}
			_, err = pool.Exec(ctx, `DROP TRIGGER reject_platform_session_audit ON platform_audit_logs;DROP FUNCTION reject_platform_session_audit()`)
			must(err)
			must(pool.QueryRow(ctx, `SELECT count(*) FROM platform_sessions`).Scan(&after))
			if before != after {
				t.Fatal("failed login left session")
			}
		}
	})
	t.Run("refresh audit failure rolls rotation back", func(t *testing.T) {
		pair := login()
		_, err := pool.Exec(ctx, `CREATE FUNCTION reject_rotation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='platform.auth.refresh' THEN RAISE EXCEPTION 'test failure'; END IF; RETURN NEW; END $$;CREATE TRIGGER reject_rotation BEFORE INSERT ON platform_audit_logs FOR EACH ROW EXECUTE FUNCTION reject_rotation()`)
		must(err)
		bad, err := service.Refresh(ctx, pair.RefreshToken)
		if !errors.Is(err, auth.ErrPersistence) || bad.AccessToken != "" {
			t.Fatal("failed rotation reported success")
		}
		_, err = pool.Exec(ctx, `DROP TRIGGER reject_rotation ON platform_audit_logs;DROP FUNCTION reject_rotation()`)
		must(err)
		_, err = service.Refresh(ctx, pair.RefreshToken)
		must(err)
	})
	t.Run("private HTTP statuses and real shared limiter", func(t *testing.T) {
		limiter, err := abuse.NewLimiter(pool, strings.Repeat("a", 48))
		must(err)
		handler, err := auth.NewHandler(service, limiter, "test", nil)
		must(err)
		r := gin.New()
		handler.RegisterForDevelopment(r)
		r.GET("/write", auth.Authenticate(codec, repo), policy.Require(authz, "platform_tenant:create"), func(c *gin.Context) { c.Status(204) })
		request := func(method, path, body, bearer string) int {
			req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
			req.RemoteAddr = "127.0.0.1:3456"
			req.Header.Set("Content-Type", "application/json")
			if bearer != "" {
				req.Header.Set("Authorization", "Bearer "+bearer)
			}
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			return w.Code
		}
		pair := login()
		if request("GET", "/write", "", pair.AccessToken) != 204 || request("GET", "/write", "", "") != 401 {
			t.Fatal("HTTP authorization status incorrect")
		}
		freshStaff, err := service.Login(ctx, "staff@example.test", "platform-test-only-password")
		must(err)
		if request("GET", "/write", "", freshStaff.AccessToken) != 403 {
			t.Fatal("ordinary staff HTTP not forbidden")
		}
		if request("POST", "/api/platform/v1/auth/login", `{"email":"owner@example.test","password":"x","tenant_id":"untrusted"}`, "") != 400 {
			t.Fatal("tenant selector accepted")
		}
		// Exercise complete handler serialization, not only service methods.
		postPair := func(path string, body any) auth.TokenPair {
			data, err := json.Marshal(body)
			must(err)
			req := httptest.NewRequest("POST", path, bytes.NewReader(data))
			req.RemoteAddr = "127.0.0.1:3456"
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			if w.Code != 200 {
				t.Fatalf("authentication HTTP status=%d", w.Code)
			}
			var result auth.TokenPair
			if json.Unmarshal(w.Body.Bytes(), &result) != nil || result.AccessToken == "" || result.RefreshToken == "" {
				t.Fatal("invalid authentication response model")
			}
			return result
		}
		httpPair := postPair("/api/platform/v1/auth/login", auth.LoginRequest{Email: "owner@example.test", Password: "platform-test-only-password"})
		if request("GET", "/api/platform/v1/me", "", httpPair.AccessToken) != 200 {
			t.Fatal("live profile HTTP failed")
		}
		httpNext := postPair("/api/platform/v1/auth/refresh", auth.RefreshRequest{RefreshToken: httpPair.RefreshToken})
		body, err := json.Marshal(auth.RefreshRequest{RefreshToken: httpNext.RefreshToken})
		must(err)
		if request("POST", "/api/platform/v1/auth/logout", string(body), "") != 204 || request("GET", "/api/platform/v1/me", "", httpPair.AccessToken) != 401 {
			t.Fatal("HTTP logout did not invalidate profile access")
		}
		// Fixed-window limits legitimately reset at a minute boundary. Retry only
		// when the database reports a boundary crossed during these requests.
		stable := false
		for attempt := 0; attempt < 2; attempt++ {
			var before, after time.Time
			must(pool.QueryRow(ctx, `SELECT date_trunc('minute',clock_timestamp())`).Scan(&before))
			email := "missing@example.test"
			if attempt == 1 {
				email = "missing-retry@example.test"
			}
			statuses := make([]int, 6)
			body := strings.ReplaceAll(`{"email":"missing@example.test","password":"incorrect-password"}`, "missing@example.test", email)
			for i := range statuses {
				statuses[i] = request("POST", "/api/platform/v1/auth/login", body, "")
			}
			limiter2, err := abuse.NewLimiter(pool, strings.Repeat("a", 48))
			must(err)
			sharedErr := limiter2.Consume(ctx, "platform_login", "127.0.0.1", " "+strings.ToUpper(email)+" ")
			must(pool.QueryRow(ctx, `SELECT date_trunc('minute',clock_timestamp())`).Scan(&after))
			if !before.Equal(after) {
				continue
			}
			for i, status := range statuses {
				if (i < 5 && status != 401) || (i == 5 && status != 429) {
					t.Fatalf("HTTP login budget status=%d attempt=%d", status, i)
				}
			}
			if !errors.Is(sharedErr, abuse.ErrLimited) {
				t.Fatal("independent limiter missed normalized account budget")
			}
			stable = true
			break
		}
		if !stable {
			t.Fatal("rate-limit test crossed two database minute boundaries")
		}
		var exposed bool
		must(pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM platform_audit_logs WHERE metadata::text LIKE '%incorrect-password%' OR metadata::text LIKE '%pr1_%')`).Scan(&exposed))
		if exposed {
			t.Fatal("secret persisted in audit")
		}
		tenant, _ := tenantauth.NewTokens(strings.Repeat("t", 48), "tenant-test", time.Minute, time.Hour)
		tp, _, _ := tenant.Issue(tenantauth.Identity{UserID: owner.ID, TenantID: id.SessionID, AuthEpoch: 1})
		if request("GET", "/write", "", tp.AccessToken) != 401 {
			t.Fatal("tenant JWT crossed context")
		}
		if _, err := tenant.Validate(pair.AccessToken); err == nil {
			t.Fatal("platform JWT crossed tenant context")
		}
	})
	t.Run("database failures fail closed", func(t *testing.T) {
		canceled, stop := context.WithCancel(ctx)
		stop()
		if err := authz.Check(canceled, id, "platform_tenant:create"); err == nil {
			t.Fatal("database failure authorized")
		}
		limiter, err := abuse.NewLimiter(pool, strings.Repeat("a", 48))
		must(err)
		if !errors.Is(limiter.Consume(canceled, "platform_login", "127.0.0.1", "owner@example.test"), abuse.ErrUnavailable) {
			t.Fatal("budget database error bypassed")
		}
	})
}
