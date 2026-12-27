package ratelimit

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/auth"
	"github.com/uttam/multitenant-user-management/internal/httpapi"
	"github.com/uttam/multitenant-user-management/internal/middleware"
)

type admittedKey struct{}
type Middleware struct {
	service                 *Service
	logger                  *slog.Logger
	lastThrottle, lastError atomic.Int64
}

func NewMiddleware(service *Service, logger *slog.Logger) (*Middleware, error) {
	if service == nil || logger == nil {
		return nil, ErrInvalid
	}
	return &Middleware{service: service, logger: logger}, nil
}
func sampled(last *atomic.Int64) bool {
	now := time.Now().UnixNano()
	previous := last.Load()
	return (previous == 0 || now-previous >= int64(time.Minute)) && last.CompareAndSwap(previous, now)
}

// Enforce is invoked after tenant JWT + required RBAC checks, never globally by
// URL matching. It reads tenant identity solely from the private auth context.
func (m *Middleware) Enforce(c *gin.Context) bool {
	if done, _ := c.Request.Context().Value(admittedKey{}).(bool); done {
		return true
	}
	id, ok := auth.IdentityFromContext(c.Request.Context())
	if !ok {
		httpapi.Error(c, auth.ErrUnauthorized)
		return false
	}
	decision, err := m.service.Admit(c.Request.Context(), id)
	if err != nil {
		if errors.Is(err, auth.ErrUnauthorized) || errors.Is(err, auth.ErrForbidden) {
			httpapi.Error(c, err)
			return false
		}
		m.service.metrics.unavailable.Add(1)
		if sampled(&m.lastError) {
			m.logger.Warn("tenant rate enforcement unavailable", "component", "tenant_rate_limit")
		}
		middleware.Error(c, 503, "rate_limit_unavailable", "Request admission temporarily unavailable")
		return false
	}
	if !decision.Allowed {
		seconds := int64(decision.RetryAfter / time.Second)
		if decision.RetryAfter%time.Second > 0 {
			seconds++
		}
		if seconds < 1 {
			seconds = 1
		}
		c.Header("Retry-After", strconv.FormatInt(seconds, 10))
		if sampled(&m.lastThrottle) {
			m.logger.Warn("tenant request rate exceeded", "tenant_id", id.TenantID, "method", c.Request.Method, "route", c.FullPath(), "retry_after_seconds", seconds)
		}
		middleware.Error(c, 429, "rate_limited", "Tenant request rate limit exceeded")
		return false
	}
	c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), admittedKey{}, true))
	return true
}

// Register installs a context hook before application routes are registered.
// Auth/probes/platform routes never call the tenant RBAC Require boundary.
func (m *Middleware) Register(r *gin.Engine) { r.Use(httpapi.WithTenantRequestGate(m)) }
