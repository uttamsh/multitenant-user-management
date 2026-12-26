package server

import (
	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/httpapi"
	"github.com/uttam/multitenant-user-management/internal/invitation"
	auditapi "github.com/uttam/multitenant-user-management/internal/platform/audit/readapi"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	platformtenant "github.com/uttam/multitenant-user-management/internal/platform/tenant"
	"time"
)

// PlatformBundle is mounted only after config, schema and explicit development
// recipient-capability prerequisites. It never injects a tenant identity.
type PlatformBundle struct {
	Exposure    gin.HandlerFunc
	Timeout     time.Duration
	Tokens      *platformauth.Tokens
	Validator   platformauth.IdentityValidator
	Auth        *platformauth.Handler
	Tenants     *platformtenant.Handler
	Invitations *invitation.Handler
	Audit       *auditapi.Handler
}

func (b *PlatformBundle) Register(r *gin.Engine) {
	platform := r.Group("/api/platform/v1", b.Exposure, httpapi.Timeout(b.Timeout))
	b.Auth.RegisterRoutes(platform)
	protected := platform.Group("", platformauth.Authenticate(b.Tokens, b.Validator))
	b.Tenants.Register(protected.Group("/tenants"))
	b.Audit.Register(protected)
	onboarding := r.Group("/api/v1/onboarding/invitations", b.Exposure, httpapi.Timeout(b.Timeout))
	onboarding.Use(func(c *gin.Context) {
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("X-Content-Type-Options", "nosniff")
		c.Next()
	})
	b.Invitations.Register(onboarding)
}
