package auditapi

import (
	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/httpapi"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
	"time"
)

type Handler struct {
	service *Service
	policy  *policy.Policy
}

func NewHandler(s *Service, p *policy.Policy) *Handler { return &Handler{s, p} }
func (h *Handler) Register(g *gin.RouterGroup) {
	g.GET("/audit-logs", policy.Require(h.policy, "platform_audit:read"), h.list)
}

// @Summary Retrieve platform audit events
// @Description Requires platform_audit:read. Control-plane audit only, no tenant business audit access. IDs are decimal strings; metadata is allowlisted. UTC from-inclusive/to-exclusive range, maximum 31 days, default latest seven days. Stable newest-first pages; no mutation/deletion/export operation.
// @ID platformListAuditEvents
// @Tags Platform audit
// @Produce json
// @Security PlatformBearer
// @x-required-permission "platform_audit:read"
// @Param page query integer false "Page, 1-1000000" default(1)
// @Param page_size query integer false "Page size, 1-100" default(20)
// @Param tenant_id query string false "Target tenant UUID filter, never tenant authorization context"
// @Param actor_platform_user_id query string false "Authenticated platform actor UUID filter"
// @Param action query string false "Exact supported platform audit action"
// @Param from query string false "Inclusive RFC3339 timestamp"
// @Param to query string false "Exclusive RFC3339 timestamp"
// @Success 200 {object} auditapi.Page
// @Failure 400,401,403,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/audit-logs [get]
func (h *Handler) list(c *gin.Context) {
	if !httpapi.QueryFields(c, "page", "page_size", "tenant_id", "actor_platform_user_id", "action", "from", "to") {
		return
	}
	page, size, err := httpapi.Pagination(c)
	if err != nil {
		platformauth.HTTPError(c, err)
		return
	}
	q := Query{Page: page, PageSize: size, TenantID: c.Query("tenant_id"), ActorID: c.Query("actor_platform_user_id"), Action: c.Query("action")}
	if raw, ok := c.GetQuery("from"); ok {
		q.From, err = time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			platformauth.HTTPError(c, access.ErrInvalid)
			return
		}
	}
	if raw, ok := c.GetQuery("to"); ok {
		q.To, err = time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			platformauth.HTTPError(c, access.ErrInvalid)
			return
		}
	}
	id, _ := platformauth.IdentityFromContext(c.Request.Context())
	out, err := h.service.List(c.Request.Context(), id, q)
	if err != nil {
		platformauth.HTTPError(c, err)
		return
	}
	c.JSON(200, out)
}
