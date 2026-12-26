package platformtenant

import (
	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/httpapi"
	"github.com/uttam/multitenant-user-management/internal/invitation"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/platform/policy"
)

type Handler struct {
	service     *Service
	invitations *invitation.Service
	policy      *policy.Policy
}

func NewHandler(s *Service, i *invitation.Service, p *policy.Policy) *Handler {
	return &Handler{s, i, p}
}
func (h *Handler) Register(g *gin.RouterGroup) {
	g.POST("", policy.Require(h.policy, "platform_tenant:create", "platform_invitation:create"), h.create)
	g.GET("", policy.Require(h.policy, "platform_tenant:read"), h.list)
	g.GET("/:tenant_id", policy.Require(h.policy, "platform_tenant:read"), h.get)
	g.PATCH("/:tenant_id", policy.Require(h.policy, "platform_tenant:update"), h.update)
	g.POST("/:tenant_id/suspend", policy.Require(h.policy, "platform_tenant:suspend"), h.suspend)
	g.POST("/:tenant_id/reactivate", policy.Require(h.policy, "platform_tenant:reactivate"), h.reactivate)
	g.GET("/:tenant_id/invitations", policy.Require(h.policy, "platform_tenant:read"), h.listInvitations)
	g.POST("/:tenant_id/invitations/:invitation_id/reissue", policy.Require(h.policy, "platform_invitation:create"), h.reissue)
	g.DELETE("/:tenant_id/invitations/:invitation_id", policy.Require(h.policy, "platform_invitation:revoke"), h.revoke)
}
func actor(c *gin.Context) platformauth.Identity {
	id, _ := platformauth.IdentityFromContext(c.Request.Context())
	return id
}
func reply(c *gin.Context, v any, err error, status int) {
	if err != nil {
		platformauth.HTTPError(c, err)
		return
	}
	if status == 204 {
		c.Status(204)
		return
	}
	c.JSON(status, v)
}
func key(c *gin.Context) (string, bool) {
	values := c.Request.Header.Values("Idempotency-Key")
	if len(values) != 1 {
		platformauth.HTTPError(c, access.ErrInvalid)
		return "", false
	}
	return values[0], true
}

// @Summary Provision a tenant with a pending administrator invitation
// @Description Opt-in controlled development bundle. Requires both platform_tenant:create and platform_invitation:create. Atomic tenant/role/grants/invitation/audit/idempotency preparation, no automatic staff membership. Tenant remains suspended until invitation acceptance. Post-commit delivery failure leaves 201 and requires explicit reissue; replay never resends. Response is stable pending preparation metadata, not completed onboarding.
// @ID platformProvisionTenant
// @Tags Platform tenants
// @Accept json
// @Produce json
// @Security PlatformBearer
// @x-required-permissions ["platform_tenant:create","platform_invitation:create"]
// @Param Idempotency-Key header string true "16-128 printable ASCII bytes; actor/operation scoped for 24 hours"
// @Param request body platformtenant.CreateRequest true "Name/code and fixed recipient; no password or grant selectors"
// @Success 201 {object} platformtenant.ProvisionResult
// @Failure 400,401,403,409,500,503 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants [post]
func (h *Handler) create(c *gin.Context) {
	if !httpapi.QueryFields(c) {
		return
	}
	var req CreateRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	k, ok := key(c)
	if !ok {
		return
	}
	v, err := h.service.Create(c.Request.Context(), actor(c), req, k)
	if err == nil {
		c.Header("Location", "/api/platform/v1/tenants/"+v.Tenant.ID)
	}
	reply(c, v, err, 201)
}

// @Summary List platform tenant metadata
// @Description Requires platform_tenant:read. Does not return tenant business data or grant staff membership. Stable newest-first ordering; filters are literal substrings.
// @ID platformListTenants
// @Tags Platform tenants
// @Produce json
// @Security PlatformBearer
// @x-required-permission "platform_tenant:read"
// @Param page query integer false "Page, 1-1000000" default(1)
// @Param page_size query integer false "Page size, 1-100" default(20)
// @Param status query string false "Tenant status" Enums(active,suspended)
// @Param code query string false "Exact tenant code"
// @Param q query string false "Literal name/code substring, max 200 characters"
// @Success 200 {object} platformtenant.Page
// @Failure 400,401,403,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants [get]
func (h *Handler) list(c *gin.Context) {
	if !httpapi.QueryFields(c, "page", "page_size", "status", "code", "q") {
		return
	}
	p, n, err := httpapi.Pagination(c)
	if err != nil {
		platformauth.HTTPError(c, err)
		return
	}
	v, err := h.service.List(c.Request.Context(), actor(c), ListQuery{Page: p, PageSize: n, Status: c.Query("status"), Code: c.Query("code"), Search: c.Query("q")})
	reply(c, v, err, 200)
}

// @Summary Get platform tenant metadata
// @Description Requires platform_tenant:read; platform target ID never becomes a tenant authorization context.
// @ID platformGetTenant
// @Tags Platform tenants
// @Produce json
// @Security PlatformBearer
// @x-required-permission "platform_tenant:read"
// @Param tenant_id path string true "Tenant UUID"
// @Success 200 {object} platformtenant.Metadata
// @Failure 400,401,403,404,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants/{tenant_id} [get]
func (h *Handler) get(c *gin.Context) {
	if !httpapi.QueryFields(c) {
		return
	}
	v, err := h.service.Get(c.Request.Context(), actor(c), c.Param("tenant_id"))
	reply(c, v, err, 200)
}

// @Summary Update platform tenant name
// @Description Requires platform_tenant:update. expected_updated_at must exactly equal the latest top-level GET timestamp, preserving microseconds. Tenant code is immutable. Stale versions return 409.
// @ID platformUpdateTenant
// @Tags Platform tenants
// @Accept json
// @Produce json
// @Security PlatformBearer
// @x-required-permission "platform_tenant:update"
// @Param tenant_id path string true "Tenant UUID"
// @Param request body platformtenant.UpdateRequest true "Name and exact latest timestamp"
// @Success 200 {object} platformtenant.Metadata
// @Failure 400,401,403,404,409,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants/{tenant_id} [patch]
func (h *Handler) update(c *gin.Context) {
	if !httpapi.QueryFields(c) {
		return
	}
	var req UpdateRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	v, err := h.service.Update(c.Request.Context(), actor(c), c.Param("tenant_id"), req)
	reply(c, v, err, 200)
}

// @Summary Suspend a tenant and invalidate its sessions
// @Description Requires platform_tenant:suspend. Exact latest GET expected_updated_at required, preserving microseconds. Epoch advance, refresh revocation, pending invitation/proof revocation, onboarding block and audits share one transaction. Applies the onboarding block even if already suspended. In-flight authorized work may finish.
// @ID platformSuspendTenant
// @Tags Platform tenants
// @Accept json
// @Produce json
// @Security PlatformBearer
// @x-required-permission "platform_tenant:suspend"
// @Param tenant_id path string true "Tenant UUID"
// @Param request body platformtenant.LifecycleRequest true "Exact version and bounded reason"
// @Success 200 {object} platformtenant.Metadata
// @Failure 400,401,403,404,409,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants/{tenant_id}/suspend [post]
func (h *Handler) suspend(c *gin.Context) { h.lifecycle(c, "suspended") }

// @Summary Reactivate a completed or legacy tenant
// @Description Requires platform_tenant:reactivate. Exact latest expected_updated_at required. Preserves authentication epoch; old access/refresh credentials never revive. Incomplete/cancelled onboarding conflicts; does not clear an administrative onboarding block.
// @ID platformReactivateTenant
// @Tags Platform tenants
// @Accept json
// @Produce json
// @Security PlatformBearer
// @x-required-permission "platform_tenant:reactivate"
// @Param tenant_id path string true "Tenant UUID"
// @Param request body platformtenant.LifecycleRequest true "Exact latest timestamp and reason"
// @Success 200 {object} platformtenant.Metadata
// @Failure 400,401,403,404,409,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants/{tenant_id}/reactivate [post]
func (h *Handler) reactivate(c *gin.Context) { h.lifecycle(c, "active") }
func (h *Handler) lifecycle(c *gin.Context, status string) {
	if !httpapi.QueryFields(c) {
		return
	}
	var req LifecycleRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	v, err := h.service.Lifecycle(c.Request.Context(), actor(c), c.Param("tenant_id"), status, req)
	reply(c, v, err, 200)
}

// @Summary List tenant invitation metadata
// @Description Requires platform_tenant:read. Recipient is masked; no tokens/hashes/provider payloads. A legacy tenant returns an empty list. Delivery pending for more than ten minutes is displayed as manual_required; explicit reissue is needed, not idempotency replay.
// @ID platformListInvitations
// @Tags Platform invitations
// @Produce json
// @Security PlatformBearer
// @x-required-permission "platform_tenant:read"
// @Param tenant_id path string true "Tenant UUID"
// @Param page query integer false "Page" default(1)
// @Param page_size query integer false "Page size, max 100" default(20)
// @Param status query string false "Invitation status" Enums(pending,expired,revoked,accepted)
// @Success 200 {object} invitation.Page
// @Failure 400,401,403,404,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants/{tenant_id}/invitations [get]
func (h *Handler) listInvitations(c *gin.Context) {
	if !httpapi.QueryFields(c, "page", "page_size", "status") {
		return
	}
	p, n, err := httpapi.Pagination(c)
	if err != nil {
		platformauth.HTTPError(c, err)
		return
	}
	v, err := h.invitations.List(c.Request.Context(), actor(c), c.Param("tenant_id"), p, n, c.Query("status"))
	reply(c, v, err, 200)
}

// @Summary Reissue an initial administrator invitation
// @Description Requires platform_invitation:create. Exact expected_version from latest invitation list; accepted, superseded or blocked onboarding conflicts. Atomically revokes old generation/challenges and creates a new capability. Same idempotency key/payload replays pending metadata without resending; changed payload returns 409. No recipient/role override.
// @ID platformReissueInvitation
// @Tags Platform invitations
// @Accept json
// @Produce json
// @Security PlatformBearer
// @x-required-permission "platform_invitation:create"
// @Param tenant_id path string true "Tenant UUID"
// @Param invitation_id path string true "Invitation UUID, scoped to target tenant"
// @Param Idempotency-Key header string true "16-128 printable ASCII bytes; 24-hour actor/operation scope"
// @Param request body invitation.ReissueRequest true "Latest expected_version"
// @Success 201 {object} invitation.Metadata
// @Failure 400,401,403,404,409,500,503 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants/{tenant_id}/invitations/{invitation_id}/reissue [post]
func (h *Handler) reissue(c *gin.Context) {
	if !httpapi.QueryFields(c) {
		return
	}
	var req invitation.ReissueRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	k, ok := key(c)
	if !ok {
		return
	}
	v, err := h.invitations.Reissue(c.Request.Context(), actor(c), c.Param("tenant_id"), c.Param("invitation_id"), k, req)
	reply(c, v, err, 201)
}

// @Summary Revoke an unused invitation
// @Description Requires platform_invitation:revoke. Revoke and challenge invalidation/audit are atomic. Exact latest expected_version required. Accepted/revoked/stale versions return 409; cross-tenant invitation IDs return 404. Does not physically delete records.
// @ID platformRevokeInvitation
// @Tags Platform invitations
// @Accept json
// @Security PlatformBearer
// @x-required-permission "platform_invitation:revoke"
// @Param tenant_id path string true "Tenant UUID"
// @Param invitation_id path string true "Invitation UUID"
// @Param request body invitation.RevokeRequest true "Latest version and administrative/security reason"
// @Success 204 "No Content"
// @Failure 400,401,403,404,409,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/tenants/{tenant_id}/invitations/{invitation_id} [delete]
func (h *Handler) revoke(c *gin.Context) {
	if !httpapi.QueryFields(c) {
		return
	}
	var req invitation.RevokeRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	err := h.invitations.Revoke(c.Request.Context(), actor(c), c.Param("tenant_id"), c.Param("invitation_id"), req)
	reply(c, nil, err, 204)
}
