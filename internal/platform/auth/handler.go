package auth

import (
	"context"
	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/httpapi"
	"time"
)

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}
type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}
type AttemptLimiter interface {
	Consume(context.Context, string, string, string) error
}
type Handler struct {
	service  *Service
	limiter  AttemptLimiter
	exposure gin.HandlerFunc
}

func NewHandler(service *Service, limiter AttemptLimiter, environment string, cidrs []string) (*Handler, error) {
	if service == nil || limiter == nil {
		return nil, ErrInvalid
	}
	guard, err := ControlledExposure(environment, cidrs)
	if err != nil {
		return nil, err
	}
	return &Handler{service, limiter, guard}, nil
}

// RegisterForDevelopment preserves the isolated development/test composition.
// The API uses RegisterRoutes only inside the complete opt-in guarded bundle.
func (h *Handler) RegisterForDevelopment(r *gin.Engine) {
	g := r.Group("/api/platform/v1", h.exposure, httpapi.Timeout(5*time.Second))
	h.RegisterRoutes(g)
}

// RegisterRoutes requires a caller-owned group with controlled exposure/timeout.
func (h *Handler) RegisterRoutes(g *gin.RouterGroup) {
	g.POST("/auth/login", h.login)
	g.POST("/auth/refresh", h.refresh)
	g.POST("/auth/logout", h.logout)
	g.GET("/me", Authenticate(h.service.tokens, h.service.repository), h.me)
}
func (h *Handler) budget(c *gin.Context, operation, email string) bool {
	ip, err := SourceIP(c.Request.RemoteAddr)
	if err == nil {
		err = h.limiter.Consume(c.Request.Context(), operation, ip, email)
	}
	if err != nil {
		HTTPError(c, err)
		return false
	}
	return true
}

// @Summary Authenticate a platform administrator
// @Description Opt-in controlled development only; independent platform identities/keys/issuer/audience and live session authority. No tenant token or tenant selector. Shared DB attempt budgets fail closed; unknown accounts and incorrect credentials share 401. No public staff registration. Tokens are sensitive/no-store.
// @ID platformLogin
// @Tags Platform authentication
// @Accept json
// @Produce json
// @Param request body auth.LoginRequest true "Platform email and password, no tenant code"
// @Success 200 {object} auth.TokenPair
// @Failure 400,401,403,429,500,503 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/auth/login [post]
func (h *Handler) login(c *gin.Context) {
	if !httpapi.QueryFields(c) {
		return
	}
	var req LoginRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	if !h.budget(c, "platform_login", req.Email) {
		return
	}
	pair, err := h.service.Login(c.Request.Context(), req.Email, req.Password)
	req.Password = ""
	if err != nil {
		HTTPError(c, err)
		return
	}
	c.JSON(200, pair)
}

// @Summary Rotate a platform refresh token
// @Description Independent platform refresh capability. Single-use rotation preserves the 24-hour absolute session lifetime; consumed-token replay revokes the whole family and its access JWTs. No tenant refresh token accepted.
// @ID platformRefresh
// @Tags Platform authentication
// @Accept json
// @Produce json
// @Param request body auth.RefreshRequest true "Platform refresh token"
// @Success 200 {object} auth.TokenPair
// @Failure 400,401,403,429,500,503 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/auth/refresh [post]
func (h *Handler) refresh(c *gin.Context) { h.session(c, false) }

// @Summary Revoke a platform session family
// @Description Valid platform refresh capability required. Revokes this session family, immediately invalidating its access JWTs. Does not revoke unrelated tenant sessions.
// @ID platformLogout
// @Tags Platform authentication
// @Accept json
// @Param request body auth.RefreshRequest true "Platform refresh token"
// @Success 204 "No Content"
// @Failure 400,401,403,429,500,503 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/auth/logout [post]
func (h *Handler) logout(c *gin.Context) { h.session(c, true) }
func (h *Handler) session(c *gin.Context, logout bool) {
	if !httpapi.QueryFields(c) {
		return
	}
	var req RefreshRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	if req.RefreshToken == "" {
		HTTPError(c, ErrInvalid)
		return
	}
	if !h.budget(c, "platform_refresh", "") {
		return
	}
	if logout {
		if err := h.service.Logout(c.Request.Context(), req.RefreshToken); err != nil {
			HTTPError(c, err)
			return
		}
		c.Status(204)
		return
	}
	pair, err := h.service.Refresh(c.Request.Context(), req.RefreshToken)
	if err != nil {
		HTTPError(c, err)
		return
	}
	c.JSON(200, pair)
}

// @Summary Get current platform profile and effective permissions
// @Description Independent platform JWT and live active identity/session/epoch required. Does not grant tenant membership or return tenant business data.
// @ID platformMe
// @Tags Platform authentication
// @Produce json
// @Security PlatformBearer
// @Success 200 {object} auth.MeResponse
// @Failure 400,401,403,500 {object} httpapi.ErrorResponse
// @Router /api/platform/v1/me [get]
func (h *Handler) me(c *gin.Context) {
	if !httpapi.QueryFields(c) {
		return
	}
	id, _ := IdentityFromContext(c.Request.Context())
	result, err := h.service.Me(c.Request.Context(), id)
	if err != nil {
		HTTPError(c, err)
		return
	}
	c.JSON(200, result)
}
