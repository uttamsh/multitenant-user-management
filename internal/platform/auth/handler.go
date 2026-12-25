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

// RegisterForDevelopment is intentionally NOT the server.Registrar interface.
// cmd/api does not call it: publication waits for the complete platform bundle.
func (h *Handler) RegisterForDevelopment(r *gin.Engine) {
	g := r.Group("/api/platform/v1", h.exposure, httpapi.Timeout(5*time.Second))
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
func (h *Handler) login(c *gin.Context) {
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
func (h *Handler) refresh(c *gin.Context) { h.session(c, false) }
func (h *Handler) logout(c *gin.Context)  { h.session(c, true) }
func (h *Handler) session(c *gin.Context, logout bool) {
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
func (h *Handler) me(c *gin.Context) {
	id, _ := IdentityFromContext(c.Request.Context())
	result, err := h.service.Me(c.Request.Context(), id)
	if err != nil {
		HTTPError(c, err)
		return
	}
	c.JSON(200, result)
}
