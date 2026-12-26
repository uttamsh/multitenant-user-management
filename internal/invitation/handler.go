package invitation

import (
	"errors"
	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/httpapi"
	"github.com/uttam/multitenant-user-management/internal/middleware"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
)

type Handler struct {
	service *Service
	limiter platformauth.AttemptLimiter
}

func NewHandler(s *Service, l platformauth.AttemptLimiter) *Handler { return &Handler{s, l} }

// Register mounts only inside the controlled-exposure bundle; no generic signup.
func (h *Handler) Register(g *gin.RouterGroup) {
	g.Use(h.budget)
	g.POST("/inspect", h.inspect)
	g.POST("/verification-requests", h.verification)
	g.POST("/accept-existing", h.existing)
	g.POST("/accept-new", h.newUser)
}
func capabilityError(c *gin.Context, err error) {
	if errors.Is(err, platformauth.ErrUnauthorized) {
		middleware.Error(c, 401, "unauthorized", "Invalid invitation credentials")
		return
	}
	platformauth.HTTPError(c, err)
}
func (h *Handler) budget(c *gin.Context) {
	if !h.service.Ready() || h.limiter == nil {
		capabilityError(c, ErrUnavailable)
		return
	}
	if !httpapi.QueryFields(c) {
		return
	}
	ip, err := platformauth.SourceIP(c.Request.RemoteAddr)
	if err == nil {
		err = h.limiter.Consume(c.Request.Context(), "invitation_proof", ip, "")
	}
	if err != nil {
		capabilityError(c, err)
		return
	}
	c.Next()
}

// @Summary Inspect an initial administrator invitation
// @Description Opt-in controlled development only. Invitation is sent only in the JSON body; no account-existence disclosure, JWT issuance or tenant selector. Development file delivery is not verified mailbox ownership.
// @ID inspectInvitation
// @Tags Onboarding
// @Accept json
// @Produce json
// @Param request body invitation.TokenRequest true "Invitation capability"
// @Success 200 {object} invitation.InspectResult
// @Failure 400,401,403,429,500,503 {object} httpapi.ErrorResponse
// @Router /api/v1/onboarding/invitations/inspect [post]
func (h *Handler) inspect(c *gin.Context) {
	var req TokenRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	if req.InvitationToken == "" {
		capabilityError(c, platformauth.ErrInvalid)
		return
	}
	out, err := h.service.Inspect(c.Request.Context(), req.InvitationToken)
	if err != nil {
		capabilityError(c, err)
		return
	}
	c.JSON(200, out)
}

// @Summary Request an invitation-bound recipient challenge
// @Description Post-commit delivery to the immutable recipient. Always generic accepted response; not proof of delivery or account existence. Controlled development proof adapter only; production remains disabled.
// @ID requestInvitationVerification
// @Tags Onboarding
// @Accept json
// @Produce json
// @Param request body invitation.TokenRequest true "Invitation capability; no destination override"
// @Success 202 {object} invitation.Accepted
// @Failure 400,401,403,429,500,503 {object} httpapi.ErrorResponse
// @Router /api/v1/onboarding/invitations/verification-requests [post]
func (h *Handler) verification(c *gin.Context) {
	var req TokenRequest
	if !httpapi.Decode(c, &req) {
		return
	}
	if req.InvitationToken == "" {
		capabilityError(c, platformauth.ErrInvalid)
		return
	}
	if err := h.service.RequestVerification(c.Request.Context(), req.InvitationToken); err != nil {
		capabilityError(c, err)
		return
	}
	c.JSON(202, Accepted{Status: "accepted"})
}

// @Summary Accept with an existing global account
// @Description Requires independent invitation and recipient challenge plus the existing password. Does not require target membership and never overwrites credentials/profile. Single-use, expiry, template and historical membership checks are transactional. No JWT returned; login normally afterward. Development proofs do not assert production mailbox ownership.
// @ID acceptExistingInvitation
// @Tags Onboarding
// @Accept json
// @Param request body invitation.AcceptExisting true "Capabilities and current password; no email/user/tenant selector"
// @Success 204 "No Content"
// @Failure 400,401,403,409,429,500,503 {object} httpapi.ErrorResponse
// @Router /api/v1/onboarding/invitations/accept-existing [post]
func (h *Handler) existing(c *gin.Context) {
	var req AcceptExisting
	if !httpapi.Decode(c, &req) {
		return
	}
	if req.InvitationToken == "" || req.VerificationToken == "" || req.Password == "" {
		capabilityError(c, platformauth.ErrInvalid)
		return
	}
	err := h.service.AcceptExisting(c.Request.Context(), req)
	req.Password = ""
	if err != nil {
		capabilityError(c, err)
		return
	}
	c.Status(204)
}

// @Summary Register only through an invitation and recipient challenge
// @Description Not public registration. Creates an absent global identity, active membership and fixed admin assignment atomically with proof consumption, activation and audits. Existing/deleted email collisions return conflict only after valid proof. Password is 12-72 bytes. No JWT returned.
// @ID acceptNewInvitation
// @Tags Onboarding
// @Accept json
// @Param request body invitation.AcceptNew true "Capabilities and new profile; no recipient override"
// @Success 204 "No Content"
// @Failure 400,401,403,409,429,500,503 {object} httpapi.ErrorResponse
// @Router /api/v1/onboarding/invitations/accept-new [post]
func (h *Handler) newUser(c *gin.Context) {
	var req AcceptNew
	if !httpapi.Decode(c, &req) {
		return
	}
	if req.InvitationToken == "" || req.VerificationToken == "" || req.Password == "" || req.FullName == "" {
		capabilityError(c, platformauth.ErrInvalid)
		return
	}
	err := h.service.AcceptNew(c.Request.Context(), req)
	req.Password = ""
	if err != nil {
		capabilityError(c, err)
		return
	}
	c.Status(204)
}
