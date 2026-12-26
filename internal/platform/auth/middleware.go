package auth

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/middleware"
	"github.com/uttam/multitenant-user-management/internal/platform/abuse"
)

type platformIdentityKey struct{}

func IdentityFromContext(ctx context.Context) (Identity, bool) {
	id, ok := ctx.Value(platformIdentityKey{}).(Identity)
	return id, ok
}

type IdentityValidator interface {
	ValidateIdentity(context.Context, Identity) error
}

func Authenticate(tokens *Tokens, validator IdentityValidator) gin.HandlerFunc {
	return func(c *gin.Context) {
		values := c.Request.Header.Values("Authorization")
		if len(values) != 1 {
			HTTPError(c, ErrUnauthorized)
			return
		}
		parts := strings.Fields(values[0])
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			HTTPError(c, ErrUnauthorized)
			return
		}
		id, err := tokens.Validate(parts[1])
		if err == nil {
			err = validator.ValidateIdentity(c.Request.Context(), id)
		}
		if err != nil {
			HTTPError(c, err)
			return
		}
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), platformIdentityKey{}, id))
		c.Next()
	}
}
func HTTPError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, ErrInvalid), errors.Is(err, access.ErrInvalid):
		middleware.Error(c, 400, "invalid_request", "Invalid request")
	case errors.Is(err, ErrUnauthorized):
		c.Header("WWW-Authenticate", "Bearer")
		middleware.Error(c, 401, "unauthorized", "Invalid or missing authentication")
	case errors.Is(err, ErrForbidden):
		middleware.Error(c, 403, "forbidden", "Access forbidden")
	case errors.Is(err, abuse.ErrLimited):
		c.Header("Retry-After", "60")
		middleware.Error(c, 429, "rate_limited", "Too many authentication attempts")
	case errors.Is(err, ErrNotFound), errors.Is(err, access.ErrNotFound):
		middleware.Error(c, 404, "not_found", "Resource not found")
	case errors.Is(err, ErrConflict), errors.Is(err, access.ErrConflict):
		middleware.Error(c, 409, "conflict", "Resource conflict or stale version")
	case errors.Is(err, abuse.ErrUnavailable), errors.Is(err, ErrUnavailable):
		middleware.Error(c, 503, "service_unavailable", "Authentication protection unavailable")
	default:
		middleware.Error(c, 500, "internal_error", "An internal error occurred")
	}
}

// ControlledExposure ignores forwarded headers. Only loopback/private prefixes
// wholly inside their private address ranges are accepted for development/tests.
func ControlledExposure(environment string, cidrs []string) (gin.HandlerFunc, error) {
	if environment != "development" && environment != "test" {
		return nil, ErrForbidden
	}
	if len(cidrs) == 0 {
		cidrs = []string{"127.0.0.0/8", "::1/128"}
	}
	var allowed []netip.Prefix
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, ErrInvalid
		}
		p = p.Masked()
		a := p.Addr()
		valid := a.IsLoopback() && ((a.Is4() && p.Bits() >= 8) || p.Bits() == 128)
		if a.Is4() {
			for _, base := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"} {
				b := netip.MustParsePrefix(base)
				valid = valid || (b.Contains(a) && p.Bits() >= b.Bits())
			}
		} else {
			valid = valid || (a.IsPrivate() && p.Bits() >= 7)
		}
		if !valid {
			return nil, ErrInvalid
		}
		allowed = append(allowed, p)
	}
	return func(c *gin.Context) {
		ip, err := SourceIP(c.Request.RemoteAddr)
		if err != nil {
			HTTPError(c, ErrForbidden)
			return
		}
		a, _ := netip.ParseAddr(ip)
		for _, p := range allowed {
			if p.Contains(a) {
				c.Next()
				return
			}
		}
		HTTPError(c, ErrForbidden)
	}, nil
}
func SourceIP(remote string) (string, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return "", ErrInvalid
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", ErrInvalid
	}
	return a.Unmap().String(), nil
}
