package provisioning

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/uttam/multitenant-user-management/internal/access"
	platformauth "github.com/uttam/multitenant-user-management/internal/platform/auth"
	"github.com/uttam/multitenant-user-management/internal/tenantpermissions"
)

func TestProvisioningValidationAndFingerprint(t *testing.T) {
	name, code, err := NormalizeCreate(" Team ", " team-code ")
	if err != nil || name != "Team" || code != "team-code" {
		t.Fatal("legacy normalization changed")
	}
	for _, v := range []struct{ name, code string }{{"", "a"}, {"Team", "UPPER"}, {"Team", "bad code"}, {"\x00", "a"}, {strings.Repeat("x", 201), "a"}, {"Team", strings.Repeat("x", 51)}} {
		if _, _, err := NormalizeCreate(v.name, v.code); !errors.Is(err, access.ErrInvalid) {
			t.Fatal("invalid tenant accepted")
		}
	}
	req, err := normalizePlatform(PlatformRequest{Name: " Team ", Code: " code ", InitialAdminEmail: " admin@example.test "})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fingerprint(req), fingerprint(PlatformRequest{Name: "Team", Code: "code", InitialAdminEmail: "admin@example.test"})) {
		t.Fatal("canonical payloads differ")
	}
	other := req
	other.Name = "Changed"
	if bytes.Equal(fingerprint(req), fingerprint(other)) {
		t.Fatal("fingerprint ignores payload")
	}
	if len(templateHash()) != 32 || len(tenantpermissions.All()) != 20 {
		t.Fatal("default template changed")
	}
	for _, key := range []string{"short", strings.Repeat("a", 129), "spaces are not allowed", "non-ascii-xxxxxxxx-λ"} {
		if keyPattern.MatchString(key) {
			t.Fatal("invalid idempotency key accepted")
		}
	}
	if _, err := normalizePlatform(PlatformRequest{Name: "Team", Code: "a", InitialAdminEmail: "Person <a@example.test>"}); !errors.Is(err, access.ErrInvalid) {
		t.Fatal("recipient not bare email")
	}
}
func TestPlatformProvisioningCannotBeEnabled(t *testing.T) {
	service := NewService(nil)
	result, err := service.ProvisionPlatform(context.Background(), platformauth.Identity{}, PlatformRequest{}, "")
	if !errors.Is(err, ErrInvitationLifecycleUnavailable) || result.Tenant.ID != "" {
		t.Fatal("incomplete invitation operation became callable")
	}
	if _, err := service.provisionPending(context.Background(), platformauth.Identity{}, PlatformRequest{}, "", nil); !errors.Is(err, ErrInvitationLifecycleUnavailable) {
		t.Fatal("missing invitation boundary accepted")
	}
	if _, err := service.LegacyBootstrap(context.Background(), BootstrapRequest{}); !errors.Is(err, access.ErrInvalid) {
		t.Fatal("unapproved operator accepted")
	}
}

type failedDB struct{}

func (failedDB) Begin(context.Context) (pgx.Tx, error) {
	return nil, errors.New("private connection details")
}
func TestProvisioningBeginFailureDoesNotReturnResult(t *testing.T) {
	v, err := NewService(failedDB{}).LegacyCreate(context.Background(), "Team", "team")
	if !errors.Is(err, ErrPersistence) || v.ID != "" || strings.Contains(err.Error(), "private") {
		t.Fatal("failed begin leaked details or result")
	}
}
