package provisioning

import (
	"crypto/sha256"
	"encoding/json"
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/uttam/multitenant-user-management/internal/access"
	"github.com/uttam/multitenant-user-management/internal/tenantpermissions"
)

var codePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,49}$`)
var keyPattern = regexp.MustCompile(`^[\x21-\x7e]{16,128}$`)

func ValidName(name string) bool {
	return name != "" && !strings.ContainsRune(name, 0) && utf8.ValidString(name) && utf8.RuneCountInString(name) <= 200
}

// NormalizeCreate preserves the existing CLI's trim-only, lowercase-code policy:
// uppercase codes are rejected, not silently rewritten.
func NormalizeCreate(name, code string) (string, string, error) {
	name = strings.TrimSpace(name)
	code = strings.TrimSpace(code)
	if !ValidName(name) || !codePattern.MatchString(code) {
		return "", "", access.ErrInvalid
	}
	return name, code, nil
}
func normalizePlatform(req PlatformRequest) (PlatformRequest, error) {
	name, code, err := NormalizeCreate(req.Name, req.Code)
	if err != nil {
		return PlatformRequest{}, err
	}
	req.Name, req.Code = name, code
	req.InitialAdminEmail = strings.TrimSpace(req.InitialAdminEmail)
	a, err := mail.ParseAddress(req.InitialAdminEmail)
	if err != nil || a.Address != req.InitialAdminEmail || !utf8.ValidString(req.InitialAdminEmail) || len(req.InitialAdminEmail) > 255 || strings.ContainsRune(req.InitialAdminEmail, 0) {
		return PlatformRequest{}, access.ErrInvalid
	}
	return req, nil
}

const templateVersion = 1

func templateHash() []byte {
	var keys []string
	for _, p := range tenantpermissions.All() {
		keys = append(keys, p.Resource+":"+p.Action)
	}
	sort.Strings(keys)
	data, _ := json.Marshal(struct {
		Version     int
		Permissions []string
	}{templateVersion, keys})
	h := sha256.Sum256(data)
	return h[:]
}
func fingerprint(req PlatformRequest) []byte {
	data, _ := json.Marshal(struct {
		Operation, Method, Path string
		Request                 PlatformRequest
		Template                []byte
	}{"provision", "POST", "/api/platform/v1/tenants", req, templateHash()})
	h := sha256.Sum256(data)
	return h[:]
}

// TemplateHash identifies the immutable initial administrator grant template.
func TemplateHash() []byte { return templateHash() }
