// Package access defines the platform catalog, separate from tenant RBAC.
// HTTP checks use these explicit grants, never a role-name or owner bypass.
package access

type Permission struct {
	Resource string
	Action   string
}

func (p Permission) Key() string { return p.Resource + ":" + p.Action }

func Catalog() []Permission {
	return []Permission{
		{"platform_tenant", "create"}, {"platform_tenant", "read"},
		{"platform_tenant", "update"}, {"platform_tenant", "suspend"},
		{"platform_tenant", "reactivate"}, {"platform_invitation", "create"},
		{"platform_invitation", "revoke"}, {"platform_audit", "read"},
	}
}

func Supported(p Permission) bool {
	for _, known := range Catalog() {
		if p == known {
			return true
		}
	}
	return false
}

// Template returns a fresh list of explicit grants, never an owner bypass.
func Template(code string) []Permission {
	var result []Permission
	for _, p := range Catalog() {
		if code == "owner" || (code == "operator" && p.Resource != "platform_audit") ||
			(code == "auditor" && p.Action == "read" && (p.Resource == "platform_tenant" || p.Resource == "platform_audit")) {
			result = append(result, p)
		}
	}
	return result
}
