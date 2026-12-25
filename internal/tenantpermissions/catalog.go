// Package tenantpermissions owns the shared tenant catalog used by RBAC and
// provisioning. Platform permissions are intentionally a different catalog.
package tenantpermissions

type Entry struct{ Resource, Action string }

func All() []Entry {
	var entries []Entry
	for _, group := range []struct {
		resource string
		actions  []string
	}{
		{"tenant", []string{"read", "update", "status"}},
		{"user", []string{"create", "read", "update", "delete"}},
		{"membership", []string{"create", "update", "delete"}},
		{"role", []string{"create", "read", "update", "delete"}},
		{"role_permission", []string{"assign", "remove"}},
		{"user_role", []string{"assign", "remove"}},
		{"permission", []string{"read"}}, {"user_permission", []string{"read"}},
	} {
		for _, action := range group.actions {
			entries = append(entries, Entry{group.resource, action})
		}
	}
	return entries
}
