package access

import "testing"

func TestExplicitPlatformCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Catalog() {
		if seen[p.Key()] || !Supported(p) || p.Resource == "user" || p.Resource == "role" {
			t.Fatal("duplicate, unsupported or tenant permission")
		}
		seen[p.Key()] = true
	}
	if len(seen) != 8 {
		t.Fatal("platform catalog must contain exactly eight grants")
	}
	for _, p := range []Permission{{"*", "*"}, {"user", "read"}, {"platform_tenant", "delete"}, {"platform.tenants", "create"}} {
		if Supported(p) {
			t.Fatal("wildcard, tenant or unsupported permission accepted")
		}
	}
	for code, size := range map[string]int{"owner": 8, "operator": 7, "auditor": 2, "super-admin": 0} {
		if len(Template(code)) != size {
			t.Fatalf("incorrect template %s", code)
		}
	}
	for _, p := range Template("auditor") {
		if p.Action != "read" {
			t.Fatal("auditor can mutate")
		}
	}
	for _, p := range Template("operator") {
		if p.Resource == "platform_audit" {
			t.Fatal("operator received audit access")
		}
	}
	modified := Catalog()
	modified[0] = Permission{"*", "*"}
	if Catalog()[0] == modified[0] {
		t.Fatal("caller mutated shared catalog")
	}
}
