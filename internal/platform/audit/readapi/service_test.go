package auditapi

import (
	"encoding/json"
	"testing"
)

func TestAuditMetadataAllowlist(t *testing.T) {
	secret := "fixture-sensitive-material"
	b, _ := json.Marshal(map[string]any{"password": secret, "refresh_token": secret, "provider_ref": secret, "source": secret, "session_id": "11111111-1111-4111-8111-111111111111", "role_id": 12, "reason_code": "security", "delivery_state": "sent", "related_id": secret})
	out := safeMetadata(b)
	if len(out) != 3 || out["session_id"] == "" || out["reason_code"] != "security" || out["delivery_state"] != "sent" {
		t.Fatal("audit allowlist exposed or lost data")
	}
	if len(safeMetadata([]byte(`not json`))) != 0 {
		t.Fatal("malformed metadata exposed")
	}
}
