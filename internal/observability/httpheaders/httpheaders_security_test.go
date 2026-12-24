package httpheaders

import (
	"strings"
	"testing"
)

// A credential given as a flag value is visible in the process list and
// the shell history, so Load refuses it and points to the header file.
func TestLoadRefusesInlineCredentialHeaders(t *testing.T) {
	for _, name := range []string{"Authorization", "authorization", "Cookie", "X-API-Key", "Api-Key", "X-Auth-Token", "PRIVATE-TOKEN", "X-Vault-Token", "X-Session-Id", "X-Client-Secret"} {
		_, err := Load("--loki-header", []string{name + ": " + secret}, "")
		if err == nil {
			t.Fatalf("inline %s accepted", name)
		}
		if !strings.Contains(err.Error(), "--loki-header-file") || strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("inline %s: error must name the file flag and never the value: %v", name, err)
		}
	}
	// The same headers are accepted from the file.
	file := writeFile(t, "Authorization: "+secret+"\nX-API-Key: "+secret+"\n", 0o600)
	h, err := Load("--loki-header", []string{"X-Scope-OrgID: team-a"}, file)
	if err != nil || h["Authorization"] != secret || h["X-Scope-Orgid"] != "team-a" {
		t.Fatalf("header file with credentials refused: %#v %v", h, err)
	}
}

func TestIsCredentialLeavesTenantHeadersAlone(t *testing.T) {
	for _, name := range []string{"X-Scope-OrgID", "X-Grafana-Org-Id", "Accept", "X-Request-Id"} {
		if IsCredential(name) {
			t.Fatalf("%s is not a credential header", name)
		}
	}
}
