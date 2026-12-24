package guardianwebhook

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/logx"
)

const oneRulePolicy = `
version: "custom-1"
rules:
  - name: deny-secrets-delete
    apiGroups: [""]
    resources: ["secrets"]
    operations: ["DELETE"]
    reason: "secrets may not be deleted"
`

func TestLoadPolicyRejectsAnOversizedFile(t *testing.T) {
	path := writePolicy(t, t.TempDir(), oneRulePolicy+"# "+strings.Repeat("x", maxPolicyBytes)+"\n")
	if _, err := LoadPolicy(path); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected a policy file over %d bytes to be rejected, got %v", maxPolicyBytes, err)
	}
}

func TestLoadPolicyRejectsEmptyAndRulelessFiles(t *testing.T) {
	for name, content := range map[string]string{
		"empty":             "",
		"whitespace":        "  \n\n",
		"comment only":      "# truncated\n",
		"version only":      "version: \"v2\"\n",
		"explicit no rules": "version: \"v2\"\nrules: []\n",
	} {
		path := writePolicy(t, t.TempDir(), content)
		if _, err := LoadPolicy(path); err == nil {
			t.Errorf("%s: expected the policy to be rejected", name)
		}
	}
}

func TestLoadPolicyAcceptsADeclaredEmptyPolicy(t *testing.T) {
	path := writePolicy(t, t.TempDir(), "version: \"open\"\nrules: []\nallowEmpty: true\n")
	p, err := LoadPolicy(path)
	if err != nil || len(p.Rules) != 0 || !p.AllowEmpty {
		t.Fatalf("expected a declared empty policy to load, got %+v %v", p, err)
	}
}

// TestTruncatedPolicyKeepsTheLastGoodPolicy: a policy file truncated to
// nothing used to load as a valid 0-rule policy and silently drop
// enforcement; now the reload fails, the last good policy stays in force
// and an error is logged.
func TestTruncatedPolicyKeepsTheLastGoodPolicy(t *testing.T) {
	path := writePolicy(t, t.TempDir(), oneRulePolicy)
	var logs bytes.Buffer
	h := &Handler{PolicyFile: path, Logger: logx.New(&logs, logx.Options{})}
	if p := h.readPolicy(context.Background()); len(p.Rules) != 1 {
		t.Fatalf("expected the custom policy to load, got %+v", p)
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p := h.readPolicy(context.Background())
	if p.Version != "custom-1" || len(p.Rules) != 1 {
		t.Fatalf("expected the last good policy to stay enforced after truncation, got %+v", p)
	}
	if !strings.Contains(strings.ToLower(logs.String()), "error") || !strings.Contains(logs.String(), "last good policy") {
		t.Fatalf("expected an error naming the kept policy, got %q", logs.String())
	}
}
