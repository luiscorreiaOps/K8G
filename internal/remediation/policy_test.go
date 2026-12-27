package remediation

import (
	"strings"
	"testing"
)

// identityScopeBase is a minimal valid policy with two allowlisted
// targets, so a scope can narrow to one of them.
func identityScopeBase() Policy {
	return Policy{
		Version: PolicyVersion, Revision: strings.Repeat("c", 32), Enabled: true,
		Cluster: strings.Repeat("a", 64), Namespace: "demo", Node: "k8g-lab-control-plane",
		StateID: strings.Repeat("d", 32), StateDirectory: "/tmp/x",
		ApproverPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Targets: []Target{
			{Kind: "Deployment", Name: "checkout", TemplateDigest: strings.Repeat("b", 64), Operations: []string{"scale", "restart"}, MinReplicas: 1, MaxReplicas: 5},
			{Kind: "Deployment", Name: "payments", TemplateDigest: strings.Repeat("b", 64), Operations: []string{"restart"}},
		},
	}
}

func identityScopePolicy(t *testing.T, scopes []IdentityScope) Policy {
	t.Helper()
	p := identityScopeBase()
	p.IdentityScopes = scopes
	return p
}

func TestIdentityScopesOnlyNarrowThePolicy(t *testing.T) {
	cases := map[string]struct {
		scopes []IdentityScope
		valid  bool
	}{
		"a target the policy allowlists": {
			scopes: []IdentityScope{{Identity: "ci", Targets: []IdentityTarget{{Kind: "Deployment", Name: "checkout"}}, Operations: []string{"scale"}}},
			valid:  true,
		},
		"no target means every allowlisted target": {
			scopes: []IdentityScope{{Identity: "ci", Operations: []string{"restart"}}},
			valid:  true,
		},
		"a target the policy does not allowlist": {
			scopes: []IdentityScope{{Identity: "ci", Targets: []IdentityTarget{{Kind: "Deployment", Name: "billing"}}}},
		},
		"an operation its target does not allow": {
			scopes: []IdentityScope{{Identity: "ci", Targets: []IdentityTarget{{Kind: "Deployment", Name: "payments"}}, Operations: []string{"scale"}}},
		},
		"a duplicate identity": {
			scopes: []IdentityScope{{Identity: "ci"}, {Identity: "ci"}},
		},
		"an empty identity": {
			scopes: []IdentityScope{{Identity: ""}},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := identityScopePolicy(t, c.scopes).Validate()
			if c.valid && err != nil {
				t.Fatalf("expected the scope to be accepted, got %v", err)
			}
			if !c.valid && err == nil {
				t.Fatal("expected the scope to be refused: it would read like a grant")
			}
		})
	}
}

func TestAllowsIdentityIsAnAllowlistWhenDeclared(t *testing.T) {
	scoped := identityScopePolicy(t, []IdentityScope{
		{Identity: "ci", Targets: []IdentityTarget{{Kind: "Deployment", Name: "checkout"}}, Operations: []string{"scale"}},
		{Identity: "oncall"},
	})
	cases := []struct {
		identity, kind, name, operation string
		allowed                         bool
	}{
		{"ci", "Deployment", "checkout", "scale", true},
		{"ci", "Deployment", "checkout", "restart", false},
		{"ci", "Deployment", "payments", "restart", false},
		{"oncall", "Deployment", "payments", "restart", true},
		{"oncall", "Deployment", "checkout", "scale", true},
		{"stranger", "Deployment", "checkout", "scale", false},
	}
	for _, c := range cases {
		err := scoped.AllowsIdentity(c.identity, c.kind, c.name, c.operation)
		if c.allowed && err != nil {
			t.Errorf("%s on %s/%s %s: expected allowed, got %v", c.identity, c.kind, c.name, c.operation, err)
		}
		if !c.allowed && err == nil {
			t.Errorf("%s on %s/%s %s: expected refused", c.identity, c.kind, c.name, c.operation)
		}
	}

	// With no scopes declared, nothing changes for anyone.
	open := identityScopePolicy(t, nil)
	for _, identity := range []string{"ci", "stranger", ""} {
		if err := open.AllowsIdentity(identity, "Deployment", "checkout", "scale"); err != nil {
			t.Errorf("a policy without identity scopes must not refuse %q: %v", identity, err)
		}
	}
}

// TestAllowsIdentityReadsThePlanOperationInPolicyTerms: a plan says
// "scale-up" where a policy says "scale". The gateway passes the plan's
// operation, so a scope that names "scale" must still admit a scale-up.
func TestAllowsIdentityReadsThePlanOperationInPolicyTerms(t *testing.T) {
	scoped := identityScopePolicy(t, []IdentityScope{
		{Identity: "ci", Targets: []IdentityTarget{{Kind: "Deployment", Name: "checkout"}}, Operations: []string{"scale"}},
	})
	if err := scoped.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := scoped.AllowsIdentity("ci", "Deployment", "checkout", "scale-up"); err != nil {
		t.Fatalf("a scope naming scale must admit the scale-up plan it describes: %v", err)
	}
	if err := scoped.AllowsIdentity("ci", "Deployment", "checkout", "restart"); err == nil {
		t.Fatal("restart is not in the scope and must stay refused")
	}
}
