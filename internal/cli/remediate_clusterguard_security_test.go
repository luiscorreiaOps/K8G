package cli

import (
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/config"
)

func TestClusterGuardRequirementIsADeclaration(t *testing.T) {
	cases := []struct {
		name, flag, file, remote string
		want                     bool
		wantErr                  string
	}{
		{name: "loopback lab does not check", want: false},
		{name: "remote endpoint checks by default", remote: "eks.example.com", want: true},
		{name: "on checks a loopback lab too", flag: "on", want: true},
		{name: "on from config", file: "on", want: true},
		{name: "remote declared off by flag", flag: "off", remote: "eks.example.com", want: false},
		{name: "remote declared off by config", file: "off", remote: "eks.example.com", want: false},
		{name: "flag and config disagree", flag: "off", file: "on", remote: "eks.example.com", wantErr: "conflicts"},
		{name: "flag on and config off disagree", flag: "on", file: "off", wantErr: "neither overrides"},
		{name: "same declaration twice is fine", flag: "off", file: "off", remote: "eks.example.com", want: false},
		{name: "unknown flag value", flag: "maybe", wantErr: "must be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Source = "/tmp/k8g.json"
			if c.file != "" {
				cfg.Remediation = &config.Remediation{RequireClusterGuard: c.file}
			}
			got, err := clusterGuardRequirement(c.flag, &cfg, c.remote)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("want error containing %q, got %v", c.wantErr, err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

func TestConfigRejectsAnUnknownClusterGuardDeclaration(t *testing.T) {
	cfg := config.Default()
	cfg.Remediation = &config.Remediation{RequireClusterGuard: "sometimes"}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "requireClusterGuard") {
		t.Fatalf("remediation.requireClusterGuard must be on or off, got %v", err)
	}
	cfg.Remediation = &config.Remediation{RequireAuditSink: "off", RequireClusterGuard: "on"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestClusterGuardInstructionNamesTheApplyCommand(t *testing.T) {
	got := clusterGuardInstruction("/lab/cluster-guard.yaml")
	if !strings.Contains(got, "kubectl apply -f /lab/cluster-guard.yaml") {
		t.Fatalf("instruction: %s", got)
	}
}
