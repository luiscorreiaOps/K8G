package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
)

func TestRemoteRemediationRequiresAnAuditSink(t *testing.T) {
	sink := remediation.AuditSink(func(context.Context, remediation.AuditCopy) error { return nil })
	cases := []struct {
		name, flag, file, remote string
		sink                     remediation.AuditSink
		wantErr                  string
	}{
		{name: "loopback lab needs nothing", remote: ""},
		{name: "remote without sink", remote: "eks.example.com", wantErr: "non-loopback"},
		{name: "remote with sink", remote: "eks.example.com", sink: sink},
		{name: "remote declared off by flag", flag: "off", remote: "eks.example.com"},
		{name: "remote declared off by config", file: "off", remote: "eks.example.com"},
		{name: "on requires it for loopback too", flag: "on", wantErr: "required"},
		{name: "flag and config disagree", flag: "off", file: "on", remote: "eks.example.com", sink: sink, wantErr: "conflicts"},
		{name: "same declaration twice is fine", flag: "off", file: "off", remote: "eks.example.com"},
		{name: "unknown flag value", flag: "maybe", wantErr: "must be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Source = "/tmp/k8g.json"
			if c.file != "" {
				cfg.Remediation = &config.Remediation{RequireAuditSink: c.file}
			}
			err := checkAuditSinkRequirement(c.flag, &cfg, c.remote, c.sink)
			if c.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Fatalf("want error containing %q, got %v", c.wantErr, err)
			}
		})
	}
}

func TestConfigRejectsAnUnknownAuditSinkDeclaration(t *testing.T) {
	cfg := config.Default()
	cfg.Remediation = &config.Remediation{RequireAuditSink: "sometimes"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("remediation.requireAuditSink must be on or off")
	}
}
