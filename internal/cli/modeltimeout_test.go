package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestModelCommandsValidateTheirRequestTimeout(t *testing.T) {
	isolatePolicy(t, "")
	for _, args := range [][]string{
		{"models", "test", "--model-endpoint", "http://127.0.0.1:1", "--model", "m", "--timeout", "5m"},
		{"models", "test", "--model-endpoint", "http://127.0.0.1:1", "--model", "m", "--timeout", "500ms"},
		{"ai", "eval", "--dataset", "missing.jsonl", "--model-endpoint", "http://127.0.0.1:1", "--model", "m", "--timeout", "5m"},
	} {
		var out, errOut bytes.Buffer
		code := Execute(context.Background(), args, &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "--timeout must be between 1s and 2m0s") {
			t.Fatalf("%v: expected exit 2 naming the bounds, got %d: %s", args, code, errOut.String())
		}
	}
}

func TestModelConfigProfileTimeoutsAreBoundedAndTakePrecedenceOverTheDefault(t *testing.T) {
	isolatePolicy(t, "")
	bad := writeFile(t, "bad.json", `{"apiVersion":"k8g.models/v1","kind":"ModelProfiles","profiles":[{"name":"slow","endpoint":"http://127.0.0.1:1","model":"m","timeout":"3m"}]}`, 0o600)
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"models", "test", "--model-config", bad}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "profile slow: timeout must be between 1s and 2m0s") {
		t.Fatalf("an out-of-range profile timeout must name the profile: %d %s", code, errOut.String())
	}

	good := writeFile(t, "good.json", `{"apiVersion":"k8g.models/v1","kind":"ModelProfiles","profiles":[{"name":"cold","endpoint":"http://127.0.0.1:1","model":"m","timeout":"90s"},{"name":"plain","endpoint":"http://127.0.0.1:2","model":"n"}]}`, 0o600)
	m := &modelFlags{setup: &modelSetup{configFile: good, profileNames: []string{"cold", "plain"}}}
	if _, err := m.build(); err != nil {
		t.Fatal(err)
	}
	if m.maxBuiltTimeout != 90*time.Second {
		t.Fatalf("the profile's own timeout must apply when --model-timeout is not set, got max %s", m.maxBuiltTimeout)
	}

	m = &modelFlags{setup: &modelSetup{configFile: good}, timeout: 500 * time.Millisecond}
	if _, err := m.build(); err == nil || !strings.Contains(err.Error(), "--model-timeout must be between") {
		t.Fatalf("--model-timeout must be validated with --model-config too, got %v", err)
	}
}

func TestProfileTimeoutPrecedence(t *testing.T) {
	p := modelProfile{Name: "cold", Timeout: "90s"}
	if d, setting := profileTimeout(p, 20*time.Second, "--model-timeout", true); d != 20*time.Second || setting != "--model-timeout" {
		t.Fatalf("an explicit flag must win, got %s %q", d, setting)
	}
	if d, setting := profileTimeout(p, 15*time.Second, "--model-timeout", false); d != 90*time.Second || setting != "timeout of model profile cold" {
		t.Fatalf("the profile's timeout must apply over the flag default, got %s %q", d, setting)
	}
	if d, setting := profileTimeout(modelProfile{Name: "plain"}, 15*time.Second, "--timeout", false); d != 15*time.Second || setting != "--timeout" {
		t.Fatalf("without a profile timeout the flag default applies, got %s %q", d, setting)
	}
}
