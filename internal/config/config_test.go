package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStrictConfig(t *testing.T) {
	for _, raw := range []string{`{"llm":"tools"}`, `{"unknown":true}`, `{"pageSize":0}`, `{"timeout":"0s"}`, `{"namespace":"../prod"}`, `{"llm":"off","llm":"off"}`, `{} {}`} {
		p := filepath.Join(t.TempDir(), "config")
		os.WriteFile(p, []byte(raw), 0600)
		if _, err := Load(p); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	p := filepath.Join(t.TempDir(), "config")
	if err := Save(p); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	if err := Save(p); err == nil {
		t.Fatal("overwrote config")
	}
}

func TestValidateNamespaceList(t *testing.T) {
	c := Default()
	for _, ok := range []string{"a", "a,b", "team-a, team-b"} {
		c.Namespace = ok
		if err := c.Validate(); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	many := strings.Repeat("n,", 50) + "last"
	for i := range 51 {
		many = strings.Replace(many, "n,", fmt.Sprintf("n%d,", i), 1)
	}
	for _, bad := range []string{"", ",", "a,../prod", "a,B", "a,b c", many} {
		c.Namespace = bad
		if c.Validate() == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestServePlaintextListenDeclaration(t *testing.T) {
	for _, v := range []string{"", "allowed", "off"} {
		if err := (&Serve{PlaintextListen: v}).Validate(); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
	}
	for _, v := range []string{"on", "true", "yes"} {
		if err := (&Serve{PlaintextListen: v}).Validate(); err == nil {
			t.Fatalf("%q accepted", v)
		}
	}
	c := Default()
	c.Serve = &Serve{PlaintextListen: "maybe"}
	if c.Validate() == nil {
		t.Fatal("Config.Validate must check serve.plaintextListen")
	}
}

func TestQueryPlaintextCredentialsDeclaration(t *testing.T) {
	for _, v := range []string{"", "allowed", "off"} {
		if err := (&Query{PlaintextCredentials: v}).Validate(); err != nil {
			t.Fatalf("%q: %v", v, err)
		}
	}
	for _, v := range []string{"on", "true", "yes"} {
		if err := (&Query{PlaintextCredentials: v}).Validate(); err == nil {
			t.Fatalf("%q accepted", v)
		}
	}
	c := Default()
	c.Query = &Query{PlaintextCredentials: "maybe"}
	if c.Validate() == nil {
		t.Fatal("Config.Validate must check query.plaintextCredentials")
	}
}

// A tool budget with tools off is a conflict, not a setting to ignore.
func TestAIToolsOffWithABudgetIsAnError(t *testing.T) {
	for raw, ok := range map[string]bool{
		`{"tools":"off","toolsMaxCalls":3}`: false,
		`{"tools":"on","toolsMaxCalls":3}`:  true,
		`{"toolsMaxCalls":3}`:               true,
		`{"tools":"off"}`:                   true,
	} {
		var a AI
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			t.Fatal(err)
		}
		if err := a.Validate(); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

func TestRightsizeDeclaration(t *testing.T) {
	ok := []string{
		`{"metrics":{"cpuUsage":"my_cpu_seconds_total"},"labels":{"pod":"pod_name"}}`,
		`{"policy":{"cpuPercentile":90,"memoryHeadroom":0.3}}`,
		`{}`,
	}
	for _, raw := range ok {
		var r Rightsize
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", raw, err)
		}
	}
	bad := []string{
		`{"metrics":{"cpuUsage":"rate(x[5m])"}}`,
		`{"metrics":{"unknown":"x"}}`,
		`{"labels":{"pod":"a-b"}}`,
		`{"policy":{"cpuPercentile":50}}`,
		`{"policy":{"memoryHeadroom":5}}`,
	}
	for _, raw := range bad {
		var r Rightsize
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		if err := r.Validate(); err == nil {
			t.Errorf("%s accepted", raw)
		}
	}
}

// encoding/json matched rightsize keys without regard to case: with
// "cpuPercentile": 99 and "CPUPercentile": 90 the last won (90), and a
// "Rightsize" section next to "rightsize" replaced it. Both are refused,
// like in the sre section; map keys (metric names) stay free.
func TestRightsizeKeysAreCaseSensitive(t *testing.T) {
	load := func(raw string) error {
		p := filepath.Join(t.TempDir(), "config")
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(p)
		return err
	}
	for raw, want := range map[string]string{
		`{"rightsize":{"policy":{"cpuPercentile":99,"CPUPercentile":90}}}`:                          "rightsize section of the config: unknown field \"policy.CPUPercentile\"",
		`{"rightsize":{"policy":{"cpuPercentile":99}},"Rightsize":{"policy":{"cpuPercentile":90}}}`: "unknown field \"Rightsize\": the section is rightsize",
		`{"Rightsize":{"policy":{"cpuPercentile":90}}}`:                                             "unknown field \"Rightsize\"",
		`{"rightsize":{"Policy":{"cpuPercentile":90}}}`:                                             "unknown field \"Policy\"",
		`{"SRE":{}}`: "the section is sre",
	} {
		if err := load(raw); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", raw, err, want)
		}
	}
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(`{"rightsize":{"policy":{"cpuPercentile":99}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil || c.Rightsize.Policy.CPUPercentile != 99 {
		t.Fatalf("exact keys: %v %+v", err, c.Rightsize)
	}
}
