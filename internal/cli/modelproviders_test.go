package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/llm/local"
)

const cliTestKey = "sk-cli-test-key-0123456789abcdefghij"

// isolatePolicy points the system policy path at a test location and
// relaxes the root-owner check for the duration of a test.
func isolatePolicy(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "model-egress-policy.json")
	if content != "" {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	oldPath, oldRoot := systemEgressPolicyPath, requireRootOwnedSystemPolicy
	systemEgressPolicyPath, requireRootOwnedSystemPolicy = path, false
	t.Cleanup(func() { systemEgressPolicyPath, requireRootOwnedSystemPolicy = oldPath, oldRoot })
	return path
}

func writeFile(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

const validModelsConfig = `{
  "apiVersion": "k8g.models/v1",
  "kind": "ModelProfiles",
  "defaultProfile": "gemini",
  "profiles": [
    {"name": "gemini", "provider": "gemini", "model": "gemini-3.5-flash-lite", "apiKeyEnv": "K8G_TEST_MODEL_KEY", "allowExternal": true,
     "limits": {"rate": 10, "rateWindow": "1m"},
     "embedding": {"endpoint": "http://127.0.0.1:11434", "model": "bge-m3"}},
    {"name": "local", "endpoint": "http://127.0.0.1:11434", "model": "qwen3", "tier": 1}
  ]
}`

func TestModelsConfigValidation(t *testing.T) {
	if _, err := loadModelsConfig(writeFile(t, "m.json", validModelsConfig, 0o600)); err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		content string
		mode    os.FileMode
		want    string
	}{
		"group readable":     {validModelsConfig, 0o640, "chmod 600"},
		"unknown field":      {strings.Replace(validModelsConfig, `"tier": 1`, `"tier": 1, "apiKey": "x"`, 1), 0o600, "unknown field"},
		"missing key source": {strings.Replace(validModelsConfig, `"apiKeyEnv": "K8G_TEST_MODEL_KEY", `, "", 1), 0o600, "apiKeyFile or apiKeyEnv"},
		"wrong version":      {strings.Replace(validModelsConfig, "k8g.models/v1", "k8g.models/v2", 1), 0o600, "apiVersion"},
		"duplicate name":     {strings.Replace(validModelsConfig, `"name": "local"`, `"name": "gemini"`, 1), 0o600, "repeated"},
		"unknown default":    {strings.Replace(validModelsConfig, `"defaultProfile": "gemini"`, `"defaultProfile": "nope"`, 1), 0o600, "defaultProfile"},
		"trailing data":      {validModelsConfig + "{}", 0o600, "unexpected data"},
		"bad duration":       {strings.Replace(validModelsConfig, `"1m"`, `"soon"`, 1), 0o600, "duration"},
	}
	for name, c := range cases {
		_, err := loadModelsConfig(writeFile(t, "m.json", c.content, c.mode))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: expected %q, got %v", name, c.want, err)
		}
	}
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(writeFile(t, "m.json", validModelsConfig, 0o600), link); err != nil {
		t.Fatal(err)
	}
	if _, err := loadModelsConfig(link); err == nil {
		t.Error("followed a symlinked config")
	}
}

func TestResolveConnectionConsentKeysAndPolicy(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	policy := local.DefaultEgressPolicy()
	_, err := resolveConnection(connectionSpec{Provider: "gemini", APIKeyEnv: "K8G_TEST_MODEL_KEY"}, "model", policy)
	if err == nil || !strings.Contains(err.Error(), "--model-allow-external") {
		t.Fatalf("hosted preset without consent: %v", err)
	}
	c, err := resolveConnection(connectionSpec{Provider: "gemini", APIKeyEnv: "K8G_TEST_MODEL_KEY", AllowExternal: true}, "model", policy)
	if err != nil || c.endpoint != "https://generativelanguage.googleapis.com/v1beta/openai" || len(c.allowedHosts) != 1 || c.apiKey.IsZero() {
		t.Fatalf("gemini preset: %+v %v", c, err)
	}
	if strings.Contains(fmtAny(c), cliTestKey) {
		t.Fatal("a resolved connection prints its key")
	}
	if _, err := resolveConnection(connectionSpec{Provider: "bedrock", APIKeyEnv: "K8G_TEST_MODEL_KEY", AllowExternal: true}, "model", policy); err == nil || !strings.Contains(err.Error(), "region") {
		t.Fatalf("bedrock without region: %v", err)
	}
	c, err = resolveConnection(connectionSpec{Provider: "bedrock", Region: "eu-west-1", APIKeyEnv: "K8G_TEST_MODEL_KEY", AllowExternal: true}, "model", policy)
	if err != nil || c.endpoint != "https://bedrock-runtime.eu-west-1.amazonaws.com" {
		t.Fatalf("bedrock: %+v %v", c, err)
	}
	if _, err := resolveConnection(connectionSpec{Provider: "azure-openai", APIKeyEnv: "K8G_TEST_MODEL_KEY", AllowExternal: true}, "model", policy); err == nil || !strings.Contains(err.Error(), "endpoint") {
		t.Fatalf("azure without endpoint: %v", err)
	}
	_, err = resolveConnection(connectionSpec{Provider: "openai", APIKeyEnv: cliTestKey, AllowExternal: true}, "model", policy)
	if err == nil || strings.Contains(err.Error(), cliTestKey) {
		t.Fatalf("a key passed as an env NAME must be refused without echoing it: %v", err)
	}
	if _, err := resolveConnection(connectionSpec{Provider: "openai", APIKeyEnv: "K8G_UNSET_VAR_FOR_TEST", AllowExternal: true}, "model", policy); err == nil {
		t.Fatal("accepted an unset key variable")
	}
	keyFile := writeFile(t, "key", cliTestKey+"\n", 0o644)
	if _, err := resolveConnection(connectionSpec{Provider: "openai", APIKeyFile: keyFile, AllowExternal: true}, "model", policy); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("group-readable key file: %v", err)
	}
	blocked := policy.Merge(local.EgressPolicy{APIVersion: local.EgressPolicyVersion, Kind: "ModelEgressPolicy", AllowExternal: boolp(false)}, "/etc/k8g/model-egress-policy.json")
	if _, err := resolveConnection(connectionSpec{Provider: "gemini", APIKeyEnv: "K8G_TEST_MODEL_KEY", AllowExternal: true}, "model", blocked); err == nil || !strings.Contains(err.Error(), "blocks hosted") {
		t.Fatalf("policy block: %v", err)
	}
	onlyAnthropic := policy.Merge(local.EgressPolicy{APIVersion: local.EgressPolicyVersion, Kind: "ModelEgressPolicy", AllowExternal: boolp(true), AllowedProviders: []string{"anthropic"}}, "p")
	if _, err := resolveConnection(connectionSpec{Provider: "gemini", APIKeyEnv: "K8G_TEST_MODEL_KEY", AllowExternal: true}, "model", onlyAnthropic); err == nil {
		t.Fatal("provider outside the policy allowlist accepted")
	}
}

func boolp(b bool) *bool { return &b }

func fmtAny(v any) string {
	var b bytes.Buffer
	_, _ = b.WriteString(strings.Join([]string{fmt.Sprintf("%v", v), fmt.Sprintf("%+v", v), fmt.Sprintf("%#v", v)}, "|"))
	return b.String()
}

func TestSystemEgressPolicyCannotBeWidenedByTheUser(t *testing.T) {
	isolatePolicy(t, `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":false}`)
	user := writeFile(t, "p.json", `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":true}`, 0o600)
	p, err := loadEgressPolicy(user)
	if err != nil || p.AllowExternal || len(p.Sources) != 2 {
		t.Fatalf("user file widened the system policy: %+v %v", p, err)
	}
	path := isolatePolicy(t, `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":true}`)
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadEgressPolicy(""); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Fatalf("a world-writable system policy was trusted: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	requireRootOwnedSystemPolicy = true
	if os.Getuid() != 0 {
		if _, err := loadEgressPolicy(""); err == nil || !strings.Contains(err.Error(), "root") {
			t.Fatalf("a non-root system policy was trusted: %v", err)
		}
	}
	requireRootOwnedSystemPolicy = false
	isolatePolicy(t, `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy"}`)
	if _, err := loadEgressPolicy(""); err == nil || !strings.Contains(err.Error(), "allowExternal") {
		t.Fatalf("a policy without allowExternal was accepted: %v", err)
	}
}

func TestModelsCommandsWithHostedProviders(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"models", "list"}, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	for _, p := range []string{"openai", "anthropic", "azure-openai", "bedrock", "gemini", "openrouter", "groq", "mistral", "openai-compatible", "loopback-only"} {
		if !strings.Contains(out.String(), p) {
			t.Errorf("models list misses %s", p)
		}
	}
	out.Reset()
	errOut.Reset()
	code := Execute(context.Background(), []string{"models", "test", "--model-provider", "gemini", "--model", "g", "--model-api-key-env", "K8G_TEST_MODEL_KEY"}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "--model-allow-external") {
		t.Fatalf("hosted test without consent: %d %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = Execute(context.Background(), []string{"models", "test", "--model-provider", "anthropic", "--model", "claude-haiku-5-5", "--model-api-key-env", "K8G_TEST_MODEL_KEY", "--model-allow-external", "--model-egress-dry-run"}, &out, &errOut)
	all := out.String() + errOut.String()
	if code != 1 || !strings.Contains(all, "NOT SENT") || !strings.Contains(all, "https://api.anthropic.com/v1/messages") || strings.Contains(all, cliTestKey) {
		t.Fatalf("dry run: %d\n%s", code, all)
	}

	cfg := writeFile(t, "models.json", validModelsConfig, 0o600)
	out.Reset()
	errOut.Reset()
	code = Execute(context.Background(), []string{"models", "egress-preview", "--model-config", cfg}, &out, &errOut)
	all = out.String() + errOut.String()
	if code != 0 || strings.Count(all, "NOT SENT") != 2 || strings.Contains(all, "checkout-api") || strings.Contains(all, "abcdef123456") || strings.Contains(all, cliTestKey) {
		t.Fatalf("egress preview: %d\n%s", code, all)
	}
	if !strings.Contains(all, "embedding endpoint is on loopback") {
		t.Fatalf("the profile's local embedding should be reported as not egressing:\n%s", all)
	}
	out.Reset()
	errOut.Reset()
	code = Execute(context.Background(), []string{"models", "test", "--model-config", cfg, "--model-endpoint", "http://127.0.0.1:1"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("config combined with flags: %d %s", code, errOut.String())
	}
}

func TestInvestigateHostedDryRunSendsNothingAndKeepsTheDeterministicPath(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout",
		"--file", "../../testdata/replay.json",
		"--adaptive", "--llm", "choice", "--active-context",
		"--model-provider", "openai", "--model", "gpt-test", "--model-api-key-env", "K8G_TEST_MODEL_KEY", "--model-allow-external",
		"--model-egress-dry-run", "--model-egress-audit", audit,
		"-o", "json",
	}, &out, &errOut)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	preview := errOut.String()
	if !strings.Contains(preview, "NOT SENT") || !strings.Contains(preview, "max_completion_tokens") || strings.Contains(preview, "chat_template_kwargs") {
		t.Fatalf("no preview: %s", preview)
	}
	if strings.Contains(preview, `"checkout`) || strings.Contains(preview, cliTestKey) {
		t.Fatalf("names or key in the preview: %s", preview)
	}
	if !strings.Contains(out.String(), `"decisionSource": "deterministic"`) && !strings.Contains(out.String(), `"decisionSource":"deterministic"`) {
		t.Fatalf("expected the deterministic path after a dry run: %s", out.String())
	}
	if raw, _ := os.ReadFile(audit); len(raw) != 0 {
		t.Fatalf("a dry run wrote audit lines: %s", raw)
	}
}

func TestInvestigateRefusesADeniedNamespaceForHostedModels(t *testing.T) {
	isolatePolicy(t, `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":true,"deniedNamespaces":["*"]}`)
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{
		"investigate", "deployment/checkout", "--file", "../../testdata/replay.json", "--llm", "choice",
		"--model-provider", "openai", "--model", "gpt-test", "--model-api-key-env", "K8G_TEST_MODEL_KEY", "--model-allow-external", "--model-egress-dry-run",
	}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "denies sending data about namespace") || strings.Contains(errOut.String(), "NOT SENT") {
		t.Fatalf("denied namespace: %d %s", code, errOut.String())
	}
}

func TestDocsCommandsRefuseEmbeddingsFromChatOnlyProviders(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"docs", "search", "--path", "../../testdata/rag-eval/runbooks", "--db", filepath.Join(t.TempDir(), "x.db"), "--mode", "hybrid", "--query", "oom",
		"--embedding-provider", "anthropic", "--embedding-model", "x", "--embedding-api-key-env", "K8G_TEST_MODEL_KEY", "--embedding-allow-external"}, &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "separate embedding endpoint") {
		t.Fatalf("anthropic embeddings: %d %s", code, errOut.String())
	}
}

func TestDoctorReportsEgressPostureAndRiskyCombinations(t *testing.T) {
	isolatePolicy(t, "")
	if c := egressPosture(&modelSetup{}, false); c.Status != doctorOK || !strings.Contains(c.Detail, "pseudonymization: on") {
		t.Fatalf("local-only posture: %+v", c)
	}
	c := egressPosture(&modelSetup{sendIdentifiers: true}, true)
	if c.Status != doctorWarn || !strings.Contains(c.Fix, "names are sent in clear") || !strings.Contains(c.Fix, "not audited") {
		t.Fatalf("risky hosted posture: %+v", c)
	}
	strict := writeFile(t, "p.json", `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":true,"requirePseudonymize":true,"dlpMode":"block"}`, 0o600)
	if c := egressPosture(&modelSetup{policyFile: strict, sendIdentifiers: true}, true); c.Status != doctorFail {
		t.Fatalf("send-identifiers against requirePseudonymize: %+v", c)
	}
	if c := egressPosture(&modelSetup{policyFile: strict, auditFile: "a.jsonl"}, true); c.Status != doctorOK {
		t.Fatalf("hardened posture: %+v", c)
	}
	blocked := writeFile(t, "b.json", `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":false}`, 0o600)
	if c := egressPosture(&modelSetup{policyFile: blocked}, true); c.Status != doctorFail {
		t.Fatalf("hosted profile under a blocking policy: %+v", c)
	}
	if c := egressPosture(&modelSetup{policyFile: filepath.Join(t.TempDir(), "missing.json")}, false); c.Status != doctorFail {
		t.Fatalf("a missing policy file must fail closed: %+v", c)
	}
}

func TestAIEvalComparesTwoProfilesOfAModelConfig(t *testing.T) {
	isolatePolicy(t, "")
	dir := filepath.Join(t.TempDir(), "dataset")
	var out, errOut bytes.Buffer
	if code := Execute(context.Background(), []string{"ai", "dataset", "export", "--out", dir, "--scenarios", "../../testdata/scenarios.json", "-o", "json"}, &out, &errOut); code != 0 {
		t.Fatalf("export: %s", errOut.String())
	}
	validation := filepath.Join(dir, "validation.jsonl")
	raw, _ := os.ReadFile(validation)
	answers := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ex struct {
			Messages []struct{ Content string }
			Metadata struct{ Expected string }
		}
		if err := json.Unmarshal([]byte(line), &ex); err != nil {
			t.Fatal(err)
		}
		answers[ex.Messages[1].Content] = ex.Metadata.Expected
	}
	good, weak := answering(t, answers), answering(t, nil)
	cfg := writeFile(t, "models.json", `{"apiVersion":"k8g.models/v1","kind":"ModelProfiles","defaultProfile":"good","profiles":[
	  {"name":"good","endpoint":"`+good.URL+`","model":"tuned"},
	  {"name":"weak","endpoint":"`+weak.URL+`","model":"base"}]}`, 0o600)
	out.Reset()
	errOut.Reset()
	code := Execute(context.Background(), []string{"ai", "eval", "--dataset", validation, "--model-config", cfg, "--baseline-profile-name", "weak", "--max-examples", "40", "-o", "json"}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"tuned"`) || !strings.Contains(out.String(), `"base"`) {
		t.Fatalf("profile comparison: %d %s %s", code, out.String(), errOut.String())
	}
	code = Execute(context.Background(), []string{"ai", "eval", "--dataset", validation, "--model-config", cfg, "--baseline-profile-name", "nope"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("unknown baseline profile: %d", code)
	}
}

// TestOnPremisesFlagsCannotBypassTheEgressGuardOrPolicy pins the fix for
// declaring a hosted API "on-premises": any non-loopback endpoint goes
// through the guard (the dry run stops it) and the egress policy, whose
// allowExternal: false admits only hosts it names itself.
func TestOnPremisesFlagsCannotBypassTheEgressGuardOrPolicy(t *testing.T) {
	isolatePolicy(t, "")
	together := []string{"--model-endpoint", "https://api.together.ai/v1", "--model-allow-nonloopback", "--model-allowed-host", "api.together.ai:443", "--model", "m"}
	for _, args := range [][]string{
		append([]string{"models", "test", "--model-provider", "openai-compatible", "--model-egress-dry-run"}, together...),
		{"models", "test", "--model-endpoint", "https://api.together.ai", "--model-allow-nonloopback", "--model-allowed-host", "api.together.ai", "--model", "m", "--model-egress-dry-run"},
	} {
		var out, errOut bytes.Buffer
		code := Execute(context.Background(), args, &out, &errOut)
		if all := out.String() + errOut.String(); code == 0 || !strings.Contains(all, "NOT SENT") || !strings.Contains(all, "host: api.together.ai") {
			t.Fatalf("an on-premises endpoint skipped the egress guard's dry run: %v: %d\n%s", args, code, all)
		}
	}

	blocked := writeFile(t, "policy.json", `{"apiVersion":"k8g.models/v1","kind":"ModelEgressPolicy","allowExternal":false}`, 0o600)
	for _, args := range [][]string{
		append([]string{"models", "test", "--model-provider", "openai-compatible", "--model-egress-policy", blocked}, together...),
		{"models", "test", "--model-endpoint", "https://api.together.ai", "--model-allow-nonloopback", "--model-allowed-host", "api.together.ai", "--model", "m", "--model-egress-policy", blocked},
		{"docs", "index", "--path", copyRunbooks(t), "--db", filepath.Join(t.TempDir(), "i.db"), "--embedding-endpoint", "https://api.together.ai", "--embedding-allow-nonloopback", "--embedding-allowed-host", "api.together.ai", "--embedding-model", "m", "--model-egress-policy", blocked},
	} {
		var out, errOut bytes.Buffer
		code := Execute(context.Background(), args, &out, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "blocks model endpoints outside this machine") {
			t.Fatalf("allowExternal: false did not refuse an on-premises endpoint: %v: %d %s", args, code, errOut.String())
		}
	}

	policy := local.DefaultEgressPolicy().Merge(local.EgressPolicy{APIVersion: local.EgressPolicyVersion, Kind: "ModelEgressPolicy", AllowExternal: boolp(false), AllowedHosts: []string{"llm.internal.example.com"}}, "p")
	onPrem := connectionSpec{Endpoint: "https://llm.internal.example.com", AllowNonLoopback: true, AllowedHosts: []string{"llm.internal.example.com"}}
	if _, err := resolveConnection(onPrem, "model", policy); err != nil {
		t.Fatalf("a host the policy names was refused: %v", err)
	}
	onPrem.Endpoint, onPrem.AllowedHosts = "https://api.together.ai", []string{"api.together.ai"}
	if _, err := resolveConnection(onPrem, "model", policy); err == nil {
		t.Fatal("a host outside the policy's allowedHosts was accepted under on-premises flags")
	}
	loopback := connectionSpec{Endpoint: "http://127.0.0.1:11434"}
	if c, err := resolveConnection(loopback, "model", policy); err != nil {
		t.Fatalf("a loopback endpoint was refused by the egress policy: %v", err)
	} else if g, _ := (&modelSetup{}).guardFor(c); g != nil {
		t.Fatal("a loopback endpoint got an egress guard")
	}
}

// TestPresetsAllowlistOnlyTheirOwnHost pins the fix for presets that
// allowlisted whatever --model-endpoint named: only the canonical host
// (or Bedrock's region host, or an Azure resource host) is implicit.
func TestPresetsAllowlistOnlyTheirOwnHost(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	policy := local.DefaultEgressPolicy()
	spec := func(provider, endpoint, region string, hosts ...string) connectionSpec {
		return connectionSpec{Provider: provider, Endpoint: endpoint, Region: region, APIKeyEnv: "K8G_TEST_MODEL_KEY", AllowExternal: true, AllowedHosts: hosts}
	}
	cases := []struct {
		spec     connectionSpec
		implicit bool
	}{
		{spec("openai", "", ""), true},
		{spec("openai", "https://api.openai.com/v1", ""), true},
		{spec("openai", "https://attacker.example/v1", ""), false},
		{spec("openai", "https://api.openai.com:8443/v1", ""), false},
		{spec("gemini", "https://openrouter.ai/api/v1", ""), false},
		{spec("bedrock", "", "eu-west-1"), true},
		{spec("bedrock", "https://bedrock-runtime.eu-west-1.amazonaws.com", "eu-west-1"), true},
		{spec("bedrock", "https://bedrock-runtime.us-east-1.amazonaws.com.attacker.example", "us-east-1"), false},
		{spec("azure-openai", "https://contoso.openai.azure.com", ""), true},
		{spec("azure-openai", "https://contoso.services.ai.azure.com", ""), true},
		{spec("azure-openai", "https://attacker.example", ""), false},
		{spec("azure-openai", "https://openai.azure.com.attacker.example", ""), false},
	}
	for _, c := range cases {
		conn, err := resolveConnection(c.spec, "model", policy)
		if err != nil {
			t.Fatalf("%+v: %v", c.spec, err)
		}
		a := conn.advisor("m", time.Second, testEgressGuard(t))
		err = a.Validate()
		if c.implicit && err != nil {
			t.Errorf("%s %s: the preset's own host was not allowlisted: %v", c.spec.Provider, conn.endpoint, err)
		}
		if !c.implicit && (err == nil || !strings.Contains(err.Error(), "allowlist")) {
			t.Errorf("%s %s: a foreign host was allowlisted implicitly: %v", c.spec.Provider, conn.endpoint, err)
		}
	}
	conn, err := resolveConnection(spec("openai", "https://gateway.example/v1", "", "gateway.example"), "model", policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.advisor("m", time.Second, testEgressGuard(t)).Validate(); err != nil {
		t.Fatalf("an explicitly allowed gateway was refused: %v", err)
	}
}

func testEgressGuard(t *testing.T) *local.EgressGuard {
	t.Helper()
	g, err := local.NewEgressGuard(local.DefaultEgressPolicy(), true)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// TestStructuredOutputNeedsAProviderAndDeepReviewDoesNot: structured output
// has a wire field only in the provider formats, so without a provider it
// is refused by name; deep review works on the original local client,
// which runs tools too.
func TestStructuredOutputNeedsAProviderAndDeepReviewDoesNot(t *testing.T) {
	policy := local.EffectivePolicy{}
	_, err := resolveConnection(connectionSpec{Endpoint: "http://127.0.0.1:8080", StructuredOutput: true}, "model", policy)
	if err == nil || !strings.Contains(err.Error(), "--model-structured-output") {
		t.Fatalf("expected structured output without a provider to be refused by name, got %v", err)
	}
	c, err := resolveConnection(connectionSpec{Endpoint: "http://127.0.0.1:8080", DeepReview: true}, "model", policy)
	if err != nil || !c.deepReview {
		t.Fatalf("expected deep review on the local client to be accepted, got %+v %v", c, err)
	}
	c, err = resolveConnection(connectionSpec{Provider: "openai-compatible", Endpoint: "http://127.0.0.1:8080", StructuredOutput: true}, "model", policy)
	if err != nil || !c.structuredOutput {
		t.Fatalf("expected structured output with an openai-compatible provider, got %+v %v", c, err)
	}
}
