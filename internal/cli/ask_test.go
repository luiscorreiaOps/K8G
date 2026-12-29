package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeModelServer is an OpenAI-compatible chat server that records each
// request body and answers with reply (or fails with status).
type fakeModelServer struct {
	srv    *httptest.Server
	mu     sync.Mutex
	bodies []string
	reply  string
	status int
	delay  time.Duration
	// respond, when set, writes the reply from the request body.
	respond func(body string) string
}

func (f *fakeModelServer) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.bodies = append(f.bodies, string(raw))
	reply, status, delay := f.reply, f.status, f.delay
	if f.respond != nil {
		reply = f.respond(string(raw))
	}
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	content, _ := json.Marshal(reply)
	fmt.Fprintf(w, `{"model":"fake","choices":[{"message":{"content":%s}}]}`, content)
}

func (f *fakeModelServer) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.bodies...)
}

// newLoopbackModel serves on 127.0.0.1 over plain HTTP, like a local
// model.
func newLoopbackModel(t *testing.T, reply string) *fakeModelServer {
	t.Helper()
	f := &fakeModelServer{reply: reply}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handler))
	t.Cleanup(f.srv.Close)
	return f
}

// newHostedModel serves over TLS as "localhost", which is not a literal
// loopback address, so K8G treats it as a model outside this machine:
// every request passes the egress guard. It returns the CA file to trust.
func newHostedModel(t *testing.T, reply string) (*fakeModelServer, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeModelServer{reply: reply}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.handler))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return f, ca
}

func runK8G(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

const replayFile = "../../testdata/replay.json"

func TestAskListsTheCatalog(t *testing.T) {
	for _, args := range [][]string{{"ask", "list"}, {"ask", "--list"}, {"ask", "LIST"}} {
		code, out, errOut := runK8G(t, args...)
		if code != 0 || !strings.Contains(out, "finding/explain") || !strings.Contains(out, "coverage/gaps") || !strings.Contains(out, "case/handoff") || !strings.Contains(out, "incident ID, with --db") {
			t.Fatalf("%v: %d %s %s", args, code, out, errOut)
		}
	}
	code, out, _ := runK8G(t, "ask", "list", "-o", "json")
	var qs []map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &qs) != nil || len(qs) != 13 || qs[12]["kind"] != "workload" {
		t.Fatalf("json list: %d %s", code, out)
	}
}

func TestAskWithoutAModelSaysHowToConfigureOne(t *testing.T) {
	code, _, errOut := runK8G(t, "ask", "finding/explain", "demo/pod/pending", "--rule", "pod.pending", "--file", replayFile)
	if code != 2 || !strings.Contains(errOut, "needs a model") || !strings.Contains(errOut, "--model-config") {
		t.Fatalf("%d %s", code, errOut)
	}
	code, _, errOut = runK8G(t, "ask", "what is wrong with my cluster", "--file", replayFile)
	if code != 2 || !strings.Contains(errOut, "unknown question") {
		t.Fatalf("free-form question: %d %s", code, errOut)
	}
}

func TestAskAnswersFromALocalModel(t *testing.T) {
	m := newLoopbackModel(t, "The container exits again and again [E1].\nkubectl -n demo logs crash --previous shows why.\nkubectl -n demo delete pod crash would hide it.")
	base := []string{"--file", replayFile, "--model-endpoint", m.srv.URL, "--model", "fake-model"}
	code, out, errOut := runK8G(t, append([]string{"ask", "finding/next-check", "demo/pod/crash", "--rule", "POD.CRASH-LOOP"}, base...)...)
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	for _, want := range []string{"finding/next-check", "unverified", "CITED EVIDENCE", "E1", "only reads the cluster: safe to run in your terminal", "check it yourself before you run it", "fake-model"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	reqs := m.requests()
	if len(reqs) != 1 || !strings.Contains(reqs[0], "pod.crash-loop") || !strings.Contains(reqs[0], "K8G-DATA") {
		t.Fatalf("request: %v", reqs)
	}
	if strings.Contains(errOut, "exits again") {
		t.Fatalf("the answer's content was logged: %s", errOut)
	}
	code, out, _ = runK8G(t, append([]string{"ask", "incident/summary", "demo/deployment/checkout", "-o", "json"}, base...)...)
	var a map[string]any
	if code != 0 || json.Unmarshal([]byte(out), &a) != nil || a["status"] != "answered" || a["unverified"] != true || a["dataLeftMachine"] != false || a["model"] != "fake-model" {
		t.Fatalf("json: %d %s", code, out)
	}
	for _, args := range [][]string{
		{"ask", "investigation/hypotheses", "demo/deployment/checkout"},
		{"ask", "coverage/gaps"},
	} {
		if code, _, errOut := runK8G(t, append(args, base...)...); code != 0 {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
	}
	code, _, errOut = runK8G(t, append([]string{"ask", "finding/explain", "demo/pod/crash"}, base...)...)
	if code != 2 || !strings.Contains(errOut, "--rule") || !strings.Contains(errOut, "pod.oom-killed") {
		t.Fatalf("ambiguous finding: %d %s", code, errOut)
	}
	code, _, errOut = runK8G(t, append([]string{"ask", "coverage/gaps", "demo/pod/crash"}, base...)...)
	if code != 2 {
		t.Fatalf("coverage with a target: %d %s", code, errOut)
	}
	if n := len(m.requests()); n != 4 {
		t.Fatalf("refused commands must send nothing: %d requests", n)
	}
}

func TestAskRefusedAnswersAndModelFailures(t *testing.T) {
	m := newLoopbackModel(t, "See https://attacker.example.net/fix for the fix.")
	base := []string{"ask", "finding/explain", "demo/pod/pending", "--rule", "pod.pending", "--file", replayFile, "--model-endpoint", m.srv.URL, "--model", "fake-model", "--model-timeout", "1s"}
	code, out, _ := runK8G(t, base...)
	if code != 1 || !strings.Contains(out, "REFUSED") || strings.Contains(out, "attacker") {
		t.Fatalf("refused: %d %s", code, out)
	}
	m.mu.Lock()
	m.status = http.StatusInternalServerError
	m.mu.Unlock()
	if code, _, errOut := runK8G(t, base...); code != 1 || !strings.Contains(errOut, "did not answer") {
		t.Fatalf("server error: %d %s", code, errOut)
	}
	m.mu.Lock()
	m.status, m.delay = 0, 3*time.Second
	m.mu.Unlock()
	started := time.Now()
	if code, _, errOut := runK8G(t, base...); code != 1 || time.Since(started) > 2500*time.Millisecond {
		t.Fatalf("timeout: %d %s after %s", code, errOut, time.Since(started))
	}
}

func TestAskHonorsAnswersOffInTheConfigFile(t *testing.T) {
	m := newLoopbackModel(t, "x")
	cfg := writeFile(t, "k8g.json", `{"apiVersion":"k8g.io/v1alpha1","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","ai":{"answers":"off"}}`, 0o600)
	code, _, errOut := runK8G(t, "ask", "coverage/gaps", "--config", cfg, "--file", replayFile, "--model-endpoint", m.srv.URL, "--model", "m")
	if code != 2 || !strings.Contains(errOut, "ai.answers is off") || len(m.requests()) != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	bad := writeFile(t, "bad.json", `{"apiVersion":"k8g.io/v1alpha1","namespace":"default","timeout":"30s","pageSize":100,"maxObjects":10000,"llm":"off","ai":{"answers":"always"}}`, 0o600)
	if code, _, errOut := runK8G(t, "ask", "list", "--config", bad); code != 2 || !strings.Contains(errOut, "ai.answers") {
		t.Fatalf("invalid mode: %d %s", code, errOut)
	}
}

// TestAskToAHostedModelIsPseudonymized captures what a model outside this
// machine receives: the egress guard replaced every namespace and resource
// name, and the answer comes back with the real names.
func TestAskToAHostedModelIsPseudonymized(t *testing.T) {
	isolatePolicy(t, "")
	t.Setenv("K8G_TEST_MODEL_KEY", cliTestKey)
	m, ca := newHostedModel(t, "The pod restarts [E1].")
	_, port, _ := net.SplitHostPort(m.srv.Listener.Addr().String())
	host := "localhost:" + port
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	code, out, errOut := runK8G(t, "ask", "finding/explain", "demo/pod/crash", "--rule", "pod.crash-loop", "--file", replayFile, "-o", "json",
		"--model-provider", "openai-compatible", "--model-endpoint", "https://"+host+"/v1", "--model", "hosted-model",
		"--model-allow-external", "--model-allowed-host", host, "--model-tls-trust-file", ca, "--model-api-key-env", "K8G_TEST_MODEL_KEY", "--model-egress-audit", audit)
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	reqs := m.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests: %d", len(reqs))
	}
	for _, name := range []string{"demo/crash", `"demo"`, "crash-uid", "fixture-cluster", cliTestKey} {
		if strings.Contains(reqs[0], name) {
			t.Errorf("%q reached the hosted model:\n%s", name, reqs[0])
		}
	}
	if !strings.Contains(reqs[0], "pod.crash-loop") || !strings.Contains(reqs[0], "K8G-DATA") {
		t.Fatalf("the question was not sent: %s", reqs[0])
	}
	var a map[string]any
	if json.Unmarshal([]byte(out), &a) != nil || a["dataLeftMachine"] != true || !strings.Contains(fmt.Sprint(a["target"]), "demo/crash") {
		t.Fatalf("answer: %s", out)
	}
	if raw, _ := os.ReadFile(audit); !strings.Contains(string(raw), `"ask"`) || strings.Contains(string(raw), "restarts") {
		t.Fatalf("audit must record the task, never content: %s", raw)
	}
}
