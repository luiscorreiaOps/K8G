package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/store"
)

func TestDoctorChecksNotConfiguredByDefault(t *testing.T) {
	ctx := context.Background()
	for _, got := range []doctorCheck{
		checkModelEndpoint(ctx, "", "", false, nil, ""),
		checkLoki(ctx, ""),
		checkPrometheus(ctx, ""),
		checkTempo(ctx, ""),
		checkGuardianWebhook(ctx, "", "", false),
		checkExecGateway(ctx, "", "", false),
		checkIncidentsDB(""),
		checkVault("", ""),
		checkAuditChain(""),
	} {
		if got.Status != doctorNotConfigured {
			t.Fatalf("%s: expected not_configured, got %s (%s)", got.Name, got.Status, got.Detail)
		}
	}
}

func TestDoctorModelEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"content":"A"}}]}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkModelEndpoint(ctx, srv.URL, "demo-model", false, nil, ""); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkModelEndpoint(ctx, srv.URL, "", false, nil, ""); got.Status != doctorFail {
		t.Fatalf("--model-endpoint without --model should fail, got %s", got.Status)
	}
	if got := checkModelEndpoint(ctx, "http://127.0.0.1:1", "demo-model", false, nil, ""); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorLoki(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"success","data":{"resultType":"streams","result":[]}}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkLoki(ctx, srv.URL); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkLoki(ctx, "http://127.0.0.1:1"); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorPrometheus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"status":"success","data":{"resultType":"scalar","result":[0,"1"]}}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkPrometheus(ctx, srv.URL); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkPrometheus(ctx, "http://127.0.0.1:1"); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorTempo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"traces":[]}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkTempo(ctx, srv.URL); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkTempo(ctx, "http://127.0.0.1:1"); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorGuardianWebhook(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			w.WriteHeader(404)
			return
		}
		fmt.Fprint(w, `{"mode":"enforce","policyVersion":"v1","ruleCount":3,"policyLoadFailing":false}`)
	}))
	defer srv.Close()
	ctx := context.Background()

	if got := checkGuardianWebhook(ctx, srv.URL, "", true); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkGuardianWebhook(ctx, srv.URL, "", false); got.Status != doctorFail {
		t.Fatalf("without --ca or --insecure-skip-verify should fail, got %s", got.Status)
	}
	if !strings.Contains(checkGuardianWebhook(ctx, srv.URL, "", false).Detail, "insecure-skip-verify") {
		t.Fatal("expected detail to mention the required escape hatch")
	}
}

func TestDoctorGuardianWebhookPolicyLoadFailing(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"mode":"enforce","policyVersion":"v1","ruleCount":0,"policyLoadFailing":true}`)
	}))
	defer srv.Close()
	if got := checkGuardianWebhook(context.Background(), srv.URL, "", true); got.Status != doctorFail {
		t.Fatalf("policyLoadFailing should fail, got %s", got.Status)
	}
}

func TestDoctorExecGateway(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer srv.Close()
	ctx := context.Background()

	// An unauthenticated 401 still counts as reachable: this check only
	// confirms the process is up and speaking HTTPS, never sends
	// credentials.
	if got := checkExecGateway(ctx, srv.URL, "", true); got.Status != doctorOK {
		t.Fatalf("expected ok (reachable despite 401), got %s (%s)", got.Status, got.Detail)
	}
	if got := checkExecGateway(ctx, "https://127.0.0.1:1", "", true); got.Status != doctorFail {
		t.Fatalf("unreachable endpoint should fail, got %s", got.Status)
	}
}

func TestDoctorIncidentsDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "incidents.db")
	if got := checkIncidentsDB(path); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
}

func TestDoctorVault(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "vault.key")
	if err := store.NewVaultKey(keyFile); err != nil {
		t.Fatal(err)
	}
	if got := checkVault(keyFile, ""); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkVault(keyFile, dir); got.Status != doctorOK {
		t.Fatalf("expected ok verifying an empty vault dir, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkVault(filepath.Join(dir, "missing.key"), ""); got.Status != doctorFail {
		t.Fatalf("missing key file should fail, got %s", got.Status)
	}
}

func TestDoctorAuditChain(t *testing.T) {
	policyPath := remediationAuthorityFixture(t)
	if got := checkAuditChain(policyPath); got.Status != doctorOK {
		t.Fatalf("expected ok, got %s (%s)", got.Status, got.Detail)
	}
	if got := checkAuditChain(filepath.Join(t.TempDir(), "missing.json")); got.Status != doctorFail {
		t.Fatalf("missing policy file should fail, got %s", got.Status)
	}
}
