package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/routine"
	"k8s.io/client-go/rest"
)

func rulesFile(t *testing.T, f localrules.File) string {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func doctorRule(id, created, expires string) localrules.Rule {
	v := "Pending"
	return localrules.Rule{ID: id, Description: "Pods pending", Severity: "warning", Created: created, Expires: expires,
		Match: localrules.Match{Kind: "Pod"}, When: []localrules.Condition{{Field: "phase", Op: localrules.OpEq, Value: &v}},
		Explanation: "Pods are pending.", NextSteps: []string{"Check the scheduler."}}
}

// The local rules check loads the file like a scan and, with a snapshot,
// reports rules a scan would silently skip.
func TestDoctorLocalRules(t *testing.T) {
	now := time.Now()
	if c := checkLocalRules("", nil, now); c.Status != doctorNotConfigured {
		t.Fatalf("%+v", c)
	}
	if c := checkLocalRules(filepath.Join(t.TempDir(), "missing.json"), nil, now); c.Status != doctorFail || c.Fix == "" {
		t.Fatalf("missing file: %+v", c)
	}
	path := rulesFile(t, localrules.File{SchemaVersion: localrules.SchemaVersion, Rules: []localrules.Rule{doctorRule("local.ok", time.Now().UTC().AddDate(0, 0, -1).Format(time.RFC3339), time.Now().UTC().AddDate(0, 0, 90).Format(time.RFC3339)), doctorRule("local.old", "2026-06-01T00:00:00Z", "2026-07-01T00:00:00Z")}})
	if c := checkLocalRules(path, nil, now); c.Status != doctorOK || !strings.Contains(c.Detail, "2 rule(s)") || !strings.Contains(c.Detail, "not evaluated") {
		t.Fatalf("without a snapshot: %+v", c)
	}
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: "c", Namespace: "*", CollectedAt: now}
	c := checkLocalRules(path, &b, now)
	if c.Status != doctorWarn || !strings.Contains(c.Detail, "1 expired (local.old)") || c.Fix == "" {
		t.Fatalf("expired rule not reported: %+v", c)
	}
	pinned := rulesFile(t, localrules.File{SchemaVersion: localrules.SchemaVersion, Cluster: "another-cluster", Rules: []localrules.Rule{doctorRule("local.ok", time.Now().UTC().AddDate(0, 0, -1).Format(time.RFC3339), time.Now().UTC().AddDate(0, 0, 90).Format(time.RFC3339))}})
	if c := checkLocalRules(pinned, &b, now); c.Status != doctorWarn || !strings.Contains(c.Detail, "every rule is pinned to another cluster") {
		t.Fatalf("pinned file not reported: %+v", c)
	}
}

// The learned pack check reads each pack like a scan and warns on an old
// generation.
func TestDoctorLearnedPack(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Hour)
	if got := checkLearnedPacks(ctx, &learnedFlags{}, nil, now); len(got) != 1 || got[0].Status != doctorNotConfigured {
		t.Fatalf("%+v", got)
	}
	root := filepath.Join(t.TempDir(), "pack")
	var pts []routine.Point
	for at := now.AddDate(0, 0, -28); at.Before(now); at = at.Add(time.Hour) {
		v := 0.0
		if at.Hour() == 8 {
			v = 5
		}
		pts = append(pts, routine.Point{At: at, Value: v})
	}
	s, err := routine.Learn("s1", pts, time.UTC)
	if err != nil {
		t.Fatal(err)
	}
	dir, n, _ := learn.NextDir(root)
	created := now.AddDate(0, 0, -45)
	if err := learnedpack.Write(dir, learnedpack.Contents{Generation: n, CreatedAt: created, K8GVersion: "t",
		Routines: &routine.File{SchemaVersion: routine.SchemaVersion, TimeZone: "UTC", LearnedAt: created, From: created.AddDate(0, 0, -28), To: created, Series: []routine.Series{s}}}); err != nil {
		t.Fatal(err)
	}
	l := &learnedFlags{dirs: []string{root}, mode: "on", decl: &learnedDecl{}}
	got := checkLearnedPacks(ctx, l, nil, now)
	if len(got) != 1 || got[0].Status != doctorWarn || !strings.Contains(got[0].Detail, "generation 1") || !strings.Contains(got[0].Detail, "not rebuilt for") {
		t.Fatalf("stale pack: %+v", got)
	}
	l = &learnedFlags{dirs: []string{filepath.Join(t.TempDir(), "none")}, mode: "on", decl: &learnedDecl{}}
	if got := checkLearnedPacks(ctx, l, nil, now); got[0].Status != doctorFail || got[0].Fix == "" {
		t.Fatalf("missing pack: %+v", got)
	}
	t.Setenv(learnedOffEnv, "off")
	l = &learnedFlags{dirs: []string{root}, mode: "on", decl: &learnedDecl{}}
	if got := checkLearnedPacks(ctx, l, nil, now); got[0].Status != doctorOK || !strings.Contains(got[0].Detail, "turned off") {
		t.Fatalf("off: %+v", got)
	}
}

func TestDoctorExternalAnalyzersConfiguration(t *testing.T) {
	ctx := context.Background()
	if got := checkExternalAnalyzers(ctx, &externalAnalyzerFlags{}); len(got) != 1 || got[0].Status != doctorNotConfigured {
		t.Fatalf("%+v", got)
	}
	bad := &externalAnalyzerFlags{exec: []string{"x=relative/path"}, timeout: 10 * time.Second, maxFindings: 10, concurrency: 1, maxSeverity: "critical"}
	if got := checkExternalAnalyzers(ctx, bad); len(got) != 1 || got[0].Status != doctorFail || got[0].Fix == "" {
		t.Fatalf("bad flags: %+v", got)
	}
}

// /status needs the webhook's token or a client certificate; doctor sends
// the token it is given and explains a 403.
func TestDoctorGuardianWebhookStatusAuth(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "status.token")
	if err := localapi.GenerateToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	token, err := localapi.LoadToken(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"mode":"shadow","policyVersion":"v1","ruleCount":2}`)
	}))
	defer srv.Close()
	ctx := context.Background()
	c := checkGuardianWebhook(ctx, srv.URL, "", true, guardianStatusAuth{})
	if c.Status != doctorFail || !strings.Contains(c.Fix, "--guardian-webhook-token-file") {
		t.Fatalf("403 not explained: %+v", c)
	}
	if c := checkGuardianWebhook(ctx, srv.URL, "", true, guardianStatusAuth{tokenFile: tokenFile}); c.Status != doctorOK {
		t.Fatalf("with the token: %+v", c)
	}
	if c := checkGuardianWebhook(ctx, srv.URL, "", true, guardianStatusAuth{certFile: "x"}); c.Status != doctorFail || !strings.Contains(c.Detail, "together") {
		t.Fatalf("cert without key: %+v", c)
	}
}

// An API server that does not answer the version request fails the
// connection at once; the full collection is not attempted.
func TestDoctorClusterSkipsCollectionWhenTheAPIDoesNotAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	collected := false
	checks, _, ok := doctorCluster(context.Background(), func(context.Context) (domain.Bundle, error) {
		collected = true
		return domain.Bundle{}, nil
	}, func() (*rest.Config, string, error) { return &rest.Config{Host: srv.URL}, "", nil })
	if ok || collected {
		t.Fatalf("collection ran against an API server that does not answer (ok=%v collected=%v)", ok, collected)
	}
	if checks[0].Name != "cluster-connection" || checks[0].Status != doctorFail || checks[2].Status != doctorSkipped {
		t.Fatalf("%+v", checks)
	}
}
