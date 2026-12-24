package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/elasticsearch"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"github.com/spf13/cobra"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"
)

const (
	doctorOK            = "ok"
	doctorFail          = "fail"
	doctorNotConfigured = "not_configured"
	// doctorWarn reports a working installation with something worth
	// attention; it does not affect the exit code.
	doctorWarn = "warn"
	// doctorSkipped marks a check that depends on another failing check.
	doctorSkipped = "skipped"
)

// doctorCheck is one named check's result. An unconfigured dependency is
// not_configured; only a configured dependency that misbehaves is "fail",
// and only failures affect doctorCommand's exit code.
type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	// Fix tells the user what to change when Status is fail or warn.
	Fix string `json:"fix,omitempty"`
}

// doctorTLSClient requires an https:// origin and either a CA file or the
// explicit --insecure-skip-verify flag; there is no silent default.
func doctorTLSClient(endpoint, caFile string, insecure bool, timeout time.Duration) (*http.Client, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("endpoint must be an https:// URL")
	}
	tlsConfig := &tls.Config{}
	switch {
	case caFile != "":
		cfg, err := servetls.TrustConfig(caFile)
		if err != nil {
			return nil, err
		}
		tlsConfig = cfg
	case insecure:
		tlsConfig.InsecureSkipVerify = true // #nosec G402 -- only with an explicit *-insecure-skip-verify flag
	default:
		return nil, errors.New("requires a --ca file (preferred) or the explicit --insecure-skip-verify escape hatch")
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tlsConfig}}, nil
}

// checkModelEndpoint sends one fixed reachability prompt. A non-loopback
// endpoint gets setup's egress guard like any other request, so the
// policy, dry run and audit apply to the check too.
func checkModelEndpoint(ctx context.Context, setup *modelSetup, endpoint, model string, allowNonLoopback bool, allowedHosts []string, tlsTrustFile string) doctorCheck {
	if endpoint == "" && model == "" {
		return doctorCheck{Name: "model-endpoint", Status: doctorNotConfigured, Detail: "--model-endpoint/--model not set"}
	}
	if endpoint == "" || model == "" {
		return doctorCheck{Name: "model-endpoint", Status: doctorFail, Detail: "requires both --model-endpoint and --model"}
	}
	advisor := local.Advisor{Endpoint: endpoint, Model: model, Timeout: 10 * time.Second, AllowNonLoopback: allowNonLoopback, AllowedHosts: allowedHosts, TLSTrustFile: tlsTrustFile}
	if local.NeedsEgressGuard(endpoint) {
		g, err := setup.egressGuard()
		if err != nil {
			return doctorCheck{Name: "model-endpoint", Status: doctorFail, Detail: err.Error()}
		}
		advisor.Guard = g
	}
	answer, err := advisor.Choose(ctx, "Reachability check: reply with the letter that is simply a placeholder choice.", []string{"A", "B"})
	if err != nil {
		return doctorCheck{Name: "model-endpoint", Status: doctorFail, Detail: err.Error()}
	}
	return doctorCheck{Name: "model-endpoint", Status: doctorOK, Detail: fmt.Sprintf("model %q responded (%s)", model, answer)}
}

func checkLoki(ctx context.Context, endpoint string, hf *probeHeaderFlags) doctorCheck {
	if endpoint == "" {
		if _, err := hf.resolve(""); err != nil {
			return doctorCheck{Name: "loki", Status: doctorFail, Detail: err.Error()}
		}
		return doctorCheck{Name: "loki", Status: doctorNotConfigured, Detail: "--loki-endpoint not set"}
	}
	c, err := loki.New(endpoint, 10*time.Second)
	if err != nil {
		return doctorCheck{Name: "loki", Status: doctorFail, Detail: err.Error()}
	}
	if c.Headers, err = hf.resolve(endpoint); err != nil {
		return doctorCheck{Name: "loki", Status: doctorFail, Detail: err.Error()}
	}
	// The labels endpoint works on every Loki version; Loki 3.x rejects an
	// instant log query.
	if _, err := c.Labels(ctx); err != nil {
		return doctorCheck{Name: "loki", Status: doctorFail, Detail: "cannot query Loki: " + err.Error()}
	}
	return doctorCheck{Name: "loki", Status: doctorOK, Detail: "reachable"}
}

func checkPrometheus(ctx context.Context, endpoint string, hf *probeHeaderFlags) doctorCheck {
	if endpoint == "" {
		if _, err := hf.resolve(""); err != nil {
			return doctorCheck{Name: "prometheus", Status: doctorFail, Detail: err.Error()}
		}
		return doctorCheck{Name: "prometheus", Status: doctorNotConfigured, Detail: "--prometheus-endpoint not set"}
	}
	c, err := prometheus.New(endpoint, 10*time.Second)
	if err != nil {
		return doctorCheck{Name: "prometheus", Status: doctorFail, Detail: err.Error()}
	}
	if c.Headers, err = hf.resolve(endpoint); err != nil {
		return doctorCheck{Name: "prometheus", Status: doctorFail, Detail: err.Error()}
	}
	if _, err := c.Query(ctx, "1", time.Now()); err != nil {
		return doctorCheck{Name: "prometheus", Status: doctorFail, Detail: "cannot query Prometheus: " + err.Error()}
	}
	return doctorCheck{Name: "prometheus", Status: doctorOK, Detail: "reachable"}
}

func checkTempo(ctx context.Context, endpoint string, hf *probeHeaderFlags) doctorCheck {
	if endpoint == "" {
		if _, err := hf.resolve(""); err != nil {
			return doctorCheck{Name: "tempo", Status: doctorFail, Detail: err.Error()}
		}
		return doctorCheck{Name: "tempo", Status: doctorNotConfigured, Detail: "--tempo-endpoint not set"}
	}
	c, err := tempo.New(endpoint, 10*time.Second)
	if err != nil {
		return doctorCheck{Name: "tempo", Status: doctorFail, Detail: err.Error()}
	}
	if c.Headers, err = hf.resolve(endpoint); err != nil {
		return doctorCheck{Name: "tempo", Status: doctorFail, Detail: err.Error()}
	}
	now := time.Now()
	if _, err := c.Search(ctx, "{}", now.Add(-5*time.Minute), now, 1); err != nil {
		return doctorCheck{Name: "tempo", Status: doctorFail, Detail: "cannot query Tempo: " + err.Error()}
	}
	return doctorCheck{Name: "tempo", Status: doctorOK, Detail: "reachable"}
}

func checkElasticsearch(ctx context.Context, endpoint, index string, hf *probeHeaderFlags) doctorCheck {
	if endpoint == "" {
		if _, err := hf.resolve(""); err != nil {
			return doctorCheck{Name: "elasticsearch", Status: doctorFail, Detail: err.Error()}
		}
		return doctorCheck{Name: "elasticsearch", Status: doctorNotConfigured, Detail: "--elasticsearch-endpoint not set"}
	}
	if index == "" {
		return doctorCheck{Name: "elasticsearch", Status: doctorFail, Detail: "--elasticsearch-endpoint set without --elasticsearch-index"}
	}
	c, err := elasticsearch.New(endpoint, index, 10*time.Second)
	if err != nil {
		return doctorCheck{Name: "elasticsearch", Status: doctorFail, Detail: err.Error()}
	}
	if c.Headers, err = hf.resolve(endpoint); err != nil {
		return doctorCheck{Name: "elasticsearch", Status: doctorFail, Detail: err.Error()}
	}
	if _, err := c.Search(ctx, "*", time.Time{}, time.Time{}, 1); err != nil {
		return doctorCheck{Name: "elasticsearch", Status: doctorFail, Detail: "cannot query Elasticsearch: " + err.Error()}
	}
	return doctorCheck{Name: "elasticsearch", Status: doctorOK, Detail: "reachable"}
}

// checkJaeger uses GET /api/services, which needs no service name.
func checkJaeger(ctx context.Context, endpoint string, hf *probeHeaderFlags) doctorCheck {
	if endpoint == "" {
		if _, err := hf.resolve(""); err != nil {
			return doctorCheck{Name: "jaeger", Status: doctorFail, Detail: err.Error()}
		}
		return doctorCheck{Name: "jaeger", Status: doctorNotConfigured, Detail: "--jaeger-endpoint not set"}
	}
	c, err := jaeger.New(endpoint, 10*time.Second)
	if err != nil {
		return doctorCheck{Name: "jaeger", Status: doctorFail, Detail: err.Error()}
	}
	if c.Headers, err = hf.resolve(endpoint); err != nil {
		return doctorCheck{Name: "jaeger", Status: doctorFail, Detail: err.Error()}
	}
	if _, err := c.Services(ctx); err != nil {
		return doctorCheck{Name: "jaeger", Status: doctorFail, Detail: "cannot query Jaeger: " + err.Error()}
	}
	return doctorCheck{Name: "jaeger", Status: doctorOK, Detail: "reachable"}
}

// guardianStatusAuth is how doctor authenticates to the webhook's
// /status: its --status-token-file, a client certificate signed by its
// --client-ca, or both.
type guardianStatusAuth struct {
	tokenFile, certFile, keyFile string
}

func checkGuardianWebhook(ctx context.Context, endpoint, caFile string, insecure bool, auth guardianStatusAuth) doctorCheck {
	if endpoint == "" {
		return doctorCheck{Name: "guardian-webhook", Status: doctorNotConfigured, Detail: "--guardian-webhook-endpoint not set"}
	}
	client, err := doctorTLSClient(endpoint, caFile, insecure, 10*time.Second)
	if err != nil {
		return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: err.Error()}
	}
	if (auth.certFile == "") != (auth.keyFile == "") {
		return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: "--guardian-webhook-cert and --guardian-webhook-key must be set together"}
	}
	var token string
	if auth.tokenFile != "" {
		if token, err = localapi.LoadToken(auth.tokenFile); err != nil {
			return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: "cannot read --guardian-webhook-token-file: " + err.Error()}
		}
	}
	if auth.certFile != "" {
		cert, err := tls.LoadX509KeyPair(auth.certFile, auth.keyFile)
		if err != nil {
			return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: "cannot load --guardian-webhook-cert/--guardian-webhook-key: " + err.Error()}
		}
		if tr, ok := client.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
			tr.TLSClientConfig.Certificates = []tls.Certificate{cert}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(endpoint, "/")+"/status", nil)
	if err != nil {
		return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: "invalid --guardian-webhook-endpoint"}
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: "cannot reach webhook: " + err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: "webhook refused /status (403)",
			Fix: "The webhook serves /status only to callers it can authenticate: pass the token file it was started with (--status-token-file) as --guardian-webhook-token-file, or a client certificate signed by its --client-ca as --guardian-webhook-cert/--guardian-webhook-key. A webhook started with neither does not serve /status."}
	}
	if resp.StatusCode != http.StatusOK {
		return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: fmt.Sprintf("webhook returned status %d", resp.StatusCode)}
	}
	var s guardianwebhook.Status
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&s); err != nil {
		return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: "invalid status response: " + err.Error()}
	}
	detail := fmt.Sprintf("mode=%s policyVersion=%s rules=%d", s.Mode, s.PolicyVersion, s.RuleCount)
	if s.PolicyLoadFailing {
		return doctorCheck{Name: "guardian-webhook", Status: doctorFail, Detail: "policy load failing; " + detail}
	}
	return doctorCheck{Name: "guardian-webhook", Status: doctorOK, Detail: detail}
}

// checkExecGateway only checks that the gateway is up and speaking HTTPS.
// It sends no credentials, so any HTTP response, including 401, counts as
// reachable; only transport failures fail.
func checkExecGateway(ctx context.Context, endpoint, caFile string, insecure bool) doctorCheck {
	if endpoint == "" {
		return doctorCheck{Name: "exec-gateway", Status: doctorNotConfigured, Detail: "--exec-gateway-endpoint not set"}
	}
	client, err := doctorTLSClient(endpoint, caFile, insecure, 10*time.Second)
	if err != nil {
		return doctorCheck{Name: "exec-gateway", Status: doctorFail, Detail: err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(endpoint, "/")+"/", nil)
	if err != nil {
		return doctorCheck{Name: "exec-gateway", Status: doctorFail, Detail: "invalid --exec-gateway-endpoint"}
	}
	resp, err := client.Do(req)
	if err != nil {
		return doctorCheck{Name: "exec-gateway", Status: doctorFail, Detail: "cannot reach execution gateway: " + err.Error()}
	}
	defer resp.Body.Close()
	return doctorCheck{Name: "exec-gateway", Status: doctorOK, Detail: fmt.Sprintf("reachable (HTTP %d; credentials required for real requests, none were sent)", resp.StatusCode)}
}

// coverageDetail names up to five resources whose collection was not
// complete, with the reason when one was recorded.
func coverageDetail(status string, coverage []domain.Coverage) string {
	detail := "coverage=" + status
	var gaps []string
	for _, c := range coverage {
		if c.Status == "complete" {
			continue
		}
		resource := c.Resource
		if i := strings.LastIndex(resource, "Resource="); i >= 0 {
			resource = resource[i+len("Resource="):]
		}
		gap := resource + " " + c.Status
		if c.Reason != "" {
			gap += " (" + c.Reason + ")"
		}
		gaps = append(gaps, gap)
	}
	if len(gaps) == 0 {
		return detail
	}
	more := ""
	if len(gaps) > 5 {
		more = fmt.Sprintf(" and %d more", len(gaps)-5)
		gaps = gaps[:5]
	}
	return detail + "; incomplete: " + strings.Join(gaps, ", ") + more
}

// checkVersions reports the K8G build and the API server version.
func checkVersions(restCfg *rest.Config, connectErr error) doctorCheck {
	detail := fmt.Sprintf("k8g %s (commit %s)", Version, Commit)
	if connectErr != nil || restCfg == nil {
		return doctorCheck{Name: "versions", Status: doctorWarn, Detail: detail + "; Kubernetes version unavailable"}
	}
	dc, err := discovery.NewDiscoveryClientForConfig(restCfg)
	if err != nil {
		return doctorCheck{Name: "versions", Status: doctorWarn, Detail: detail + "; Kubernetes version unavailable"}
	}
	v, err := dc.ServerVersion()
	if err != nil {
		return doctorCheck{Name: "versions", Status: doctorWarn, Detail: detail + "; Kubernetes version unavailable: " + err.Error()}
	}
	return doctorCheck{Name: "versions", Status: doctorOK, Detail: detail + "; Kubernetes " + v.GitVersion}
}

// checkNetworkPolicyEnforcement reports whether the network plugin applies
// NetworkPolicy, which decides whether 'k8g reach' verdicts take effect.
func checkNetworkPolicyEnforcement(ctx context.Context, restCfg *rest.Config, connectErr error) doctorCheck {
	if connectErr != nil || restCfg == nil {
		return doctorCheck{Name: "networkpolicy-enforcement", Status: doctorWarn, Detail: "unknown: no cluster connection"}
	}
	client, err := dynamic.NewForConfig(restCfg)
	if err != nil {
		return doctorCheck{Name: "networkpolicy-enforcement", Status: doctorWarn, Detail: "unknown: " + err.Error()}
	}
	e := collector.DetectNetworkPolicyEnforcement(ctx, client)
	status := doctorOK
	if e.Status != "enforced" {
		status = doctorWarn
	}
	return doctorCheck{Name: "networkpolicy-enforcement", Status: status, Detail: e.Status + ": " + e.Source}
}

// checkJira verifies credentials and project access with a read-only GET.
func checkJira(ctx context.Context, url, project, issueType, credentialsFile string) doctorCheck {
	if url == "" && project == "" && credentialsFile == "" {
		return doctorCheck{Name: "jira", Status: doctorNotConfigured, Detail: "--notify-jira-url not set"}
	}
	jira, err := jiraFromFlags(url, project, issueType, credentialsFile)
	if err != nil {
		return doctorCheck{Name: "jira", Status: doctorFail, Detail: err.Error()}
	}
	if err := jira.SendTest(ctx); err != nil {
		return doctorCheck{Name: "jira", Status: doctorFail, Detail: err.Error()}
	}
	return doctorCheck{Name: "jira", Status: doctorOK, Detail: "project " + project + " reachable with the configured credentials"}
}

// checkServiceNow verifies credentials and incident table access with a
// read-only GET.
func checkServiceNow(ctx context.Context, o serviceNowOptions) doctorCheck {
	if o.url == "" && o.credentialsFile == "" {
		return doctorCheck{Name: "servicenow", Status: doctorNotConfigured, Detail: "--notify-servicenow-url not set"}
	}
	serviceNow, err := serviceNowFromFlags(o)
	if err != nil {
		return doctorCheck{Name: "servicenow", Status: doctorFail, Detail: err.Error()}
	}
	if err := serviceNow.SendTest(ctx); err != nil {
		return doctorCheck{Name: "servicenow", Status: doctorFail, Detail: err.Error()}
	}
	return doctorCheck{Name: "servicenow", Status: doctorOK, Detail: "incident table readable with the configured credentials"}
}

// checkPagerDuty validates the routing key file. PagerDuty has no
// read-only endpoint, so nothing is sent; 'k8g integrations test' sends a
// real test alert.
func checkPagerDuty(keyFile string) doctorCheck {
	if keyFile == "" {
		return doctorCheck{Name: "pagerduty", Status: doctorNotConfigured, Detail: "--notify-pagerduty-routing-key-file not set"}
	}
	if _, err := readPrivateSecret(keyFile); err != nil {
		return doctorCheck{Name: "pagerduty", Status: doctorFail, Detail: err.Error()}
	}
	return doctorCheck{Name: "pagerduty", Status: doctorOK, Detail: "routing key file valid (not sent; use 'k8g integrations test' to deliver a test alert)"}
}

func checkVault(keyFile, dir string) doctorCheck {
	if keyFile == "" {
		return doctorCheck{Name: "evidence-vault", Status: doctorNotConfigured, Detail: "--vault-key-file not set"}
	}
	key, err := store.LoadVaultKey(keyFile)
	if err != nil {
		return doctorCheck{Name: "evidence-vault", Status: doctorFail, Detail: err.Error()}
	}
	if dir == "" {
		return doctorCheck{Name: "evidence-vault", Status: doctorOK, Detail: "key present and valid"}
	}
	healthy, corrupt, err := store.VerifyVault(dir, key, "")
	if err != nil {
		return doctorCheck{Name: "evidence-vault", Status: doctorFail, Detail: "cannot verify --vault-dir: " + err.Error()}
	}
	if len(corrupt) > 0 {
		return doctorCheck{Name: "evidence-vault", Status: doctorFail, Detail: fmt.Sprintf("%d of %d bundle(s) failed verification", len(corrupt), len(healthy)+len(corrupt))}
	}
	return doctorCheck{Name: "evidence-vault", Status: doctorOK, Detail: fmt.Sprintf("key valid; %d bundle(s) verified", len(healthy))}
}

func checkAuditChain(policyPath string) doctorCheck {
	if policyPath == "" {
		return doctorCheck{Name: "audit-chain", Status: doctorNotConfigured, Detail: "--remediation-policy not set"}
	}
	var policy remediation.Policy
	if err := remediation.ReadPrivate(policyPath, &policy); err != nil {
		return doctorCheck{Name: "audit-chain", Status: doctorFail, Detail: err.Error()}
	}
	state, err := remediation.OpenState(policy)
	if err != nil {
		return doctorCheck{Name: "audit-chain", Status: doctorFail, Detail: err.Error()}
	}
	defer state.Close()
	count, err := state.VerifyChain()
	if err != nil {
		return doctorCheck{Name: "audit-chain", Status: doctorFail, Detail: fmt.Sprintf("chain broken after %d verified record(s): %s", count, err.Error())}
	}
	return doctorCheck{Name: "audit-chain", Status: doctorOK, Detail: fmt.Sprintf("%d record(s) verified", count)}
}

func renderDoctor(out io.Writer, checks []doctorCheck, format string) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(checks)
	}
	if format == "yaml" {
		raw, err := json.Marshal(checks)
		if err != nil {
			return err
		}
		raw, err = yaml.JSONToYAML(raw)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	// People read the table by status: what works, then what fails or
	// needs attention, then what was not checked. JSON and YAML keep the
	// check order for scripts.
	checks = slices.Clone(checks)
	slices.SortStableFunc(checks, func(a, b doctorCheck) int { return doctorRank(a.Status) - doctorRank(b.Status) })
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CHECK\tSTATUS\tDETAIL")
	var attention []doctorCheck
	for _, c := range checks {
		fmt.Fprintf(w, "%s\t%s\t%s\n", c.Name, c.Status, evidence.Safe(c.Detail))
		if c.Fix != "" {
			attention = append(attention, c)
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	// The table is tinted by the output writer; the summary below is
	// painted here with the same capabilities.
	var caps tui.Caps
	if tw, ok := out.(*tui.Writer); ok {
		caps = tw.Caps()
	}
	g := caps.G()
	if len(attention) == 0 {
		_, err := fmt.Fprintln(out, "\n"+caps.Paint(tui.OK, g.Check+" Everything configured is working."))
		return err
	}
	fmt.Fprintf(out, "\n%s\n", caps.Paint(tui.Strong, fmt.Sprintf("Needs attention (%d):", len(attention))))
	for i, c := range attention {
		mark, role := g.Cross, tui.Critical
		if c.Status != doctorFail {
			mark, role = "!", tui.Warning
		}
		fmt.Fprintf(out, "%d. %s %s %s: %s\n   %s %s\n", i+1, caps.Paint(role, mark), caps.Paint(tui.Strong, c.Name), caps.Paint(role, "["+c.Status+"]"), evidence.Safe(c.Detail), caps.Paint(tui.Keyword, "Fix:"), c.Fix)
	}
	return nil
}

// doctorRank orders table rows: ok, fail, warn, skipped, not_configured.
func doctorRank(status string) int {
	switch status {
	case doctorOK:
		return 0
	case doctorFail:
		return 1
	case doctorWarn:
		return 2
	case doctorSkipped:
		return 3
	case doctorNotConfigured:
		return 4
	}
	return 2
}

// doctorCommand checks the installation. Every dependency is optional and
// reported as not_configured when its flags are empty, so a minimal install
// exits 0.
func doctorCommand(out io.Writer, output *string, collect func(context.Context) (domain.Bundle, error), connect func() (*rest.Config, string, error), learnedConf *learnedDecl) *cobra.Command {
	var modelEndpoint, modelName, modelTLSTrustFile string
	var modelAllowNonLoopback bool
	var modelAllowedHosts []string
	var lokiEndpoint, prometheusEndpoint, tempoEndpoint string
	var elasticsearchEndpoint, elasticsearchIndex string
	var jaegerEndpoint string
	var headerFlags probeHeaderSet
	var guardianEndpoint, guardianCA string
	var guardianInsecure bool
	var gatewayEndpoint, gatewayCA string
	var gatewayInsecure bool
	var incidentsDB string
	var vaultKeyFile, vaultDir string
	var remediationPolicy string
	var jiraURL, jiraProject, jiraIssueType, jiraCredentialsFile, pagerDutyKeyFile string
	var serviceNowOpts serviceNowOptions
	egressSetup := &modelSetup{}
	var guardianAuth guardianStatusAuth
	var noProgress bool
	ext := &externalAnalyzerFlags{}
	ext.learned.decl = learnedConf
	cmd := &cobra.Command{Use: "doctor", Short: "Health-check this installation: API discovery/collection coverage plus every configured optional dependency", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		defer egressSetup.close()
		started := time.Now()
		// Every independent check runs at once; the cluster checks run in
		// order inside one step, and the checks that evaluate rules on the
		// collected snapshot run after it.
		steps := []doctorStep{
			{"cluster", nil},
			// Both model checks share the egress setup, so they run in turn.
			{"model", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkModelEndpoint(ctx, egressSetup, modelEndpoint, modelName, modelAllowNonLoopback, modelAllowedHosts, modelTLSTrustFile), checkModelEgress(egressSetup)}
			}},
			{"loki", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkLoki(ctx, lokiEndpoint, &headerFlags.loki)}
			}},
			{"prometheus", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkPrometheus(ctx, prometheusEndpoint, &headerFlags.prometheus)}
			}},
			{"tempo", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkTempo(ctx, tempoEndpoint, &headerFlags.tempo)}
			}},
			{"elasticsearch", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkElasticsearch(ctx, elasticsearchEndpoint, elasticsearchIndex, &headerFlags.elasticsearch)}
			}},
			{"jaeger", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkJaeger(ctx, jaegerEndpoint, &headerFlags.jaeger)}
			}},
			{"external-analyzers", func(ctx context.Context) []doctorCheck { return checkExternalAnalyzers(ctx, ext) }},
			{"guardian-webhook", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkGuardianWebhook(ctx, guardianEndpoint, guardianCA, guardianInsecure, guardianAuth)}
			}},
			{"exec-gateway", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkExecGateway(ctx, gatewayEndpoint, gatewayCA, gatewayInsecure)}
			}},
			{"incidents-db", func(context.Context) []doctorCheck { return []doctorCheck{checkIncidentsDB(incidentsDB)} }},
			{"evidence-vault", func(context.Context) []doctorCheck { return []doctorCheck{checkVault(vaultKeyFile, vaultDir)} }},
			{"audit-chain", func(context.Context) []doctorCheck { return []doctorCheck{checkAuditChain(remediationPolicy)} }},
			{"jira", func(ctx context.Context) []doctorCheck {
				return []doctorCheck{checkJira(ctx, jiraURL, jiraProject, jiraIssueType, jiraCredentialsFile)}
			}},
			{"servicenow", func(ctx context.Context) []doctorCheck { return []doctorCheck{checkServiceNow(ctx, serviceNowOpts)} }},
			{"pagerduty", func(context.Context) []doctorCheck { return []doctorCheck{checkPagerDuty(pagerDutyKeyFile)} }},
		}
		progress := doctorProgress(cmd, len(steps)+2, noProgress)
		defer progress.Stop()
		if progress != nil {
			// Log lines go above the animated line instead of through it.
			if prev := logx.From(ctx).SetOutput(progress); prev != nil {
				defer logx.From(ctx).SetOutput(prev)
			}
		}
		var b domain.Bundle
		var bundleOK bool
		steps[0].run = func(ctx context.Context) []doctorCheck {
			var checks []doctorCheck
			checks, b, bundleOK = doctorCluster(ctx, collect, connect)
			return checks
		}
		results := runDoctorSteps(ctx, steps, progress)
		// Rules from --local-rules and the learned packs are evaluated on
		// the collected snapshot, so they wait for it.
		var snapshot *domain.Bundle
		if bundleOK {
			snapshot = &b
		}
		now := time.Now()
		progress.Begin("local-rules")
		rules := checkLocalRules(ext.localRules, snapshot, now)
		progress.End("local-rules")
		progress.Begin("learned-pack")
		learned := checkLearnedPacks(ctx, &ext.learned, snapshot, now)
		progress.End("learned-pack")
		var checks []doctorCheck
		for i, r := range results {
			checks = append(checks, r...)
			if steps[i].name == "jaeger" {
				// Learning and local rules sit with the telemetry they
				// build on, before the integrations.
				checks = append(checks, rules)
				checks = append(checks, learned...)
			}
		}
		checks = withFixes(checks, b.Coverage)
		progress.Stop()
		if err := renderDoctor(out, checks, *output); err != nil {
			return fail(1, "cannot write output")
		}
		failed := 0
		for _, c := range checks {
			if c.Status == doctorFail {
				failed++
			}
		}
		if *output != "json" && *output != "yaml" {
			fmt.Fprintf(out, "Doctor ran %d checks in %s.\n", len(checks), time.Since(started).Round(10*time.Millisecond))
		}
		if failed > 0 {
			return fail(3, fmt.Sprintf("doctor found %d failing check(s)", failed))
		}
		return nil
	}}
	cmd.Flags().StringVar(&guardianAuth.tokenFile, "guardian-webhook-token-file", "", "Token file matching the webhook's --status-token-file, sent as a bearer token to GET /status")
	cmd.Flags().StringVar(&guardianAuth.certFile, "guardian-webhook-cert", "", "Client certificate signed by the webhook's --client-ca, for GET /status (with --guardian-webhook-key)")
	cmd.Flags().StringVar(&guardianAuth.keyFile, "guardian-webhook-key", "", "Private key of --guardian-webhook-cert")
	cmd.Flags().BoolVar(&noProgress, "no-progress", false, "Do not animate the progress line on a terminal's stderr (it is never shown when stderr is not a terminal)")
	ext.register(cmd)
	cmd.Flags().StringVar(&modelEndpoint, "model-endpoint", "", "Local model endpoint to probe with a trivial real A/B call (same shape as 'investigate'/'serve' --model-endpoint); omit to skip this check")
	cmd.Flags().StringVar(&modelName, "model", "", "Model name to probe at --model-endpoint")
	cmd.Flags().BoolVar(&modelAllowNonLoopback, "model-allow-nonloopback", false, "Allow --model-endpoint to be an on-premises HTTPS origin instead of literal loopback (requires --model-allowed-host)")
	cmd.Flags().StringArrayVar(&modelAllowedHosts, "model-allowed-host", nil, "Repeatable: an exact host:port --model-endpoint is permitted to be when --model-allow-nonloopback is set")
	cmd.Flags().StringVar(&modelTLSTrustFile, "model-tls-trust-file", "", "Optional CA/certificate (PEM) to trust for a non-loopback --model-endpoint")
	cmd.Flags().StringVar(&lokiEndpoint, "loki-endpoint", "", "Loki base URL to probe with a minimal query; omit to skip this check")
	cmd.Flags().StringVar(&prometheusEndpoint, "prometheus-endpoint", "", "Prometheus-compatible base URL to probe with a minimal query; omit to skip this check")
	cmd.Flags().StringVar(&tempoEndpoint, "tempo-endpoint", "", "Tempo base URL to probe with a minimal search; omit to skip this check")
	cmd.Flags().StringVar(&elasticsearchEndpoint, "elasticsearch-endpoint", "", "Elasticsearch base URL to probe with a minimal search; omit to skip this check")
	cmd.Flags().StringVar(&elasticsearchIndex, "elasticsearch-index", "", "Elasticsearch index (or pattern/alias) to search; required with --elasticsearch-endpoint")
	cmd.Flags().StringVar(&jaegerEndpoint, "jaeger-endpoint", "", "Jaeger query service base URL to probe with GET /api/services; omit to skip this check")
	headerFlags.register(cmd.Flags(), "loki", "prometheus", "tempo", "elasticsearch", "jaeger")
	cmd.Flags().StringVar(&guardianEndpoint, "guardian-webhook-endpoint", "", "Guardian webhook's https:// origin to query GET /status on; omit to skip this check")
	cmd.Flags().StringVar(&guardianCA, "guardian-webhook-ca", "", "CA certificate file to verify the Guardian webhook's TLS cert")
	cmd.Flags().BoolVar(&guardianInsecure, "guardian-webhook-insecure-skip-verify", false, "Skip TLS verification for --guardian-webhook-endpoint instead of supplying --guardian-webhook-ca")
	cmd.Flags().StringVar(&gatewayEndpoint, "exec-gateway-endpoint", "", "Execution gateway's https:// origin to check reachability of (no credentials sent); omit to skip this check")
	cmd.Flags().StringVar(&gatewayCA, "exec-gateway-ca", "", "CA certificate file to verify the execution gateway's TLS cert")
	cmd.Flags().BoolVar(&gatewayInsecure, "exec-gateway-insecure-skip-verify", false, "Skip TLS verification for --exec-gateway-endpoint instead of supplying --exec-gateway-ca")
	cmd.Flags().StringVar(&incidentsDB, "incidents-db", "", "Incident store SQLite file to open and schema-check; omit to skip this check")
	cmd.Flags().StringVar(&vaultKeyFile, "vault-key-file", "", "Evidence Vault AES-256 key file to validate; omit to skip this check")
	cmd.Flags().StringVar(&vaultDir, "vault-dir", "", "Evidence Vault directory to verify against --vault-key-file (optional; requires --vault-key-file)")
	cmd.Flags().StringVar(&remediationPolicy, "remediation-policy", "", "Private lab remediation policy file to verify the audit hash chain of its state directory; omit to skip this check")
	egressSetup.register(cmd)
	addJiraFlags(cmd, &jiraURL, &jiraProject, &jiraIssueType, &jiraCredentialsFile)
	addServiceNowFlags(cmd, &serviceNowOpts)
	cmd.Flags().StringVar(&pagerDutyKeyFile, "notify-pagerduty-routing-key-file", "", "PagerDuty routing key file to validate (nothing is sent); omit to skip this check")
	return cmd
}
