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
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/guardianwebhook"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/observability/elasticsearch"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/luiscorreiaOps/K8G/internal/servetls"
	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

const (
	doctorOK            = "ok"
	doctorFail          = "fail"
	doctorNotConfigured = "not_configured"
)

// doctorCheck is one named health check's result: a dependency that was
// never configured is reported as not_configured, never as a failure --
// only a configured dependency that actually misbehaves is "fail", and
// only those count toward doctorCommand's exit code.
type doctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// doctorTLSClient mirrors 'guardian-webhook status': an https:// origin
// plus exactly one of a CA file (preferred) or the explicit
// --insecure-skip-verify escape hatch -- never a silent default either
// way.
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
		tlsConfig.InsecureSkipVerify = true
	default:
		return nil, errors.New("requires a --ca file (preferred) or the explicit --insecure-skip-verify escape hatch")
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tlsConfig}}, nil
}

func checkModelEndpoint(ctx context.Context, endpoint, model string, allowNonLoopback bool, allowedHosts []string, tlsTrustFile string) doctorCheck {
	if endpoint == "" && model == "" {
		return doctorCheck{"model-endpoint", doctorNotConfigured, "--model-endpoint/--model not set"}
	}
	if endpoint == "" || model == "" {
		return doctorCheck{"model-endpoint", doctorFail, "requires both --model-endpoint and --model"}
	}
	advisor := local.Advisor{Endpoint: endpoint, Model: model, Timeout: 10 * time.Second, AllowNonLoopback: allowNonLoopback, AllowedHosts: allowedHosts, TLSTrustFile: tlsTrustFile}
	answer, err := advisor.Choose(ctx, "Reachability check: reply with the letter that is simply a placeholder choice.", []string{"A", "B"})
	if err != nil {
		return doctorCheck{"model-endpoint", doctorFail, err.Error()}
	}
	return doctorCheck{"model-endpoint", doctorOK, fmt.Sprintf("model %q responded (%s)", model, answer)}
}

func checkLoki(ctx context.Context, endpoint string) doctorCheck {
	if endpoint == "" {
		return doctorCheck{"loki", doctorNotConfigured, "--loki-endpoint not set"}
	}
	c, err := loki.New(endpoint, 10*time.Second)
	if err != nil {
		return doctorCheck{"loki", doctorFail, err.Error()}
	}
	if _, err := c.Query(ctx, `{job=~".+"}`, 1, time.Now()); err != nil {
		return doctorCheck{"loki", doctorFail, "cannot query Loki: " + err.Error()}
	}
	return doctorCheck{"loki", doctorOK, "reachable"}
}

func checkPrometheus(ctx context.Context, endpoint string) doctorCheck {
	if endpoint == "" {
		return doctorCheck{"prometheus", doctorNotConfigured, "--prometheus-endpoint not set"}
	}
	c, err := prometheus.New(endpoint, 10*time.Second)
	if err != nil {
		return doctorCheck{"prometheus", doctorFail, err.Error()}
	}
	if _, err := c.Query(ctx, "1", time.Now()); err != nil {
		return doctorCheck{"prometheus", doctorFail, "cannot query Prometheus: " + err.Error()}
	}
	return doctorCheck{"prometheus", doctorOK, "reachable"}
}

func checkTempo(ctx context.Context, endpoint string) doctorCheck {
	if endpoint == "" {
		return doctorCheck{"tempo", doctorNotConfigured, "--tempo-endpoint not set"}
	}
	c, err := tempo.New(endpoint, 10*time.Second)
	if err != nil {
		return doctorCheck{"tempo", doctorFail, err.Error()}
	}
	now := time.Now()
	if _, err := c.Search(ctx, "{}", now.Add(-5*time.Minute), now, 1); err != nil {
		return doctorCheck{"tempo", doctorFail, "cannot query Tempo: " + err.Error()}
	}
	return doctorCheck{"tempo", doctorOK, "reachable"}
}

func checkElasticsearch(ctx context.Context, endpoint, index string) doctorCheck {
	if endpoint == "" {
		return doctorCheck{"elasticsearch", doctorNotConfigured, "--elasticsearch-endpoint not set"}
	}
	if index == "" {
		return doctorCheck{"elasticsearch", doctorFail, "--elasticsearch-endpoint set without --elasticsearch-index"}
	}
	c, err := elasticsearch.New(endpoint, index, 10*time.Second)
	if err != nil {
		return doctorCheck{"elasticsearch", doctorFail, err.Error()}
	}
	if _, err := c.Search(ctx, "*", time.Time{}, time.Time{}, 1); err != nil {
		return doctorCheck{"elasticsearch", doctorFail, "cannot query Elasticsearch: " + err.Error()}
	}
	return doctorCheck{"elasticsearch", doctorOK, "reachable"}
}

// checkJaeger needs no service name -- unlike the real Search/Probe
// path, GET /api/services is a lightweight reachability check that
// works before any particular service is known.
func checkJaeger(ctx context.Context, endpoint string) doctorCheck {
	if endpoint == "" {
		return doctorCheck{"jaeger", doctorNotConfigured, "--jaeger-endpoint not set"}
	}
	c, err := jaeger.New(endpoint, 10*time.Second)
	if err != nil {
		return doctorCheck{"jaeger", doctorFail, err.Error()}
	}
	if _, err := c.Services(ctx); err != nil {
		return doctorCheck{"jaeger", doctorFail, "cannot query Jaeger: " + err.Error()}
	}
	return doctorCheck{"jaeger", doctorOK, "reachable"}
}

func checkGuardianWebhook(ctx context.Context, endpoint, caFile string, insecure bool) doctorCheck {
	if endpoint == "" {
		return doctorCheck{"guardian-webhook", doctorNotConfigured, "--guardian-webhook-endpoint not set"}
	}
	client, err := doctorTLSClient(endpoint, caFile, insecure, 10*time.Second)
	if err != nil {
		return doctorCheck{"guardian-webhook", doctorFail, err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(endpoint, "/")+"/status", nil)
	if err != nil {
		return doctorCheck{"guardian-webhook", doctorFail, "invalid --guardian-webhook-endpoint"}
	}
	resp, err := client.Do(req)
	if err != nil {
		return doctorCheck{"guardian-webhook", doctorFail, "cannot reach webhook: " + err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return doctorCheck{"guardian-webhook", doctorFail, fmt.Sprintf("webhook returned status %d", resp.StatusCode)}
	}
	var s guardianwebhook.Status
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&s); err != nil {
		return doctorCheck{"guardian-webhook", doctorFail, "invalid status response: " + err.Error()}
	}
	detail := fmt.Sprintf("mode=%s policyVersion=%s rules=%d", s.Mode, s.PolicyVersion, s.RuleCount)
	if s.PolicyLoadFailing {
		return doctorCheck{"guardian-webhook", doctorFail, "policy load failing; " + detail}
	}
	return doctorCheck{"guardian-webhook", doctorOK, detail}
}

// checkExecGateway only establishes that the gateway process is up and
// speaking HTTPS -- it deliberately sends no credentials, so an
// unauthenticated 401 counts as reachable; only a transport-level
// failure (refused connection, TLS handshake failure, timeout) is a
// fail. Confirming the gateway actually authorizes and executes
// correctly is a functional concern for its own tests, not this
// reachability probe.
func checkExecGateway(ctx context.Context, endpoint, caFile string, insecure bool) doctorCheck {
	if endpoint == "" {
		return doctorCheck{"exec-gateway", doctorNotConfigured, "--exec-gateway-endpoint not set"}
	}
	client, err := doctorTLSClient(endpoint, caFile, insecure, 10*time.Second)
	if err != nil {
		return doctorCheck{"exec-gateway", doctorFail, err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(endpoint, "/")+"/", nil)
	if err != nil {
		return doctorCheck{"exec-gateway", doctorFail, "invalid --exec-gateway-endpoint"}
	}
	resp, err := client.Do(req)
	if err != nil {
		return doctorCheck{"exec-gateway", doctorFail, "cannot reach execution gateway: " + err.Error()}
	}
	defer resp.Body.Close()
	return doctorCheck{"exec-gateway", doctorOK, fmt.Sprintf("reachable (HTTP %d; credentials required for real requests, none were sent)", resp.StatusCode)}
}

func checkIncidentsDB(path string) doctorCheck {
	if path == "" {
		return doctorCheck{"incidents-db", doctorNotConfigured, "--incidents-db not set"}
	}
	s, err := incidentstore.Open(path)
	if err != nil {
		return doctorCheck{"incidents-db", doctorFail, err.Error()}
	}
	defer s.Close()
	return doctorCheck{"incidents-db", doctorOK, "opened and schema-checked"}
}

func checkVault(keyFile, dir string) doctorCheck {
	if keyFile == "" {
		return doctorCheck{"evidence-vault", doctorNotConfigured, "--vault-key-file not set"}
	}
	key, err := store.LoadVaultKey(keyFile)
	if err != nil {
		return doctorCheck{"evidence-vault", doctorFail, err.Error()}
	}
	if dir == "" {
		return doctorCheck{"evidence-vault", doctorOK, "key present and valid"}
	}
	healthy, corrupt, err := store.VerifyVault(dir, key, "")
	if err != nil {
		return doctorCheck{"evidence-vault", doctorFail, "cannot verify --vault-dir: " + err.Error()}
	}
	if len(corrupt) > 0 {
		return doctorCheck{"evidence-vault", doctorFail, fmt.Sprintf("%d of %d bundle(s) failed verification", len(corrupt), len(healthy)+len(corrupt))}
	}
	return doctorCheck{"evidence-vault", doctorOK, fmt.Sprintf("key valid; %d bundle(s) verified", len(healthy))}
}

func checkAuditChain(policyPath string) doctorCheck {
	if policyPath == "" {
		return doctorCheck{"audit-chain", doctorNotConfigured, "--remediation-policy not set"}
	}
	var policy remediation.Policy
	if err := remediation.ReadPrivate(policyPath, &policy); err != nil {
		return doctorCheck{"audit-chain", doctorFail, err.Error()}
	}
	state, err := remediation.OpenState(policy)
	if err != nil {
		return doctorCheck{"audit-chain", doctorFail, err.Error()}
	}
	defer state.Close()
	count, err := state.VerifyChain()
	if err != nil {
		return doctorCheck{"audit-chain", doctorFail, fmt.Sprintf("chain broken after %d verified record(s): %s", count, err.Error())}
	}
	return doctorCheck{"audit-chain", doctorOK, fmt.Sprintf("%d record(s) verified", count)}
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
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CHECK\tSTATUS\tDETAIL")
	for _, c := range checks {
		fmt.Fprintf(w, "%s\t%s\t%s\n", c.Name, c.Status, evidence.Safe(c.Detail))
	}
	return w.Flush()
}

// doctorCommand expands the original API-discovery-only doctor into a
// real installation health check: every dependency below is optional
// and reported as not_configured (never as a failure) when its flags
// are left empty, so a fresh/minimal install still exits 0.
func doctorCommand(out io.Writer, output *string, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	var modelEndpoint, modelName, modelTLSTrustFile string
	var modelAllowNonLoopback bool
	var modelAllowedHosts []string
	var lokiEndpoint, prometheusEndpoint, tempoEndpoint string
	var elasticsearchEndpoint, elasticsearchIndex string
	var jaegerEndpoint string
	var guardianEndpoint, guardianCA string
	var guardianInsecure bool
	var gatewayEndpoint, gatewayCA string
	var gatewayInsecure bool
	var incidentsDB string
	var vaultKeyFile, vaultDir string
	var remediationPolicy string
	cmd := &cobra.Command{Use: "doctor", Short: "Health-check this installation: API discovery/collection coverage plus every configured optional dependency", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()
		b, err := collect(ctx)
		if err != nil {
			return err
		}
		r := analyzers.Analyze(b)
		coverage := doctorCheck{Name: "api-discovery", Status: doctorOK, Detail: fmt.Sprintf("coverage=%s", r.Status)}
		if r.Status != "complete" {
			coverage.Status = doctorFail
		}
		checks := []doctorCheck{
			coverage,
			checkModelEndpoint(ctx, modelEndpoint, modelName, modelAllowNonLoopback, modelAllowedHosts, modelTLSTrustFile),
			checkLoki(ctx, lokiEndpoint),
			checkPrometheus(ctx, prometheusEndpoint),
			checkTempo(ctx, tempoEndpoint),
			checkElasticsearch(ctx, elasticsearchEndpoint, elasticsearchIndex),
			checkJaeger(ctx, jaegerEndpoint),
			checkGuardianWebhook(ctx, guardianEndpoint, guardianCA, guardianInsecure),
			checkExecGateway(ctx, gatewayEndpoint, gatewayCA, gatewayInsecure),
			checkIncidentsDB(incidentsDB),
			checkVault(vaultKeyFile, vaultDir),
			checkAuditChain(remediationPolicy),
		}
		if err := renderDoctor(out, checks, *output); err != nil {
			return fail(1, "cannot write output")
		}
		failed := 0
		for _, c := range checks {
			if c.Status == doctorFail {
				failed++
			}
		}
		if failed > 0 {
			return fail(3, fmt.Sprintf("doctor found %d failing check(s)", failed))
		}
		return nil
	}}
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
	return cmd
}
