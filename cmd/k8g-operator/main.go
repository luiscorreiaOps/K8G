// k8g-operator is an optional controller-runtime process that reconciles
// the GuardianPolicy, Incident, Investigation and (when remediation is
// configured) RemediationPlan CRDs; see internal/operator. The CLI and its
// server modes do not depend on it. --leader-elect uses a Lease so several
// replicas can run without two leaders reconciling at once.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/operator"
	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"github.com/luiscorreiaOps/K8G/internal/telemetryprobes"
	"github.com/luiscorreiaOps/K8G/internal/welcome"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/klog/v2"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

// version is reported on the operator's OTel resource; it is set separately
// so this binary does not import internal/cli.
const version = "0.1.0-dev"

func main() {
	var metricsAddr, healthAddr, leaderElectionNamespace, otelEndpoint string
	var enableLeaderElection bool
	flag.StringVar(&metricsAddr, "metrics-bind-address", "127.0.0.1:8080", "Literal address for the controller-runtime metrics endpoint")
	flag.StringVar(&healthAddr, "health-probe-bind-address", "127.0.0.1:8081", "Literal address for the liveness/readiness probe endpoint")
	flag.StringVar(&leaderElectionNamespace, "leader-election-namespace", "", "Namespace for the leader election Lease; empty uses this Pod's own namespace")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false, "Enable leader election so only one of several replicas reconciles at a time")
	flag.StringVar(&otelEndpoint, "otel-endpoint", "", "Optional OTLP/HTTP endpoint (e.g. http://otel-collector.observability.svc:4318) for Reconcile traces/metrics; empty disables telemetry entirely")

	// Incident/Investigation/RemediationPlan engine flags. An empty
	// --remediation-policy skips remediation for the default cluster, so
	// investigation never needs lab-remediation credentials. Collection scope
	// matches the CLI's investigate/diagnose (see collector.Options).
	var inCluster bool
	var kubeconfig, kubeContext, namespace, collectTimeout string
	var signerConfigPath string
	var policyPath, keyPath, executorFile, verifierFile, remediationContext, metricsEndpoint, remediationRemoteEndpoint string
	var maxConcurrentReconciles int
	var clustersConfigPath string
	var lokiEndpoint, prometheusEndpoint, tempoEndpoint string
	var auditSinkURL, auditSinkSecretFile, requireAuditSink, requireClusterGuard string
	var stateGroupID int
	var logLevel, logFormat string
	flag.StringVar(&logLevel, "log-level", envOr("K8G_LOG_LEVEL", "info"), "Log level: debug, info, warn or error (env K8G_LOG_LEVEL)")
	flag.StringVar(&logFormat, "log-format", envOr("K8G_LOG_FORMAT", "pretty"), "Log format: pretty or json (env K8G_LOG_FORMAT)")
	flag.StringVar(&auditSinkURL, "remediation-audit-sink-url", "", "Optional https URL that receives a signed copy (X-K8G-Signature) of every remediation audit record, for every cluster; a record that cannot be shipped stops that execution")
	flag.StringVar(&auditSinkSecretFile, "remediation-audit-sink-secret-file", "", "File whose trimmed contents (at least 16 bytes) sign --remediation-audit-sink-url deliveries")
	flag.StringVar(&requireClusterGuard, "remediation-require-cluster-guard", "", `Check before every execution that the policy's cluster guard (cluster-guard.yaml from 'lab-remediate init') is applied: "on" always, "off" never; unset checks for every cluster with a remoteEndpoint`)
	flag.IntVar(&stateGroupID, "remediation-state-group-id", -1, "Group ID the kubelet gives the remediation state volume (the Pod's fsGroup): state files and directories of exactly that group may then have group permissions, never permissions for others; -1 keeps them owner-only. The chart sets it whenever it mounts a state volume")
	flag.StringVar(&requireAuditSink, "remediation-require-audit-sink", "", `Require --remediation-audit-sink-url: "on" always, "off" never (the local audit log is declared enough); unset requires it for every cluster with a remoteEndpoint`)
	var probeLogLimit, probeTraceLimit int
	var lokiHeaders, prometheusHeaders, tempoHeaders headerList
	var lokiHeaderFile, prometheusHeaderFile, tempoHeaderFile string
	flag.StringVar(&lokiEndpoint, "loki-endpoint", "", "Optional Loki base URL; Investigations then also query the target's logs")
	flag.StringVar(&prometheusEndpoint, "prometheus-endpoint", "", "Optional Prometheus-compatible base URL (for Mimir include the /prometheus prefix); Investigations then also query the target's metrics")
	flag.StringVar(&tempoEndpoint, "tempo-endpoint", "", "Optional Tempo base URL; Investigations then also query the target's traces")
	for _, h := range []struct {
		backend string
		list    *headerList
		file    *string
	}{{"loki", &lokiHeaders, &lokiHeaderFile}, {"prometheus", &prometheusHeaders, &prometheusHeaderFile}, {"tempo", &tempoHeaders, &tempoHeaderFile}} {
		flag.Var(h.list, h.backend+"-header", fmt.Sprintf("Extra request header \"Key: Value\" sent only to --%s-endpoint (repeatable), e.g. a multi-tenant X-Scope-OrgID; put credentials in --%s-header-file", h.backend, h.backend))
		flag.StringVar(h.file, h.backend+"-header-file", "", fmt.Sprintf("File of \"Key: Value\" lines sent only to --%s-endpoint, for credentials such as Authorization; owner-private or read-only to its group (a Secret mounted with mode 0440)", h.backend))
	}
	flag.IntVar(&probeLogLimit, "probe-log-limit", 50, "Maximum log lines an Investigation requests from --loki-endpoint")
	flag.IntVar(&probeTraceLimit, "probe-trace-limit", 20, "Maximum traces an Investigation requests from --tempo-endpoint")
	flag.BoolVar(&inCluster, "in-cluster", true, "Use the mounted Kubernetes ServiceAccount for Collect (the Investigation engine's own read access); false uses --collect-kubeconfig instead, for local testing")
	flag.StringVar(&kubeconfig, "collect-kubeconfig", "", "Kubeconfig file for Collect when --in-cluster=false -- named apart from controller-runtime's own built-in --kubeconfig flag (which configures this process's manager connection, registered on flag.CommandLine before main() runs), since Collect's default-cluster credential is a separate, optional concern")
	flag.StringVar(&kubeContext, "context", "", "Kubeconfig context for Collect")
	flag.StringVar(&namespace, "namespace", "", "Namespace Collect is scoped to; empty collects every namespace the ServiceAccount/kubeconfig can list")
	flag.StringVar(&collectTimeout, "collect-timeout", "30s", "Per-resource-type list timeout for Collect")
	flag.StringVar(&policyPath, "remediation-policy", "", "Trusted private lab policy (see 'k8g lab-remediate init'); empty disables the RemediationPlan engine entirely")
	flag.StringVar(&keyPath, "remediation-key", "", "Trusted private signing key matching --remediation-policy")
	flag.StringVar(&signerConfigPath, "remediation-signer-config", "", "Private external signer config (KMS, HSM, Vault; see 'k8g lab-remediate approve --signer-config') used instead of --remediation-key; its command must exist in this image")
	flag.StringVar(&executorFile, "executor-kubeconfig", "", "Isolated executor credential file RemediationPlanReconciler patches targets with")
	flag.StringVar(&verifierFile, "verifier-kubeconfig", "", "Independent read-only verifier credential file RemediationPlanReconciler verifies outcomes with")
	flag.StringVar(&remediationContext, "remediation-context", "kind-k8g-lab", "Kubeconfig context the executor/verifier credential files must use (see 'k8g lab-remediate init' --lab-context) -- unrelated to --context, which scopes Collect's own read-only client")
	flag.StringVar(&metricsEndpoint, "remediation-metrics-endpoint", "", "Optional Prometheus-compatible base URL for a target's own declared SLOs; required only if --remediation-policy actually declares any")
	flag.StringVar(&remediationRemoteEndpoint, "remediation-remote-endpoint", "", "Exact API server host (optionally host:port) of a non-loopback cluster the executor/verifier credentials may target; empty keeps RemediationPlan execution loopback-only")
	flag.IntVar(&maxConcurrentReconciles, "max-concurrent-reconciles", 1, "Worker goroutines per controller (GuardianPolicy, Incident, Investigation, RemediationPlan each get their own pool of this size); controller-runtime's own workqueue already dedups and rate-limits regardless of this value -- see internal/operator/options.go")
	flag.StringVar(&clustersConfigPath, "clusters-config", "", "Optional JSON file listing every cluster this operator manages, each with its own credentials and remediation authority (see internal/operator.ClustersConfig); empty preserves this process's original single-cluster behavior, built entirely from the flags above")
	flag.Parse()
	welcome.Show(os.Stderr, " operator")

	if otelEndpoint != "" {
		shutdown, err := telemetry.Init(context.Background(), otelEndpoint, version)
		if err != nil {
			ctrl.Log.Error(err, "unable to initialize OTel exporter")
			os.Exit(1)
		}
		defer func() { _ = shutdown(context.Background()) }()
	}

	// The same logger as the k8g CLI (internal/logx), for controller-runtime
	// and client-go (klog) alike. ctrl.SetLogger(ctrl.Log) must be avoided:
	// ctrl.Log is the delegating logger SetLogger populates.
	level, err := logx.ParseLevel(logLevel)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(2)
	}
	format, err := logx.ParseFormat(logFormat)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(2)
	}
	base := logx.New(os.Stderr, logx.Options{Level: level, Format: format, Color: logx.ColorFor(os.Stderr)}).Named("operator")
	ctrl.SetLogger(logx.Logr(base))
	klog.SetLogger(logx.Logr(base.Named("client-go")))
	// clusters comes from --clusters-config or, when unset, a single implicit
	// "default" entry built from the flags above.
	var clusters operator.ClustersConfig
	if clustersConfigPath != "" {
		clusters, err = operator.LoadClustersConfig(clustersConfigPath)
		if err != nil {
			ctrl.Log.Error(err, "unable to load --clusters-config")
			os.Exit(1)
		}
	} else {
		cc := operator.ClusterConfig{Name: "default", Default: true, InCluster: inCluster, Kubeconfig: kubeconfig, Context: kubeContext, Namespace: namespace, CollectTimeout: collectTimeout}
		if policyPath != "" {
			cc.Remediation = &operator.ClusterRemediationConfig{PolicyPath: policyPath, KeyPath: keyPath, SignerConfigPath: signerConfigPath, ExecutorKubeconfigPath: executorFile, VerifierKubeconfigPath: verifierFile, Context: remediationContext, MetricsEndpoint: metricsEndpoint, RemoteEndpoint: remediationRemoteEndpoint}
		}
		clusters = operator.ClustersConfig{Clusters: []operator.ClusterConfig{cc}}
	}

	base.Banner("K8G operator",
		logx.F("leader election", enableLeaderElection),
		logx.F("clusters", clusterList(clusters)),
		logx.F("telemetry probes", probeList(lokiEndpoint, prometheusEndpoint, tempoEndpoint)),
		logx.F("remediation", remediationList(clusters)),
		logx.F("audit sink", auditSinkURL != ""),
		logx.F("log", level.String()+", "+logFormat))

	scheme := runtime.NewScheme()
	if err := guardianv1alpha1.AddToScheme(scheme); err != nil {
		ctrl.Log.Error(err, "unable to register GuardianPolicy/Incident/Investigation/RemediationPlan scheme")
		os.Exit(1)
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                  scheme,
		Metrics:                 metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress:  healthAddr,
		LeaderElection:          enableLeaderElection,
		LeaderElectionID:        "k8g-operator-leader",
		LeaderElectionNamespace: leaderElectionNamespace,
	})
	if err != nil {
		ctrl.Log.Error(err, "unable to start manager")
		os.Exit(1)
	}

	if err := (&operator.GuardianPolicyReconciler{Client: mgr.GetClient(), MaxConcurrentReconciles: maxConcurrentReconciles}).SetupWithManager(mgr); err != nil {
		ctrl.Log.Error(err, "unable to create GuardianPolicy controller")
		os.Exit(1)
	}

	collectors := make(map[string]func(ctx context.Context) (domain.Bundle, error), len(clusters.Clusters))
	var auditSink remediation.AuditSink
	if auditSinkURL != "" || auditSinkSecretFile != "" {
		if auditSinkURL == "" || auditSinkSecretFile == "" {
			ctrl.Log.Error(nil, "--remediation-audit-sink-url and --remediation-audit-sink-secret-file must be set together")
			os.Exit(1)
		}
		secret, err := os.ReadFile(auditSinkSecretFile) // #nosec G304 -- operator-supplied secret path
		if err != nil {
			ctrl.Log.Error(err, "unable to read --remediation-audit-sink-secret-file")
			os.Exit(1)
		}
		if auditSink, err = remediation.NewAuditWebhook(auditSinkURL, bytes.TrimSpace(secret)); err != nil {
			ctrl.Log.Error(err, "invalid remediation audit sink")
			os.Exit(1)
		}
	}
	remediations := make(map[string]*operator.ClusterRemediation, len(clusters.Clusters))
	for _, cc := range clusters.Clusters {
		timeoutStr := cc.CollectTimeout
		if timeoutStr == "" {
			timeoutStr = "30s"
		}
		timeout, err := time.ParseDuration(timeoutStr)
		if err != nil {
			ctrl.Log.Error(err, "invalid collectTimeout for cluster "+cc.Name)
			os.Exit(1)
		}
		collectOpts := collector.Options{InCluster: cc.InCluster, Kubeconfig: cc.Kubeconfig, Context: cc.Context, Namespace: cc.Namespace, AllNamespaces: cc.Namespace == "", Timeout: timeout}
		dynClient, restCfg, clusterID, err := collector.Connect(collectOpts)
		if err != nil {
			ctrl.Log.Error(err, "unable to connect the Investigation engine's own read client for cluster "+cc.Name)
			os.Exit(1)
		}
		collect := func(ctx context.Context) (domain.Bundle, error) {
			return collector.Collect(ctx, dynClient, restCfg, clusterID, collectOpts), nil
		}
		collectors[cc.Name] = collect

		if cc.Remediation == nil {
			continue
		}
		sinkRequired, err := remediation.AuditSinkRequired(requireAuditSink, cc.Remediation.RemoteEndpoint != "")
		if err != nil {
			ctrl.Log.Error(err, "invalid --remediation-require-audit-sink")
			os.Exit(1)
		}
		if sinkRequired && auditSink == nil {
			ctrl.Log.Error(nil, "cluster "+cc.Name+" needs an external audit sink: remediation reaches a non-loopback API server (or --remediation-require-audit-sink=on), and the local audit log can be rewritten by anyone who controls the state volume. Set --remediation-audit-sink-url and --remediation-audit-sink-secret-file, or declare --remediation-require-audit-sink=off")
			os.Exit(1)
		}
		guardRequired, err := remediation.ClusterGuardRequired(requireClusterGuard, cc.Remediation.RemoteEndpoint != "")
		if err != nil {
			ctrl.Log.Error(err, "invalid --remediation-require-cluster-guard")
			os.Exit(1)
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(cc.Remediation.PolicyPath, &policy); err != nil {
			ctrl.Log.Error(err, "unable to read remediation policy for cluster "+cc.Name)
			os.Exit(1)
		}
		// The external signer's stderr is discarded: it could echo
		// credentials into the operator's logs.
		signer, err := remediation.LoadSigner(cc.Remediation.KeyPath, cc.Remediation.SignerConfigPath, nil)
		if err != nil {
			ctrl.Log.Error(err, "unable to load remediation signer for cluster "+cc.Name)
			os.Exit(1)
		}
		state, err := remediation.OpenStateWith(policy, remediation.StateAccess{GroupID: stateGroupID})
		if err != nil {
			ctrl.Log.Error(err, "unable to open remediation state for cluster "+cc.Name)
			os.Exit(1)
		}
		state.SetAuditSink(auditSink)
		defer state.Close()
		var metrics remediation.SLOQuerier
		if cc.Remediation.MetricsEndpoint != "" {
			metrics, err = prometheus.New(cc.Remediation.MetricsEndpoint, 15*time.Second)
			if err != nil {
				ctrl.Log.Error(err, "unable to configure remediation metrics endpoint for cluster "+cc.Name)
				os.Exit(1)
			}
		}
		// A RemediationPlan acts only in its policy's namespace, and the plan
		// is drafted from a snapshot of exactly that namespace. Collection for
		// investigations may cover every namespace; remediation never does.
		if cc.Namespace != "" && cc.Namespace != policy.Namespace {
			ctrl.Log.Error(nil, "cluster "+cc.Name+" collects namespace "+cc.Namespace+" but its remediation policy covers namespace "+policy.Namespace+"; every RemediationPlan would be refused. Collect the policy's namespace, or leave the namespace empty")
			os.Exit(1)
		}
		remediationOpts := collectOpts
		remediationOpts.Namespace, remediationOpts.AllNamespaces = policy.Namespace, false
		// The plan is drafted from what the read-only verifier identity
		// reads, through the endpoint and CA the policy was created with:
		// the cluster identity of a snapshot is a hash of both, so the
		// operator's own in-cluster client (https://<service IP>) would
		// never match the policy and every plan would be refused.
		remediationOpts.InCluster, remediationOpts.Kubeconfig, remediationOpts.Context = false, cc.Remediation.VerifierKubeconfigPath, cc.Remediation.Context
		remDyn, remCfg, remID, err := collector.Connect(remediationOpts)
		if err != nil {
			ctrl.Log.Error(err, "unable to connect with the remediation verifier credentials for cluster "+cc.Name)
			os.Exit(1)
		}
		if remID != policy.Cluster {
			ctrl.Log.Error(nil, "cluster "+cc.Name+": the verifier credentials reach a different API endpoint or CA than the one its remediation policy was created against; run 'lab-remediate init' with credentials that use the address this operator reaches")
			os.Exit(1)
		}
		remediationCollect := func(ctx context.Context) (domain.Bundle, error) {
			return collector.Collect(ctx, remDyn, remCfg, remID, remediationOpts), nil
		}
		remediations[cc.Name] = &operator.ClusterRemediation{
			Collect:        remediationCollect,
			Policy:         policy,
			PolicyPath:     cc.Remediation.PolicyPath,
			Signer:         signer,
			State:          state,
			ExecutorFile:   cc.Remediation.ExecutorKubeconfigPath,
			VerifierFile:   cc.Remediation.VerifierKubeconfigPath,
			KubeContext:    cc.Remediation.Context,
			RemoteEndpoint: cc.Remediation.RemoteEndpoint,
			Metrics:        metrics,
			RequireGuard:   guardRequired,
		}
	}
	defaultCluster := clusters.DefaultName()

	if err := (&operator.IncidentReconciler{Client: mgr.GetClient(), MaxConcurrentReconciles: maxConcurrentReconciles}).SetupWithManager(mgr); err != nil {
		ctrl.Log.Error(err, "unable to create Incident controller")
		os.Exit(1)
	}
	probeSet, err := telemetryprobes.Build(telemetryprobes.Config{
		Loki:       telemetryprobes.Endpoint{URL: lokiEndpoint, Header: lokiHeaders, HeaderFile: lokiHeaderFile},
		Prometheus: telemetryprobes.Endpoint{URL: prometheusEndpoint, Header: prometheusHeaders, HeaderFile: prometheusHeaderFile},
		Tempo:      telemetryprobes.Endpoint{URL: tempoEndpoint, Header: tempoHeaders, HeaderFile: tempoHeaderFile},
		LogLimit:   probeLogLimit, TraceLimit: probeTraceLimit,
	})
	if err != nil {
		ctrl.Log.Error(err, "invalid telemetry probe configuration")
		os.Exit(1)
	}
	for backend, names := range probeSet.HeaderNames() {
		ctrl.Log.V(1).Info("Telemetry probe sends request headers", "backend", backend, "headers", strings.Join(names, ", "))
	}
	investigations := &operator.InvestigationReconciler{Client: mgr.GetClient(), Collectors: collectors, DefaultCluster: defaultCluster, MaxConcurrentReconciles: maxConcurrentReconciles}
	if !probeSet.Empty() {
		investigations.Probes = probeSet.For
		ctrl.Log.Info("Investigations also query telemetry", "loki", lokiEndpoint != "", "prometheus", prometheusEndpoint != "", "tempo", tempoEndpoint != "")
	}
	if err := investigations.SetupWithManager(mgr); err != nil {
		ctrl.Log.Error(err, "unable to create Investigation controller")
		os.Exit(1)
	}

	if len(remediations) > 0 {
		rpReconciler := &operator.RemediationPlanReconciler{
			Client:                  mgr.GetClient(),
			Clusters:                remediations,
			DefaultCluster:          defaultCluster,
			MaxConcurrentReconciles: maxConcurrentReconciles,
		}
		if err := rpReconciler.SetupWithManager(mgr); err != nil {
			ctrl.Log.Error(err, "unable to create RemediationPlan controller")
			os.Exit(1)
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		ctrl.Log.Error(err, "unable to register health check")
		os.Exit(1)
	}

	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		ctrl.Log.Error(err, "problem running manager")
		os.Exit(1)
	}
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func orAll(namespace string) string {
	if namespace == "" {
		return "all (as RBAC allows)"
	}
	return namespace
}

// headerList is a repeatable "Key: Value" flag.
type headerList []string

func (h *headerList) String() string { return fmt.Sprintf("%d header(s)", len(*h)) }

func (h *headerList) Set(v string) error {
	*h = append(*h, v)
	return nil
}

// probeList names the configured telemetry backends, never their URLs.
func probeList(loki, prometheus, tempo string) string {
	var names []string
	for _, p := range []struct{ name, url string }{{"loki", loki}, {"prometheus", prometheus}, {"tempo", tempo}} {
		if p.url != "" {
			names = append(names, p.name)
		}
	}
	if len(names) == 0 {
		return "off"
	}
	return strings.Join(names, ", ")
}

// clusterList describes each managed cluster as name (namespace scope), with
// the default cluster marked.
func clusterList(c operator.ClustersConfig) string {
	def := c.DefaultName()
	parts := make([]string, 0, len(c.Clusters))
	for _, cc := range c.Clusters {
		item := cc.Name + " (" + orAll(cc.Namespace) + ")"
		if cc.Name == def && len(c.Clusters) > 1 {
			item += " default"
		}
		parts = append(parts, item)
	}
	return strings.Join(parts, ", ")
}

// remediationList names the clusters with remediation configured.
func remediationList(c operator.ClustersConfig) string {
	var names []string
	for _, cc := range c.Clusters {
		if cc.Remediation != nil {
			names = append(names, cc.Name)
		}
	}
	if len(names) == 0 {
		return "off"
	}
	return strings.Join(names, ", ")
}
