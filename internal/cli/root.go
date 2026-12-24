package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/changes"
	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/connectivity"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/llm/local"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/metricsprobe"
	"github.com/luiscorreiaOps/K8G/internal/monitor"
	"github.com/luiscorreiaOps/K8G/internal/observability/elasticsearch"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"github.com/luiscorreiaOps/K8G/internal/tracegraph"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/term"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/yaml"
)

var Version = "0.1.0-dev"
var Commit = "unknown"

type ExitError struct {
	Code    int
	Message string
}

func (e *ExitError) Error() string        { return e.Message }
func fail(code int, message string) error { return &ExitError{code, message} }
func Execute(ctx context.Context, args []string, out, errOut io.Writer) int {
	tw := tui.NewWriter(out)
	root := New(tw, errOut)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	_ = tw.Flush()
	if err == nil {
		return 0
	}
	label := "Error:"
	// The parsed --color value, whichever form it was given in; an
	// invalid value falls back to auto.
	mode := tui.Auto
	if f := root.PersistentFlags().Lookup("color"); f != nil && (f.Value.String() == string(tui.Always) || f.Value.String() == string(tui.Never)) {
		mode = tui.Mode(f.Value.String())
	}
	if f, ok := errOut.(*os.File); ok && tui.Detect(f, mode, func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }).Color {
		label = tui.Caps{Color: true}.Paint(tui.Critical, label)
	}
	fmt.Fprintln(errOut, label, evidence.Safe(err.Error()))
	var e *ExitError
	if errors.As(err, &e) {
		return e.Code
	}
	return 2
}

// New returns the k8g root command with every subcommand registered.
func New(out, errOut io.Writer) *cobra.Command {
	cfg := config.Default()
	var path, kubeconfig, output, file, export, failOn, otelEndpoint, prometheusEndpoint string
	var decryptKeyFile, decryptExpectCluster string
	var all, allowExec, requireComplete, inCluster, certManager, policyReports, clusterPolicyReports, trivyReports, gatewayAPI, vpa, fluxCD, gatekeeperConstraints, kumaMeshInsight, schedulingSimulation, ciliumPolicies, calicoPolicies, antreaPolicies, adaptive bool
	var maxSteps int
	var prometheusThreshold float64
	var refreshTarget bool
	var incidentsDB string
	var runbooksPath string
	var activeContext bool
	var priorIncidentMaxAge, concurrentIncidentWindow time.Duration
	var changesWindow, logLookback time.Duration
	var lokiEndpoint, tempoEndpoint string
	var headerFlags probeHeaderSet
	var elasticsearchEndpoint, elasticsearchIndex string
	var jaegerEndpoint string
	var logLimit, traceLimit, elasticsearchLimit, jaegerLimit int
	var traceGraphLimit int
	var probeTimeout time.Duration
	var connectivityProbeTo, connectivityProbeContainer string
	var connectivityProbePodTo, connectivityProbeImage string
	var connectivityProbeEphemeralTo string
	var connectivityProbePath []string
	var connectivityProbePathMechanism string
	var probeProgress bool
	var baselineFile string
	var anomalyExcludeFlags []string
	var anomalyAIExplain bool
	var explainFindings bool
	var anomalyAIMaxFindings int
	rf := &rankingFlags{}
	learnedConf := &learnedDecl{cfg: &cfg}
	extFlags := &externalAnalyzerFlags{}
	extFlags.learned.decl = learnedConf
	modelSetupState := &modelSetup{}
	mf := &modelFlags{setup: modelSetupState}
	embeddingOpts := &embeddingFlags{setup: modelSetupState}
	root := &cobra.Command{Use: "k8g", Short: "Evidence-driven Kubernetes diagnostics and explicit controlled lab remediation", SilenceUsage: true, SilenceErrors: true}
	root.SetOut(out)
	root.SetErr(errOut)
	logs := &logFlags{}
	logs.register(root)
	f := root.PersistentFlags()
	f.BoolVar(&inCluster, "in-cluster", false, "Use the mounted Kubernetes ServiceAccount explicitly")
	f.StringVar(&path, "config", "", "Strict JSON configuration file")
	f.StringVar(&kubeconfig, "kubeconfig", "", "Trusted kubeconfig path")
	f.StringVar(&cfg.Context, "context", "", "Kubernetes context")
	f.StringVarP(&cfg.Namespace, "namespace", "n", "default", "Namespace to collect, or a comma-separated list of up to 50 (a,b,c); each is listed separately and must be readable")
	f.BoolVarP(&all, "all-namespaces", "A", false, "Explicitly collect all namespaces")
	f.BoolVar(&certManager, "include-cert-manager", false, "Also collect cert-manager.io/v1 Certificates (expiry detection); left off by default since cert-manager may not be installed, which would otherwise make every scan report partial coverage")
	f.BoolVar(&policyReports, "include-policy-reports", false, "Also collect wgpolicyk8s.io/v1alpha2 PolicyReports (Kyverno and other policy engines implementing the same spec) for policy.violation findings on their own target resources; left off by default since a policy engine may not be installed, which would otherwise make every scan report partial coverage")
	f.BoolVar(&ciliumPolicies, "include-cilium-policies", false, "Also collect cilium.io/v2 CiliumNetworkPolicies (and, with cluster-scoped read access, CiliumClusterwideNetworkPolicies) so 'reach' and the network policy findings account for them")
	f.BoolVar(&calicoPolicies, "include-calico-policies", false, "Also collect crd.projectcalico.org/v1 Calico NetworkPolicies (and, with cluster-scoped read access, GlobalNetworkPolicies and Tiers) so 'reach' and the network policy findings account for them")
	f.BoolVar(&antreaPolicies, "include-antrea-policies", false, "Also collect crd.antrea.io/v1beta1 Antrea NetworkPolicies (and, with cluster-scoped read access, ClusterNetworkPolicies and Tiers) so 'reach' and the network policy findings account for them")
	f.BoolVar(&clusterPolicyReports, "include-cluster-policy-reports", false, "Also collect cluster-scoped wgpolicyk8s.io/v1alpha2 ClusterPolicyReports for policy.violation findings on cluster-scoped resources such as Namespaces and ClusterRoles; needs cluster-scoped read access")
	f.BoolVar(&trivyReports, "include-trivy-reports", false, "Also collect aquasecurity.github.io/v1alpha1 VulnerabilityReports (Trivy Operator) for image.vulnerable findings on their own target resources; left off by default since Trivy Operator may not be installed, which would otherwise make every scan report partial coverage")
	f.BoolVar(&gatewayAPI, "include-gateway-api", false, "Also collect gateway.networking.k8s.io/v1 GatewayClasses/Gateways/HTTPRoutes/GRPCRoutes for gatewayclass.not-accepted/gateway.not-programmed/gateway.not-accepted/httproute.not-accepted/httproute.unresolved-refs/grpcroute.not-accepted/grpcroute.unresolved-refs findings; left off by default since the Gateway API CRDs may not be installed, which would otherwise make every scan report partial coverage")
	f.BoolVar(&vpa, "include-vpa", false, "Also collect autoscaling.k8s.io/v1 VerticalPodAutoscalers for vpa.recommendation-unavailable/vpa.low-confidence/vpa.no-pods-matched/vpa.fetching-history/vpa.config-deprecated/vpa.config-unsupported findings; left off by default since the VPA component may not be installed, which would otherwise make every scan report partial coverage")
	f.BoolVar(&fluxCD, "include-fluxcd", false, "Also collect kustomize.toolkit.fluxcd.io/v1 Kustomizations and helm.toolkit.fluxcd.io/v2 HelmReleases for gitops.kustomization-not-ready/gitops.helmrelease-not-ready findings, confirming GitOps reconciliation from the controller's own status rather than only a well-known ownership label's presence; left off by default since Flux CD may not be installed, which would otherwise make every scan report partial coverage")
	f.BoolVar(&gatekeeperConstraints, "include-gatekeeper-constraints", false, "Also collect OPA Gatekeeper's own constraints.gatekeeper.sh/v1beta1 Constraint custom resources (dynamically discovering every Kind registered under that group-version, one per installed ConstraintTemplate) for gatekeeper.violation findings on their own target resources; left off by default since Gatekeeper may not be installed, which would otherwise make every scan report partial coverage")
	f.BoolVar(&kumaMeshInsight, "include-kuma-mesh", false, "Also collect Kuma service mesh's own kuma.io/v1alpha1 DataplaneInsight custom resources for kuma.mtls-cert-expired/kuma.mtls-cert-expiring-soon/kuma.dataplane-disconnected findings; left off by default since Kuma may not be installed, which would otherwise make every scan report partial coverage")
	f.BoolVar(&schedulingSimulation, "include-scheduling-simulation", false, "Also run a real, per-candidate-Node predicate simulation (node affinity/nodeSelector, taint/toleration, pod affinity/anti-affinity, topology spread -- using official upstream Kubernetes matching code throughout) for every currently-Pending, not-yet-placed Pod, recording only the Node name and failed predicate category onto that Pod's own schedulingCandidates; left off by default since it additionally lists every Pod/Node/Namespace in the entire cluster, a materially larger RBAC footprint than any other flag here")
	f.StringVarP(&output, "output", "o", "table", "Output: table, json or yaml")
	f.BoolVar(&explainFindings, "explain", false, "With table output, add a plain-language note per finding rule from the built-in knowledge pack: what it means, likely causes, how to tell them apart, checks and read-only kubectl commands; no model involved")
	f.StringVar(&cfg.Timeout, "timeout", "30s", "Total collection deadline; for investigate, the deadline of the whole run including model calls")
	f.Int64Var(&cfg.PageSize, "page-size", 100, "Objects per API page (1..1000)")
	f.IntVar(&cfg.MaxObjects, "max-objects", 10000, "Total collection object budget")
	f.StringVar(&cfg.LLM, "llm", "off", "Model mode: off, or choice for investigate")
	f.BoolVar(&allowExec, "allow-exec-auth", false, "Run the kubeconfig's exec credential plugin (e.g. aws eks get-token) with your OS privileges; only for trusted kubeconfigs")
	f.BoolVar(&requireComplete, "require-complete", false, "Exit 3 if collection is partial")
	f.StringVar(&failOn, "fail-on", "", "Exit 6 for findings at threshold: warning or critical")
	f.StringVar(&otelEndpoint, "otel-endpoint", "", "Optional OTLP/HTTP trace collector URL (e.g. http://127.0.0.1:4318); traces correlate this invocation's collect/analyze/investigate steps with only already-safe identifiers, never raw evidence or secrets")
	f.StringVar(&prometheusEndpoint, "prometheus-endpoint", "", "Optional Prometheus base URL (e.g. http://prometheus.monitoring.svc:9090); adds Findings for live Pod CPU/memory and PVC capacity saturation past --prometheus-saturation-threshold, a different evidence class from the Kubernetes API collection this project otherwise relies on -- requires cAdvisor, kube-state-metrics and kubelet volume stats already scraped by that Prometheus, nothing configured by K8G itself")
	headerFlags.register(f, "prometheus")
	f.Float64Var(&prometheusThreshold, "prometheus-saturation-threshold", metricsprobe.DefaultThresholdPercent, "Saturation percentage past which --prometheus-endpoint's probe adds a Finding")
	var otelShutdown func(context.Context) error
	root.PersistentPreRunE = func(cmd *cobra.Command, args []string) error {
		if err := logs.install(cmd); err != nil {
			return err
		}
		// Table output is tinted after alignment; machine formats and
		// protocol streams (MCP over stdio, completion scripts) never are.
		if tw, ok := out.(*tui.Writer); ok {
			file, _ := tw.Underlying().(*os.File)
			caps := logs.caps(file)
			if output == "json" || output == "yaml" || cmd.Name() == "mcp" || cmd.Name() == "console" || cmd.HasParent() && cmd.Parent().Name() == "completion" || cmd.Name() == "completion" {
				caps.Color = false
			}
			tw.Set(caps)
		}
		// Initialized once for every subcommand, not per command: long-running
		// servers also emit spans and metrics, and PersistentPostRunE shuts the
		// provider down when RunE returns.
		if otelEndpoint != "" {
			shutdown, initErr := telemetry.Init(cmd.Context(), otelEndpoint, Version)
			if initErr != nil {
				return fail(2, "cannot initialize OTel exporter: "+initErr.Error())
			}
			otelShutdown = shutdown
		}
		if path != "" {
			loaded, err := config.Load(path)
			if err != nil {
				return fail(2, "cannot load config: "+err.Error())
			}
			if !f.Changed("context") {
				cfg.Context = loaded.Context
			}
			if !f.Changed("namespace") {
				cfg.Namespace = loaded.Namespace
			}
			if !f.Changed("timeout") {
				cfg.Timeout = loaded.Timeout
			}
			if !f.Changed("page-size") {
				cfg.PageSize = loaded.PageSize
			}
			if !f.Changed("max-objects") {
				cfg.MaxObjects = loaded.MaxObjects
			}
			if !f.Changed("llm") {
				cfg.LLM = loaded.LLM
			}
			cfg.Learned, cfg.Source = loaded.Learned, loaded.Source
		}
		if err := cfg.Validate(); err != nil {
			return fail(2, err.Error())
		}
		if cfg.LLM == "choice" && cmd.Name() != "investigate" {
			return fail(2, "choice mode is supported only by investigate")
		}
		if cmd.Name() == "investigate" {
			limit := 2
			if adaptive {
				limit = 3
			}
			if maxSteps < 1 || maxSteps > limit {
				return fail(2, fmt.Sprintf("max-steps must be between 1 and %d", limit))
			}
		}
		if refreshTarget && file != "" {
			return fail(2, "refresh-target cannot be used with an offline bundle")
		}
		if cfg.LLM == "choice" && mf.model == "" && mf.setup.configFile == "" {
			return fail(2, "choice requires explicit --model-endpoint and --model (or --model-provider and --model, or --model-config)")
		}
		if anomalyAIExplain && cfg.LLM != "choice" {
			return fail(2, "--anomaly-ai-explain requires --llm choice")
		}
		markdownReport := output == "markdown" && cmd.CommandPath() == "k8g incidents report"
		if output != "table" && output != "json" && output != "yaml" && !markdownReport {
			return fail(2, "output must be table, json or yaml (markdown only for incidents report)")
		}
		if failOn != "" && failOn != "warning" && failOn != "critical" {
			return fail(2, "fail-on must be warning or critical")
		}
		if all && f.Changed("namespace") {
			return fail(2, "namespace and all-namespaces are mutually exclusive")
		}
		return nil
	}
	root.PersistentPostRunE = func(cmd *cobra.Command, args []string) error {
		if otelShutdown != nil {
			_ = otelShutdown(context.Background())
		}
		return nil
	}
	root.AddCommand(&cobra.Command{Use: "version", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		_, err := fmt.Fprintf(out, "k8g %s commit=%s\n", Version, Commit)
		return err
	}})
	conf := &cobra.Command{Use: "config", Short: "Manage local configuration"}
	var configFile string
	initCmd := &cobra.Command{Use: "init", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if err := config.Save(configFile); err != nil {
			return fail(1, "cannot create configuration: "+err.Error())
		}
		fmt.Fprintln(out, "Created", configFile)
		return nil
	}}
	initCmd.Flags().StringVar(&configFile, "file", "k8g-config.json", "New config path (never overwritten)")
	conf.AddCommand(initCmd)
	root.AddCommand(conf)
	root.AddCommand(compareCommand(out, &output, &requireComplete, &failOn))
	root.AddCommand(explainCommand(out, &output))
	root.AddCommand(guardianCommand(out, &output))
	root.AddCommand(cloudContextCommand(out, &cfg, &kubeconfig, &inCluster, &allowExec, &output))
	root.AddCommand(logsCommand(out, &cfg, &kubeconfig, &inCluster, &allowExec))
	collect := func(ctx context.Context) (domain.Bundle, error) {
		timeout, _ := time.ParseDuration(cfg.Timeout)
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		opts := collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllNamespaces: all, AllowExecAuth: allowExec, Timeout: timeout, PageSize: cfg.PageSize, MaxObjects: cfg.MaxObjects, CertManager: certManager, PolicyReports: policyReports, ClusterPolicyReports: clusterPolicyReports, TrivyReports: trivyReports, GatewayAPI: gatewayAPI, VPA: vpa, FluxCD: fluxCD, GatekeeperConstraints: gatekeeperConstraints, KumaMeshInsight: kumaMeshInsight, SchedulingSimulation: schedulingSimulation, CiliumPolicies: ciliumPolicies, CalicoPolicies: calicoPolicies, AntreaPolicies: antreaPolicies}
		log := logx.From(ctx).Named("collect")
		started := time.Now()
		client, restCfg, id, err := collector.Connect(opts)
		if err != nil {
			log.Debugf("cannot connect to the cluster: %s", err)
			return domain.Bundle{}, fail(1, err.Error())
		}
		b := collector.Collect(ctx, client, restCfg, id, opts)
		logCollection(log, b, time.Since(started))
		return b, nil
	}
	// connectForWatch opens the long-lived connection used by watch
	// --trigger-on-change; it must outlive any single bounded collection.
	connectForWatch := func() (dynamic.Interface, error) {
		timeout, _ := time.ParseDuration(cfg.Timeout)
		client, _, _, err := collector.Connect(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllNamespaces: all, AllowExecAuth: allowExec, Timeout: timeout, PageSize: cfg.PageSize, MaxObjects: cfg.MaxObjects})
		return client, err
	}
	// connectForAuth returns the REST config for --serviceaccount-auth
	// (TokenReview/SubjectAccessReview). The namespace mirrors collect's
	// AllNamespaces handling ("" = all) so authorization is scoped to what this
	// process can read.
	connectForAuth := func() (*rest.Config, string, error) {
		timeout, _ := time.ParseDuration(cfg.Timeout)
		restCfg, _, err := collector.ConnectForAuthChecks(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllNamespaces: all, AllowExecAuth: allowExec, Timeout: timeout, PageSize: cfg.PageSize, MaxObjects: cfg.MaxObjects})
		namespace := cfg.Namespace
		if all {
			namespace = ""
		}
		return restCfg, namespace, err
	}
	root.AddCommand(watchCommand(out, &cfg, &output, &requireComplete, &failOn, &all, collect, connectForWatch))
	root.AddCommand(planCommand(out, &output, collect))
	root.AddCommand(remediateCommand(out, &output, connectForAuth))
	root.AddCommand(apiCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(mcpCommand(&cfg, collect))
	root.AddCommand(metricsCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(alertmanagerWebhookCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(genericWebhookCommands(out, errOut, &cfg, collect)...)
	root.AddCommand(sentryWebhookCommands(out, errOut, &cfg, collect)...)
	root.AddCommand(a2aCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(guardianWebhookCommand(out, errOut))
	root.AddCommand(integrationsCommand(out, errOut))
	root.AddCommand(modelsCommand(out))
	root.AddCommand(aiCommand(out, &output))
	root.AddCommand(storeCommand(out))
	root.AddCommand(outboxCommand(out, &output))
	root.AddCommand(dbCommand(out))
	root.AddCommand(rulesCommand(out, &output))
	root.AddCommand(learnCommand(out, &output, learnedConf))
	root.AddCommand(consoleCommand(out, &cfg, &all, collect, logs))
	root.AddCommand(investigationsCommand(out, &output))
	root.AddCommand(runbookDocsCommand(out, errOut, &output))
	root.AddCommand(queryCommand(out, &output))
	root.AddCommand(rbacCommand(out, &output, &cfg.Namespace, collect))
	root.AddCommand(reachCommand(out, &output, &cfg.Namespace, &all, collect))
	root.AddCommand(probeTCPCommand(out))
	root.AddCommand(rankingCommand(out, &output))
	run := func(cmd *cobra.Command, args []string) (err error) {
		ctx, span := telemetry.Tracer().Start(cmd.Context(), "k8g."+cmd.Name(), trace.WithAttributes(telemetry.String("namespace", cfg.Namespace)))
		cmd.SetContext(ctx)
		runCounter, _ := telemetry.Meter().Int64Counter("k8g.runs", metric.WithDescription("CLI invocations of scan/diagnose/investigate/topology/replay/incidents"))
		runCounter.Add(ctx, 1, metric.WithAttributes(telemetry.String("command", cmd.Name())))
		defer func() {
			span.SetAttributes(telemetry.Bool("failed", err != nil))
			span.End()
			if err != nil {
				failedCounter, _ := telemetry.Meter().Int64Counter("k8g.runs.failed", metric.WithDescription("CLI invocations that returned a non-nil error"))
				failedCounter.Add(context.Background(), 1, metric.WithAttributes(telemetry.String("command", cmd.Name())))
			}
		}()
		if err := rf.validate(cmd, incidentsDB); err != nil {
			return err
		}
		headers, err := headerFlags.resolve(logFor(cmd, "probes"), probeEndpoints{loki: lokiEndpoint, prometheus: prometheusEndpoint, tempo: tempoEndpoint, elasticsearch: elasticsearchEndpoint, jaeger: jaegerEndpoint})
		if err != nil {
			return fail(2, err.Error())
		}
		extRunner, err := extFlags.build()
		if err != nil {
			return err
		}
		defer extRunner.Close()
		localRules, err := extFlags.rules(cmd.Context())
		if err != nil {
			return err
		}
		if cmd.Name() == "investigate" {
			if logLookback < time.Minute || logLookback > 24*time.Hour {
				return fail(2, "--log-lookback must be between 1m and 24h")
			}
			if err := changes.ValidateWindow(changesWindow); err != nil {
				return fail(2, "--changes-window: "+err.Error())
			}
			timeout, _ := time.ParseDuration(cfg.Timeout)
			innerCtx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			cmd.SetContext(innerCtx)
		}
		var b domain.Bundle
		if cmd.Name() == "replay" || (cmd.Name() == "incidents" || cmd.Name() == "investigate") && file != "" {
			if file == "" {
				return fail(2, "replay requires --file")
			}
			if decryptKeyFile != "" {
				key, kerr := store.LoadVaultKey(decryptKeyFile)
				if kerr != nil {
					return fail(2, "cannot load vault key: "+kerr.Error())
				}
				b, err = store.OpenVault(file, key, decryptExpectCluster)
			} else {
				b, err = evidence.Load(file)
			}
			if err != nil {
				return fail(bundleExit(err), "cannot read evidence bundle: "+err.Error())
			}
		} else {
			collectCtx, collectSpan := telemetry.Tracer().Start(cmd.Context(), "k8g.collect")
			b, err = collect(collectCtx)
			collectSpan.SetAttributes(telemetry.Int("evidenceCount", len(b.Evidence)), telemetry.String("clusterIdentity", b.ClusterIdentity))
			collectSpan.End()
			evidenceHistogram, _ := telemetry.Meter().Int64Histogram("k8g.evidence.count", metric.WithDescription("Evidence records in one collected bundle"))
			evidenceHistogram.Record(collectCtx, int64(len(b.Evidence)))
			if err != nil {
				return err
			}
		}
		if export != "" {
			if err := evidence.Save(export, b); err != nil {
				return fail(1, "cannot export evidence: "+err.Error())
			}
		}
		analyzeCtx, analyzeSpan := telemetry.Tracer().Start(cmd.Context(), "k8g.analyze")
		r := analyzers.Analyze(b)
		if cmd.Name() != "topology" {
			extRunner.ApplyScoped(analyzeCtx, b, &r, externalScope(cmd, args))
			localRules.Apply(b, &r, time.Now())
			// Routine hours are those of when the evidence was collected,
			// so a replayed bundle is judged at its own time.
			extFlags.learned.annotate(cmd.Context(), &r, b.CollectedAt)
		}
		analyzeSpan.SetAttributes(telemetry.Int("findingsCount", len(r.Findings)), telemetry.String("status", r.Status))
		analyzeSpan.End()
		findingsHistogram, _ := telemetry.Meter().Int64Histogram("k8g.findings.count", metric.WithDescription("Findings produced by one analysis pass"))
		findingsHistogram.Record(analyzeCtx, int64(len(r.Findings)), metric.WithAttributes(telemetry.String("status", r.Status)))
		if prometheusEndpoint != "" && cmd.Name() != "topology" {
			promClient, perr := prometheus.New(prometheusEndpoint, 15*time.Second)
			if perr != nil {
				return fail(2, "invalid --prometheus-endpoint: "+perr.Error())
			}
			promClient.Headers = headers.prometheus
			probeNamespace := cfg.Namespace
			if all {
				probeNamespace = ""
			}
			probeCtx, probeSpan := telemetry.Tracer().Start(cmd.Context(), "k8g.metrics-probe")
			probeFindings, perr := metricsprobe.Probe(probeCtx, promClient, r.Cluster, probeNamespace, prometheusThreshold, r.Status, time.Now().UTC())
			probeSpan.SetAttributes(telemetry.Int("findingsCount", len(probeFindings)), telemetry.Bool("failed", perr != nil))
			probeSpan.End()
			// A failing metrics backend is a coverage gap for this optional
			// evidence class, not a reason to discard the Kubernetes API
			// analysis. It is recorded as a limitation, never reported as "no
			// saturation".
			if perr != nil {
				r.Limitations = append(r.Limitations, "Prometheus metrics probe unavailable, so no live CPU/memory/PVC saturation Findings were evaluated this run: "+evidence.Safe(perr.Error()))
			}
			if len(probeFindings) > 0 {
				r.Findings = append(r.Findings, probeFindings...)
				r.Limitations = append(r.Limitations, "Metrics-probe Findings (pod.cpu-saturated, pod.cpu-throttled, pod.memory-saturated, pod.cpu-overprovisioned, pod.cpu-underprovisioned, pod.memory-overprovisioned, pod.memory-underprovisioned, pvc.capacity-saturated) reflect a live external Prometheus query made at report time, not the Kubernetes API; absence of such a Finding is not proof of healthy resource usage if that backend lacks cAdvisor/kube-state-metrics/kubelet-volume-stats data for a given resource.")
			}
		}
		// anomalyFindings is kept outside the baseline block so the investigate
		// advisor block below can attach AI notes once the advisor is built.
		var anomalyFindings []domain.Finding
		var anomalySignals map[string]domain.AnomalySignal
		if cmd.Name() == "investigate" && baselineFile != "" {
			anomalyExceptions := map[string]string{}
			for _, entry := range anomalyExcludeFlags {
				key, reason, ok := strings.Cut(entry, "=")
				if !ok || key == "" || reason == "" || strings.Count(key, "/") != 2 {
					return fail(2, `--anomaly-exclude must be "Kind/namespace/name=reason"`)
				}
				anomalyExceptions[key] = reason
			}
			loadedBaseline, lerr := monitor.LoadBaseline(baselineFile)
			if lerr != nil {
				return fail(1, "cannot load anomaly baseline: "+lerr.Error())
			}
			if loadedBaseline != nil && loadedBaseline.Cluster != b.Cluster {
				reason := "belongs to a different cluster identity"
				if loadedBaseline.Cluster == "" {
					reason = "predates cluster-identity tracking and cannot be verified safe to reuse"
				}
				return fail(2, fmt.Sprintf("baseline file %s: refusing to reuse its learned history for cluster %q -- delete it to start a fresh baseline for this cluster", reason, b.Cluster))
			}
			// Each investigate run contributes one sample to the shared
			// baseline file; anomalies only surface once earlier runs (watch or
			// investigate) have built a mean and deviation.
			anomalyClassifier := monitor.NewClassifier(loadedBaseline, anomalyExceptions)
			anomalyFindings, _, _ = anomalyClassifier.Classify(&r, b)
			anomalySignals = anomalyClassifier.Signals()
			analyzers.SortFindings(r.Findings)
			if err := monitor.SaveBaseline(baselineFile, anomalyClassifier.Capture(b.Cluster)); err != nil {
				return fail(1, "cannot persist anomaly baseline: "+storageError(err))
			}
		} else if anomalyAIExplain {
			return fail(2, "--anomaly-ai-explain requires --baseline-file")
		}
		var targetEvidence domain.Evidence
		// allFindings keeps the unscoped findings for the recent-changes
		// view, which looks at the target's whole ownership scope.
		var allFindings []domain.Finding
		if cmd.Name() == "incidents" {
			r.Incidents = incidents.Group(r)
			if incidentsDB != "" {
				// Persist topology only alongside the user's explicitly
				// configured incident database; the default scan remains
				// stateless.
				store, err := incidentstore.Open(incidentsDB)
				if err != nil {
					return fail(1, "cannot open incidents database: "+storageError(err))
				}
				defer store.Close()
				observedAt := time.Now().UTC()
				if err := store.Upsert(cmd.Context(), b.Cluster, b.Namespace, r.Incidents, observedAt, domain.ResolvableCoverage(r.Coverage), export); err != nil {
					return fail(1, "cannot persist incidents: "+storageError(err))
				}
				if err := store.SaveKnowledgeGraph(cmd.Context(), b.Cluster, b.Namespace, r.Topology, b.CollectedAt); err != nil {
					return fail(1, "cannot persist knowledge graph: "+storageError(err))
				}
				if rf.enabled {
					if _, err := rankReport(cmd.Context(), store, rf.scope, &r, anomalySignals, true); err != nil {
						return fail(1, "cannot rank incidents: "+err.Error())
					}
				}
			}
		}
		if cmd.Name() == "scan" && rf.enabled {
			if err := rankWithDB(cmd.Context(), incidentsDB, rf.scope, &r, anomalySignals); err != nil {
				return err
			}
		}
		if cmd.Name() == "diagnose" || cmd.Name() == "investigate" {
			targetNamespace, targetKind, targetName, perr := domain.ParseTarget(args[0])
			if perr != nil {
				return fail(2, perr.Error())
			}
			if targetNamespace != "" && !domain.InScope(b.Namespace, targetNamespace) {
				return fail(2, "the target's namespace must be one of the collected namespaces")
			}
			kind := strings.ToLower(targetKind)
			target := ""
			for _, node := range r.Topology.Nodes {
				if strings.ToLower(node.Resource.Kind) == kind && node.Resource.Name == targetName && node.Observed && (targetNamespace == "" || node.Resource.Namespace == targetNamespace) {
					if target != "" {
						return fail(2, "ambiguous target: name it as namespace/kind/name")
					}
					target = node.ID
				}
			}
			if target == "" {
				return fail(3, "target was not observed; check kind/name, namespace and coverage")
			}
			related := graph.Related(r.Topology, target)
			for _, e := range b.Evidence {
				if e.Observation.Ref.Key() == target {
					targetEvidence = e
					break
				}
			}
			allFindings = r.Findings
			filtered := []domain.Finding{}
			for _, finding := range r.Findings {
				if related[finding.Resource.Key()] {
					filtered = append(filtered, finding)
				}
			}
			r.Findings = filtered
			if len(anomalyFindings) > 0 {
				// Skip anomaly Findings scoped out of the target's related set
				// so no model call is spent on them.
				stillRelated := anomalyFindings[:0]
				for _, f := range anomalyFindings {
					if related[f.Resource.Key()] {
						stillRelated = append(stillRelated, f)
					}
				}
				anomalyFindings = stillRelated
			}
			if cmd.Name() == "investigate" && rf.enabled {
				if err := rankWithDB(cmd.Context(), incidentsDB, rf.scope, &r, anomalySignals); err != nil {
					return err
				}
				// The planner treats Findings[0] as the primary finding; it
				// always receives severity order, and a global order is
				// restored for output after it runs.
				r.Findings = ranking.ReorderFindings(r.Findings, ranking.ScopeWithinSeverity)
			}
		}
		if cmd.Name() == "investigate" {
			if runbooksPath != "" && (incidentsDB == "" || cfg.LLM != "choice") {
				return fail(2, "--runbooks-path requires --db and --llm choice")
			}
			if activeContext && cfg.LLM != "choice" {
				return fail(2, "--active-context requires --llm choice")
			}
			if embeddingOpts.configured() && runbooksPath == "" {
				return fail(2, "--embedding-endpoint and --embedding-model require --runbooks-path")
			}
			queryEmbedder, eerr := embeddingOpts.build(queryEmbeddingTimeout)
			if eerr != nil {
				return fail(2, eerr.Error())
			}
			defer modelSetupState.close()
			var advisor planner.Advisor
			if cfg.LLM == "choice" {
				built, berr := mf.build()
				if berr != nil {
					return fail(2, berr.Error())
				}
				advisor = built
				// Compared after build: with --model-config the profiles'
				// own timeouts apply, not the --model-timeout flag.
				if runTimeout, _ := time.ParseDuration(cfg.Timeout); built != nil && mf.maxBuiltTimeout >= runTimeout {
					logx.From(cmd.Context()).Named("advisor").Warnf("model request timeout %s (--model-timeout or the profile's timeout) is not shorter than --timeout %s, which bounds the whole investigation including model calls; raise --timeout so a slow or cold model can answer", mf.maxBuiltTimeout, runTimeout)
				}
			}
			// With a model outside this machine (hosted or on-premises),
			// every identifier of the snapshot is registered for
			// pseudonymization and the deny-list, and a target in a
			// denied namespace stops the run before any request is built.
			egressGuard := modelSetupState.externalGuard()
			if egressGuard != nil {
				registerBundleIdentifiers(egressGuard, b, r)
				if egressGuard.NamespaceDenied(b.Namespace) || deniedRef(egressGuard, targetEvidence.Observation.Ref) {
					return fail(2, "the model egress policy denies sending data about namespace "+targetEvidence.Observation.Ref.Namespace+" to a model outside this machine: rerun with --llm off or a loopback model")
				}
			}
			if len(anomalyFindings) > 0 && anomalyAIExplain {
				// Assert on the unwrapped advisor: graphContextAdvisor does not
				// implement local.Explainer, and reusing it keeps a single
				// model budget.
				if explainer, ok := advisor.(local.Explainer); ok {
					explainAnomalies(cmd.Context(), &r, anomalyFindings, explainer, mf.Model(), anomalyAIMaxFindings)
				}
			}
			// Historical graph context needs an advisor and --db; active
			// context (target neighborhood plus an Observation snapshot) is a
			// separate opt-in via --active-context. Without these flags the
			// default prompt and deterministic planner path are unchanged.
			// similarIncidents, set by hybrid retrieval, also go to the
			// output (Investigation.SimilarIncidents).
			var similarIncidents []similarIncident
			if advisor != nil && targetEvidence.Observation.Ref.Name != "" && (incidentsDB != "" || activeContext) {
				var history domain.Graph
				var runbookResults []incidentstore.RunbookSearchResult
				if incidentsDB != "" {
					store, err := incidentstore.Open(incidentsDB)
					if err != nil {
						return fail(1, "cannot open incidents database for graph context: "+storageError(err))
					}
					var queryErr error
					history, queryErr = store.KnowledgeSubgraph(cmd.Context(), b.Cluster, b.Namespace, []string{targetEvidence.Observation.Ref.Key()}, 2, time.Time{}, maxAdvisorHistoryNodes)
					if queryErr == nil && runbooksPath != "" {
						collectionID, collectionErr := runbookdocs.CollectionID(runbooksPath)
						hybrid := false
						if collectionErr == nil && queryEmbedder != nil {
							// Hybrid retrieval when the collection has vectors
							// for this model; otherwise, or when the embedding
							// endpoint fails, the lexical path below runs.
							currentIncident := ""
							if groups := incidents.Group(r); len(groups) > 0 {
								currentIncident = groups[0].ID
							}
							var retrieved advisorRetrieval
							retrieved, queryErr = retrieveAdvisorContext(cmd.Context(), store, collectionID, sourceFrom(queryEmbedder), targetEvidence.Observation.Ref, withoutExternalFindings(r.Findings), b.Cluster, b.Namespace, currentIncident, logFor(cmd, "rag"))
							hybrid = retrieved.hybrid
							runbookResults, similarIncidents = retrieved.runbooks, retrieved.incidents
						}
						if collectionErr != nil {
							queryErr = collectionErr
						} else if queryErr == nil && !hybrid {
							// Entity-linked runbooks name this exact Kind/Name,
							// so they rank ahead of term-frequency matches.
							var entityResults []incidentstore.RunbookSearchResult
							entityResults, queryErr = store.FindRunbookDocumentsByEntity(cmd.Context(), collectionID, targetEvidence.Observation.Ref.Kind, targetEvidence.Observation.Ref.Namespace, targetEvidence.Observation.Ref.Name, 5)
							if queryErr == nil {
								var terms []string
								for i, finding := range withoutExternalFindings(r.Findings) {
									if i == 5 {
										break
									}
									terms = append(terms, finding.Analyzer, finding.Resource.Kind, finding.Severity)
								}
								var searchResults []incidentstore.RunbookSearchResult
								if len(terms) > 0 {
									searchResults, queryErr = store.SearchRunbookDocuments(cmd.Context(), collectionID, strings.Join(terms, " "), 5)
								}
								seen := make(map[string]bool, len(entityResults))
								runbookResults = append(runbookResults, entityResults...)
								for _, res := range entityResults {
									seen[res.ID] = true
								}
								for _, res := range searchResults {
									if seen[res.ID] {
										continue
									}
									seen[res.ID] = true
									runbookResults = append(runbookResults, res)
								}
								if len(runbookResults) > 5 {
									runbookResults = runbookResults[:5]
								}
							}
						}
					}
					closeErr := store.Close()
					if queryErr != nil {
						return fail(1, "cannot query historical graph context: "+queryErr.Error())
					}
					if closeErr != nil {
						return fail(1, "cannot close incidents database after graph context: "+closeErr.Error())
					}
				}
				var active domain.Graph
				var activeMetrics activeObservation
				if activeContext {
					// Recomputed: the related set used to filter Findings above
					// is scoped to its own block.
					related := graph.Related(r.Topology, targetEvidence.Observation.Ref.Key())
					for _, n := range r.Topology.Nodes {
						if related[n.ID] {
							active.Nodes = append(active.Nodes, n)
						}
					}
					for _, e := range r.Topology.Edges {
						if related[e.From] && related[e.To] {
							active.Edges = append(active.Edges, e)
						}
					}
					o := targetEvidence.Observation
					activeMetrics = activeObservation{Phase: o.Phase, Node: o.Node, Desired: o.Desired, Available: o.Available, CreatedReplicas: o.CreatedReplicas, ReadyEndpoints: o.ReadyEndpoints, Generation: o.Generation, ObservedGeneration: o.ObservedGeneration}
				}
				advisor = graphContextAdvisor{inner: advisor, graph: history, runbooks: runbookResults, incidents: similarIncidents, activeGraph: active, activeMetrics: activeMetrics, guard: egressGuard}
			}
			investigateCtx, investigateSpan := telemetry.Tracer().Start(cmd.Context(), "k8g.investigate", trace.WithAttributes(telemetry.Int("maxSteps", maxSteps), telemetry.Bool("advisor", advisor != nil), telemetry.Bool("adaptive", adaptive)))
			var result planner.Result
			var err error
			switch {
			case adaptive && (lokiEndpoint != "" || prometheusEndpoint != "" || tempoEndpoint != "" || elasticsearchEndpoint != "" || jaegerEndpoint != "" || connectivityProbeTo != "" || connectivityProbePodTo != "" || connectivityProbeEphemeralTo != "" || len(connectivityProbePath) > 0):
				var probes []planner.NamedProbe
				// Kept so trace-graph correlation after RunAdaptiveWithProbes
				// reuses the same clients.
				var tempoClientForGraph *tempo.Client
				var jaegerClientForGraph *jaeger.Client
				if lokiEndpoint != "" {
					client, cerr := loki.New(lokiEndpoint, 15*time.Second)
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					client.Headers = headers.loki
					// TargetQuery detects which namespace label this Loki
					// indexes (Promtail, OTel/Alloy, Fluent Bit, ...) instead
					// of assuming one label schema.
					query := loki.TargetQuery(cmd.Context(), client, targetEvidence.Observation.Ref.Kind, targetEvidence.Observation.Ref.Namespace, targetEvidence.Observation.Ref.Name)
					probes = append(probes, planner.NamedProbe{Name: "logs", Probe: loki.Probe{Client: client, Lookback: logLookback}, Query: query, Limit: logLimit})
				}
				if prometheusEndpoint != "" {
					client, cerr := prometheus.New(prometheusEndpoint, 15*time.Second)
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					client.Headers = headers.prometheus
					// Uses the cAdvisor series the saturation probe already
					// requires, so no extra backend data is needed beyond
					// --prometheus-endpoint.
					query := prometheus.TargetQuery(targetEvidence.Observation.Ref.Kind, targetEvidence.Observation.Ref.Namespace, targetEvidence.Observation.Ref.Name)
					probes = append(probes, planner.NamedProbe{Name: "metrics", Probe: prometheus.Probe{Client: client}, Query: query})
				}
				if tempoEndpoint != "" {
					client, cerr := tempo.New(tempoEndpoint, 15*time.Second)
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					client.Headers = headers.tempo
					// Filters on the resource-name span attribute; no
					// backend-specific schema is assumed.
					query := tempo.TargetQuery(targetEvidence.Observation.Ref.Kind, targetEvidence.Observation.Ref.Name)
					probes = append(probes, planner.NamedProbe{Name: "traces", Probe: tempo.Probe{Client: client}, Query: query, Limit: traceLimit})
					tempoClientForGraph = client
				}
				if elasticsearchEndpoint != "" {
					if elasticsearchIndex == "" {
						return fail(2, "--elasticsearch-endpoint requires --elasticsearch-index")
					}
					client, cerr := elasticsearch.New(elasticsearchEndpoint, elasticsearchIndex, 15*time.Second)
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					client.Headers = headers.elasticsearch
					// A plain resource-name query works across log-shipping
					// schemas; no field mapping such as kubernetes.pod.name is
					// assumed in the index.
					probes = append(probes, planner.NamedProbe{Name: "logs-elasticsearch", Probe: elasticsearch.Probe{Client: client, Lookback: logLookback}, Query: targetEvidence.Observation.Ref.Name, Limit: elasticsearchLimit})
				}
				if jaegerEndpoint != "" {
					client, cerr := jaeger.New(jaegerEndpoint, 15*time.Second)
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					client.Headers = headers.jaeger
					// Jaeger search requires a service name, so the resource
					// name is used as the search term; Tags also filters on
					// resource.k8s.pod.name so a result must carry the resource
					// identity, not just a matching service name.
					probes = append(probes, planner.NamedProbe{Name: "traces-jaeger", Probe: jaeger.Probe{Client: client, Tags: jaeger.TargetTags(targetEvidence.Observation.Ref.Kind, targetEvidence.Observation.Ref.Name)}, Query: targetEvidence.Observation.Ref.Name, Limit: jaegerLimit})
					jaegerClientForGraph = client
				}
				if connectivityProbeTo != "" {
					if targetEvidence.Observation.Ref.Kind != "Pod" {
						return fail(2, "--probe-connectivity-to requires the investigate target to be a Pod")
					}
					container := connectivityProbeContainer
					if container == "" {
						if len(targetEvidence.Observation.Containers) == 0 {
							return fail(2, "--probe-connectivity-to: target Pod has no known containers; set --probe-connectivity-container explicitly")
						}
						container = targetEvidence.Observation.Containers[0].Name
					}
					connectTimeout, _ := time.ParseDuration(cfg.Timeout)
					restCfg, execClient, _, cerr := collector.ConnectForConnectivityProbe(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllowExecAuth: allowExec, Timeout: connectTimeout})
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					query := connectivity.FormatExecQuery(targetEvidence.Observation.Ref.Namespace, targetEvidence.Observation.Ref.Name, container, connectivityProbeTo)
					probes = append(probes, planner.NamedProbe{Name: "connectivity-exec", Probe: connectivity.ExecProbe{Config: restCfg, Clientset: execClient}, Query: query, Limit: 1})
				}
				if connectivityProbePodTo != "" {
					if targetEvidence.Observation.Ref.Kind != "Pod" {
						return fail(2, "--probe-connectivity-pod-to requires the investigate target to be a Pod")
					}
					if connectivityProbeImage == "" {
						return fail(2, "--probe-connectivity-pod-to requires --probe-connectivity-image (this exact k8g build's own pinned image reference; never defaulted or guessed)")
					}
					connectTimeout, _ := time.ParseDuration(cfg.Timeout)
					_, podClient, _, cerr := collector.ConnectForConnectivityProbe(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllowExecAuth: allowExec, Timeout: connectTimeout})
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					query := connectivity.FormatPodQuery(targetEvidence.Observation.Ref.Namespace, targetEvidence.Observation.Ref.Name, connectivityProbePodTo)
					probes = append(probes, planner.NamedProbe{Name: "connectivity-pod", Probe: connectivity.PodProbe{Clientset: podClient, Image: connectivityProbeImage}, Query: query, Limit: 1})
				}
				if connectivityProbeEphemeralTo != "" {
					if targetEvidence.Observation.Ref.Kind != "Pod" {
						return fail(2, "--probe-connectivity-ephemeral-to requires the investigate target to be a Pod")
					}
					if connectivityProbeImage == "" {
						return fail(2, "--probe-connectivity-ephemeral-to requires --probe-connectivity-image (this exact k8g build's own pinned image reference; never defaulted or guessed)")
					}
					connectTimeout, _ := time.ParseDuration(cfg.Timeout)
					_, ephemeralClient, _, cerr := collector.ConnectForConnectivityProbe(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllowExecAuth: allowExec, Timeout: connectTimeout})
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					query := connectivity.FormatEphemeralQuery(targetEvidence.Observation.Ref.Namespace, targetEvidence.Observation.Ref.Name, connectivityProbeEphemeralTo)
					probes = append(probes, planner.NamedProbe{Name: "connectivity-ephemeral", Probe: connectivity.EphemeralProbe{Clientset: ephemeralClient, Image: connectivityProbeImage}, Query: query, Limit: 1})
				}
				if len(connectivityProbePath) > 0 {
					// Unlike the single-destination flags above, each path hop
					// is a complete Format*Query string naming its own
					// namespace/pod[/container], so one chain can span several
					// Pods.
					switch connectivityProbePathMechanism {
					case "exec", "":
						connectivityProbePathMechanism = "exec"
					case "pod", "ephemeral":
						if connectivityProbeImage == "" {
							return fail(2, "--probe-connectivity-path-mechanism="+connectivityProbePathMechanism+" requires --probe-connectivity-image (this exact k8g build's own pinned image reference; never defaulted or guessed)")
						}
					default:
						return fail(2, "--probe-connectivity-path-mechanism must be exec, pod, or ephemeral")
					}
					connectTimeout, _ := time.ParseDuration(cfg.Timeout)
					pathRestCfg, pathClient, _, cerr := collector.ConnectForConnectivityProbe(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllowExecAuth: allowExec, Timeout: connectTimeout})
					if cerr != nil {
						return fail(2, cerr.Error())
					}
					for i, hop := range connectivityProbePath {
						var hopProbe planner.ExternalProbe
						switch connectivityProbePathMechanism {
						case "exec":
							hopProbe = connectivity.ExecProbe{Config: pathRestCfg, Clientset: pathClient}
						case "pod":
							hopProbe = connectivity.PodProbe{Clientset: pathClient, Image: connectivityProbeImage}
						case "ephemeral":
							hopProbe = connectivity.EphemeralProbe{Clientset: pathClient, Image: connectivityProbeImage}
						}
						probes = append(probes, planner.NamedProbe{Name: fmt.Sprintf("%s%d", connectivity.ConnectivityPathHopPrefix, i+1), Probe: hopProbe, Query: hop, Limit: 1})
					}
				}
				if probeTimeout > 0 {
					for i := range probes {
						probes[i].Timeout = probeTimeout
					}
				}
				// Each probe sends at most once, so a buffer of len(probes)
				// never drops an event. A nil channel (no --probe-progress)
				// makes the send a no-op.
				var progressCh chan domain.ExternalProbeResult
				if probeProgress {
					progressCh = make(chan domain.ExternalProbeResult, len(probes))
				}
				result, err = planner.RunAdaptiveWithProbes(investigateCtx, b, r, advisor, maxSteps, probes, progressCh)
				if probeProgress {
					// Probes that outlived ctx's deadline never sent and are
					// also absent from result.ExternalProbes. Drain without
					// closing, per RunAdaptiveWithProbes' contract.
					for drained := len(progressCh); drained > 0; drained-- {
						p := <-progressCh
						status := "ok"
						if p.Err != "" {
							status = "err: " + p.Err
						}
						fmt.Fprintf(cmd.ErrOrStderr(), "probe %s finished (%s) in %s\n", p.Probe, status, p.End.Sub(p.Start).Round(time.Millisecond))
					}
				}
				if err == nil && (tempoClientForGraph != nil || jaegerClientForGraph != nil) {
					candidates := make([]domain.ResourceRef, len(b.Evidence))
					for i, e := range b.Evidence {
						candidates[i] = e.Observation.Ref
					}
					result.TraceCorrelatedEdges = tracegraph.FetchAndCorrelate(investigateCtx, result.ExternalProbes, tempoClientForGraph, jaegerClientForGraph, candidates, traceGraphLimit)
				}
			case adaptive:
				result, err = planner.RunAdaptive(investigateCtx, b, r, advisor, maxSteps)
			default:
				result, err = planner.RunBounded(investigateCtx, b, r, advisor, maxSteps)
			}
			investigateSpan.SetAttributes(telemetry.String("stopReason", result.StopReason))
			investigateSpan.End()
			investigateCounter, _ := telemetry.Meter().Int64Counter("k8g.investigate.runs", metric.WithDescription("Bounded investigation runs, by stop reason"))
			investigateCounter.Add(investigateCtx, 1, metric.WithAttributes(telemetry.String("stopReason", result.StopReason)))
			if err != nil {
				return fail(2, err.Error())
			}
			r.Investigation = &result
			r.Investigation.RecentChanges = changes.ForTarget(b, r.Topology, allFindings, targetEvidence.Observation.Ref.Key(), changesWindow)
			r.Investigation.SimilarIncidents = similarIncidents
			if incidentsDB != "" {
				store, err := incidentstore.Open(incidentsDB)
				if err != nil {
					return fail(1, "cannot open incidents database: "+storageError(err))
				}
				// The target-scoped diagnosis still uses the full collected
				// topology as context for later runs against the same database.
				if err := store.SaveKnowledgeGraph(cmd.Context(), b.Cluster, b.Namespace, r.Topology, b.CollectedAt); err != nil {
					_ = store.Close()
					return fail(1, "cannot persist knowledge graph: "+storageError(err))
				}
				// r.Findings is already scoped to the target, so Group returns
				// at most one Incident. Its Resource is the ownership root
				// (e.g. the owning Deployment), which may differ from the
				// target, so take the first group.
				if groups := incidents.Group(r); len(groups) > 0 {
					now := time.Now().UTC()
					pk, err := store.PriorKnowledge(cmd.Context(), groups[0].ID, now, priorIncidentMaxAge)
					if err != nil {
						_ = store.Close()
						return fail(1, "cannot look up prior incident knowledge: "+err.Error())
					}
					r.Investigation.PriorKnowledge = pk
					windowStart := now.Add(-concurrentIncidentWindow)
					if pk != nil && pk.FirstSeen.Before(windowStart) {
						windowStart = pk.FirstSeen
					}
					related, err := store.CorrelateIncidents(cmd.Context(), b.Cluster, b.Namespace, groups[0].Resource, groups[0].ID, [2]time.Time{windowStart, now}, 20)
					if err != nil {
						_ = store.Close()
						return fail(1, "cannot look up concurrent incidents: "+err.Error())
					}
					r.Investigation.ConcurrentIncidents = append(r.Investigation.ConcurrentIncidents, related...)
					// Appends to the incident's investigation history so
					// recurring fingerprints keep every past hypothesis and
					// plan.
					if err := store.SaveInvestigation(cmd.Context(), groups[0].ID, b.Cluster, b.Namespace, groups[0].Resource.Kind, groups[0].Resource.Name, now, result); err != nil {
						_ = store.Close()
						return fail(1, "cannot persist investigation history: "+storageError(err))
					}
				}
				if err := store.Close(); err != nil {
					return fail(1, "cannot close incidents database: "+err.Error())
				}
			}
			if refreshTarget && cmd.Context().Err() == nil {
				timeout, _ := time.ParseDuration(cfg.Timeout)
				_, restCfg, cluster, err := collector.Connect(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, AllowExecAuth: allowExec, Timeout: timeout})
				if err != nil {
					return fail(1, "cannot connect for target refresh: "+err.Error())
				}
				if cluster != b.Cluster {
					return fail(3, "cluster identity changed before target refresh")
				}
				client, err := collector.ProbeClient(restCfg)
				if err != nil {
					return fail(1, "cannot configure bounded target refresh")
				}
				probe := collector.Refresh(cmd.Context(), client, cluster, targetEvidence)
				r.Investigation.Probe = &probe
			}
			r.Model.Mode = result.Mode
			r.Model.Calls = result.Calls
			if rf.enabled && rf.scope == ranking.ScopeGlobal {
				r.Findings = ranking.ReorderFindings(r.Findings, ranking.ScopeGlobal)
			}
		}
		if err := render(out, r, output, cmd.Name() == "topology"); err != nil {
			return fail(1, "cannot write output")
		}
		if explainFindings && output == "table" && cmd.Name() != "topology" {
			writeExplanations(out, r.Findings)
		}
		if requireComplete && r.Status == "partial" {
			return fail(3, "collection is partial")
		}
		if r.Investigation != nil {
			if r.Investigation.StopReason == "cancelled" || cmd.Context().Err() != nil {
				return fail(3, "investigation stopped at deadline or cancellation")
			}
			if p := r.Investigation.Probe; p != nil && p.Status != "unchanged" && p.Status != "changed" {
				return fail(3, "target refresh inconclusive: "+p.Status)
			}
		}
		if len(b.Evidence) == 0 && r.Status == "partial" {
			return fail(3, "no observations; collection is inconclusive")
		}
		for _, finding := range r.Findings {
			if failOn == "warning" || failOn == "critical" && finding.Severity == "critical" {
				return fail(6, "finding threshold triggered")
			}
		}
		return nil
	}
	for _, name := range []string{"scan", "diagnose", "investigate", "topology", "replay", "incidents"} {
		cmd := &cobra.Command{Use: name, Short: map[string]string{"scan": "Collect and analyze a read-only snapshot", "diagnose": "Analyze a target and its observed descendants", "topology": "Show declared resource relationships", "replay": "Analyze a local evidence bundle without network access"}[name], Args: cobra.NoArgs, RunE: run}
		if name == "diagnose" || name == "investigate" {
			cmd.Use = name + " [namespace/]kind/name"
			cmd.Args = cobra.ExactArgs(1)
		}
		if name == "investigate" {
			cmd.Short = "Run typed snapshot queries within a step budget; optional local A/B advisor"
			cmd.Flags().IntVar(&maxSteps, "max-steps", 1, "Snapshot query budget: 1-2, or 1-3 with --adaptive (its extra Topology probe); at most one model call")
			cmd.Flags().BoolVar(&refreshTarget, "refresh-target", false, "Perform one additional named GET; preserve baseline and verify resource UID")
			cmd.Flags().StringVar(&file, "file", "", "Offline evidence bundle instead of API collection")
			cmd.Flags().StringVar(&decryptKeyFile, "decrypt-key-file", "", "Evidence Vault AES-256 key file -- required when --file is an encrypted *.json.enc bundle")
			cmd.Flags().StringVar(&decryptExpectCluster, "expect-cluster", "", "Reject a decrypted --file bundle whose own Cluster does not match this -- catches a key or file pointed at the wrong cluster's evidence; empty replays without this extra scope check")
			mf.register(cmd, "Explicit loopback model origin, e.g. http://127.0.0.1:8088, or a provider base URL (see --model-provider)", "Model identifier served by the endpoint or provider")
			cmd.Flags().BoolVar(&adaptive, "adaptive", false, "Re-rank hypotheses by confidence after each step and stop before spending the full --max-steps budget once the leading one is confident enough")
			cmd.Flags().StringVar(&incidentsDB, "db", "", "Optional SQLite file: look up prior knowledge of a past Incident with this exact same fingerprint (same root resource UID); see 'incidents list'/'incidents show'")
			cmd.Flags().StringVar(&runbooksPath, "runbooks-path", "", "Optional local Markdown collection indexed by 'docs index'; requires --db and --llm choice")
			embeddingOpts.register(cmd, "optional: hybrid retrieval of --runbooks-path passages and similar past incidents for the advisor prompt; needs a collection indexed with the same --embedding-model")
			cmd.Flags().BoolVar(&activeContext, "active-context", false, "With --llm choice, add this investigation's own topology neighborhood and a bounded status/metrics snapshot of the target to the advisor prompt as explicitly labeled, untrusted JSON reference data; independent of --db/--runbooks-path")
			cmd.Flags().DurationVar(&priorIncidentMaxAge, "max-prior-incident-age", 24*time.Hour, "A looked-up prior Incident older than this is still reported but marked stale")
			cmd.Flags().DurationVar(&changesWindow, "changes-window", changes.DefaultWindow, "Look back this far (1m-24h) before the first failure signal of the target's workload for changes that preceded it (new ReplicaSet revisions, rescales, Node cordons and condition changes, GitOps applies); listed under investigation.recentChanges -- timing, never a causal claim")
			cmd.Flags().DurationVar(&concurrentIncidentWindow, "concurrent-incident-window", time.Hour, "Look back this far (or further, to cover the target's own prior Incident window if longer) for OTHER incidents in the same cluster/namespace with no ownership relation to this one -- correlation, never a causal claim")
			cmd.Flags().StringVar(&lokiEndpoint, "loki-endpoint", "", "Loki base URL (--adaptive only): run one real, concurrent recent-log query for the target alongside the existing snapshot-probe investigation, sharing the same deadline")
			cmd.Flags().IntVar(&logLimit, "log-limit", 50, "Maximum log lines to request from --loki-endpoint")
			cmd.Flags().DurationVar(&logLookback, "log-lookback", loki.DefaultProbeLookback, "How far back (1m-24h) the --loki-endpoint and --elasticsearch-endpoint log searches reach; widen it for a service that logs rarely")
			cmd.Flags().StringVar(&tempoEndpoint, "tempo-endpoint", "", "Tempo base URL (--adaptive only): run one real, concurrent recent-trace search for the target alongside the existing snapshot-probe investigation, sharing the same deadline")
			cmd.Flags().IntVar(&traceLimit, "trace-limit", 20, "Maximum traces to request from --tempo-endpoint")
			cmd.Flags().StringVar(&elasticsearchEndpoint, "elasticsearch-endpoint", "", "Elasticsearch base URL (--adaptive only): run one real, concurrent recent-log search for the target alongside the existing snapshot-probe investigation, sharing the same deadline")
			cmd.Flags().StringVar(&elasticsearchIndex, "elasticsearch-index", "", "Elasticsearch index (or pattern/alias) to search; required with --elasticsearch-endpoint")
			cmd.Flags().IntVar(&elasticsearchLimit, "elasticsearch-limit", 50, "Maximum hits to request from --elasticsearch-endpoint")
			cmd.Flags().StringVar(&jaegerEndpoint, "jaeger-endpoint", "", "Jaeger query service base URL (--adaptive only): run one real, concurrent recent-traces search for the target alongside the existing snapshot-probe investigation, sharing the same deadline")
			cmd.Flags().IntVar(&jaegerLimit, "jaeger-limit", 20, "Maximum traces to request from --jaeger-endpoint")
			headerFlags.register(cmd.Flags(), "loki", "tempo", "elasticsearch", "jaeger")
			cmd.Flags().IntVar(&traceGraphLimit, "trace-graph-limit", tracegraph.DefaultMaxTracesPerInvestigation, "(--tempo-endpoint/--jaeger-endpoint only) Maximum full traces to fetch by ID, AFTER the investigation itself already returned, to derive caller->callee edges from their own parent/child span structure (C5, see TraceCorrelatedEdges) -- each is one extra sequential call outside the probes' own shared deadline, so this is deliberately bounded separately from --trace-limit/--jaeger-limit")
			cmd.Flags().DurationVar(&probeTimeout, "probe-timeout", 0, "Bound each --*-endpoint probe's own call to this budget, on top of (never longer than) the shared investigation deadline; 0 leaves every probe bounded only by that shared deadline, as before this flag existed")
			cmd.Flags().BoolVar(&probeProgress, "probe-progress", false, "Print one line to stderr as soon as each --*-endpoint probe finishes, instead of only learning its outcome once the whole investigation returns")
			cmd.Flags().StringVar(&connectivityProbeTo, "probe-connectivity-to", "", "host:port (--adaptive only): exec into the target Pod and attempt a real TCP connection to this destination, reporting reachable/refused/timeout/inconclusive -- requires RBAC create on pods/exec (connectivityProbe.exec.enabled in the Helm chart), opt-in and off by default")
			cmd.Flags().StringVar(&connectivityProbeContainer, "probe-connectivity-container", "", "Container to exec into for --probe-connectivity-to; defaults to the target Pod's first container")
			cmd.Flags().StringVar(&connectivityProbePodTo, "probe-connectivity-pod-to", "", "host:port (--adaptive only): schedule a short-lived, dedicated probe Pod onto the target Pod's own node and attempt a real TCP connection to this destination, reporting reachable/refused/timeout/inconclusive -- tests reachability from the target's NODE, not literally from the target Pod itself; requires RBAC create/get/delete on pods and get on pods/log (connectivityProbe.dedicatedPod.enabled in the Helm chart) and --probe-connectivity-image, opt-in and off by default")
			cmd.Flags().StringVar(&connectivityProbeImage, "probe-connectivity-image", "", "This exact k8g build's own pinned image reference, used as the container image for --probe-connectivity-pod-to and --probe-connectivity-ephemeral-to; required, never defaulted or guessed")
			cmd.Flags().StringVar(&connectivityProbeEphemeralTo, "probe-connectivity-ephemeral-to", "", "host:port (--adaptive only): patch an ephemeral debug container directly onto the target Pod and attempt a real TCP connection to this destination, reporting reachable/refused/timeout/inconclusive -- tests reachability from literally inside the target Pod's own network namespace, the most accurate of the three connectivity mechanisms, but an ephemeral container can NEVER be removed via the API once added (it persists in the target Pod's own spec/status until that Pod itself restarts or is deleted); requires RBAC update on pods/ephemeralcontainers and get on pods/log (connectivityProbe.ephemeral.enabled in the Helm chart) and --probe-connectivity-image, opt-in and off by default")
			cmd.Flags().StringArrayVar(&connectivityProbePath, "probe-connectivity-path", nil, "(--adaptive only) One ordered hop of a multi-hop connectivity path, repeatable -- each occurrence is a complete query string in --probe-connectivity-path-mechanism's own syntax (exec: namespace/pod/container->host:port; pod/ephemeral: namespace/pod->host:port), NOT bound to the investigate target, so a path can span arbitrarily many different Pods; results are correlated end-to-end (healthy, or the first hop that was not reachable) instead of reported as isolated point probes")
			cmd.Flags().StringVar(&connectivityProbePathMechanism, "probe-connectivity-path-mechanism", "exec", "Mechanism used uniformly for every --probe-connectivity-path hop: exec, pod, or ephemeral (see --probe-connectivity-to/--probe-connectivity-pod-to/--probe-connectivity-ephemeral-to for what each implies); pod/ephemeral also require --probe-connectivity-image")
			cmd.Flags().StringVar(&baselineFile, "baseline-file", "", "Optional path to load/persist per-Pod restart-count anomaly baselines across invocations (see 'watch --baseline-file'): this one investigate run contributes/consumes exactly one Observe() per tracked series, so a real anomaly Finding only ever appears once enough prior samples (from this or 'watch') already built up a baseline; empty runs no anomaly classification at all")
			cmd.Flags().StringArrayVar(&anomalyExcludeFlags, "anomaly-exclude", nil, `Repeatable "Kind/namespace/name=reason": skip this Pod's restart-count anomaly tracking entirely, recording the reason in the persisted baseline; requires --baseline-file`)
			cmd.Flags().BoolVar(&anomalyAIExplain, "anomaly-ai-explain", false, "With --llm choice and --baseline-file, ask the configured local model for a short, sanitized free-text note on up to --anomaly-ai-max-findings statistical anomaly Findings -- always advisory, never changing severity/explanation/next steps, which are already fully decided by deterministic code")
			cmd.Flags().IntVar(&anomalyAIMaxFindings, "anomaly-ai-max-findings", 5, "Maximum number of anomaly Findings --anomaly-ai-explain will ever request a model explanation for in one run, regardless of how many were detected")
			rf.register(cmd)
		}
		if name == "scan" {
			cmd.Flags().StringVar(&incidentsDB, "db", "", "Optional SQLite file written by 'incidents --db'/'watch --db', read for --ranking (active model and incident history); scan itself persists nothing")
			rf.register(cmd)
		}
		if name == "incidents" {
			cmd.Short = "Group snapshot findings by workload ownership; optional offline bundle and persistent history"
			cmd.Flags().StringVar(&incidentsDB, "db", "", "Optional SQLite file: persist this run's incidents (lifecycle, occurrences, fingerprint dedup); see 'incidents list'/'incidents show'")
			rf.register(cmd)
		}
		if name != "topology" {
			extFlags.register(cmd)
		}
		if name == "replay" || name == "incidents" {
			cmd.Flags().StringVar(&file, "file", "", "Evidence bundle to replay")
			cmd.Flags().StringVar(&decryptKeyFile, "decrypt-key-file", "", "Evidence Vault AES-256 key file (see 'k8g store new-key'/'k8g watch --store-key-file') -- required when --file is an encrypted *.json.enc bundle")
			cmd.Flags().StringVar(&decryptExpectCluster, "expect-cluster", "", "Reject a decrypted --file bundle whose own Cluster does not match this -- catches a key or file pointed at the wrong cluster's evidence; empty replays without this extra scope check")
		}
		if name != "replay" {
			exportHelp := "Export minimized evidence to a new 0600 file"
			if name == "incidents" {
				exportHelp += "; with --db, this path is also recorded against every incident observed this run, retrievable later via 'incidents export --id'"
			}
			cmd.Flags().StringVar(&export, "export", "", exportHelp)
		}
		if name == "incidents" {
			cmd.AddCommand(incidentsListCommand(out, &output), incidentsShowCommand(out, &output), incidentsExportCommand(out), incidentsFeedbackCommand(out, &output), incidentsReportCommand(out, &output))
		}
		root.AddCommand(cmd)
	}
	root.AddCommand(doctorCommand(out, &output, collect, connectForAuth, learnedConf))
	return root
}

// priorityText formats a Rank for table output: score and model version.
func priorityText(rank *domain.Rank) string {
	if rank == nil {
		return "-"
	}
	return fmt.Sprintf("%.2f (v%d)", rank.Score, rank.ModelVersion)
}

// rankWithDB opens dbPath read-mostly for ranking a report that is not
// persisted (scan, investigate): no feature snapshots are stored.
func rankWithDB(ctx context.Context, dbPath, scope string, r *domain.Report, signals map[string]domain.AnomalySignal) error {
	store, err := incidentstore.Open(dbPath)
	if err != nil {
		return fail(1, "cannot open incidents database for ranking: "+storageError(err))
	}
	_, rerr := rankReport(ctx, store, scope, r, signals, false)
	cerr := store.Close()
	if rerr != nil {
		return fail(1, "cannot rank findings: "+rerr.Error())
	}
	if cerr != nil {
		return fail(1, "cannot close incidents database after ranking: "+cerr.Error())
	}
	return nil
}

func render(out io.Writer, r domain.Report, format string, topology bool) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	if format == "yaml" {
		raw, err := json.Marshal(r)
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
	fmt.Fprintf(w, "K8G | scope=%s | coverage=%s | model=%s | remediation=not_executed\n", evidence.Safe(r.Namespace), r.Status, r.Model.Mode)
	if r.Investigation != nil && r.Investigation.RecentChanges != nil {
		renderRecentChanges(w, *r.Investigation.RecentChanges)
	}
	if topology {
		fmt.Fprintln(w, "FROM\tRELATION\tTO")
		names := map[string]string{}
		for _, n := range r.Topology.Nodes {
			names[n.ID] = n.Resource.Kind + "/" + n.Resource.Namespace + "/" + n.Resource.Name
		}
		for _, e := range r.Topology.Edges {
			fmt.Fprintf(w, "%s\t%s\t%s\n", evidence.Safe(names[e.From]), e.Relation, evidence.Safe(names[e.To]))
		}
	} else {
		// The PRIORITY column appears only when --ranking attached scores,
		// so the default table layout is unchanged.
		ranked := len(r.Findings) > 0 && r.Findings[0].Rank != nil
		if ranked {
			fmt.Fprintln(w, "SEVERITY\tPRIORITY\tRESOURCE\tANALYZER\tOBSERVATION")
		} else {
			fmt.Fprintln(w, "SEVERITY\tRESOURCE\tANALYZER\tOBSERVATION")
		}
		for _, f := range r.Findings {
			if ranked {
				fmt.Fprintf(w, "%s\t%s\t%s/%s/%s\t%s\t%s\n", f.Severity, priorityText(f.Rank), evidence.Safe(f.Resource.Kind), evidence.Safe(f.Resource.Namespace), evidence.Safe(f.Resource.Name), f.Analyzer, evidence.Safe(f.Explanation))
			} else {
				fmt.Fprintf(w, "%s\t%s/%s/%s\t%s\t%s\n", f.Severity, evidence.Safe(f.Resource.Kind), evidence.Safe(f.Resource.Namespace), evidence.Safe(f.Resource.Name), f.Analyzer, evidence.Safe(f.Explanation))
			}
			if f.AIExplanation != nil {
				// Already sanitized by local.SanitizeExplanation; Safe is
				// applied again as defense in depth.
				fmt.Fprintf(w, "\tAI note (unverified): %s\n", evidence.Safe(f.AIExplanation.Text))
			}
			if f.Learned != nil {
				fmt.Fprintf(w, "\t\t\tLearned (%s, generation %d): routine hour, %s\n", evidence.Safe(f.Learned.Pack), f.Learned.Generation, evidence.Safe(f.Learned.Detail))
			}
		}
		if len(r.Findings) == 0 {
			fmt.Fprintln(w, "No findings from available evidence; this is not a cluster health guarantee.")
		}
	}
	if r.Investigation != nil {
		renderInvestigation(w, r.Investigation)
		renderOperatorNotes(w, r.Investigation)
	}
	if len(r.Incidents) > 0 {
		rankedIncidents := r.Incidents[0].Rank != nil
		if rankedIncidents {
			fmt.Fprintln(w, "\nINCIDENT\tWORKLOAD\tSEVERITY\tPRIORITY\tFINDINGS")
		} else {
			fmt.Fprintln(w, "\nINCIDENT\tWORKLOAD\tSEVERITY\tFINDINGS")
		}
		for _, i := range r.Incidents {
			if rankedIncidents {
				fmt.Fprintf(w, "%s\t%s/%s/%s\t%s\t%s\t%d\n", i.ID, evidence.Safe(i.Resource.Kind), evidence.Safe(i.Resource.Namespace), evidence.Safe(i.Resource.Name), i.Severity, priorityText(i.Rank), len(i.FindingRefs))
			} else {
				fmt.Fprintf(w, "%s\t%s/%s/%s\t%s\t%d\n", i.ID, evidence.Safe(i.Resource.Kind), evidence.Safe(i.Resource.Namespace), evidence.Safe(i.Resource.Name), i.Severity, len(i.FindingRefs))
			}
		}
		fmt.Fprintln(w, "Ownership correlation is not causal proof.")
	}
	fmt.Fprintln(w, "\nRESOURCE\tOBJECTS\tPAGES\tCOVERAGE\tREASON")
	for _, c := range r.Coverage {
		fmt.Fprintf(w, "%s\t%d\t%d\t%s\t%s\n", evidence.Safe(c.Resource), c.Objects, c.Pages, c.Status, c.Reason)
	}
	return w.Flush()
}

// renderOperatorNotes prints the operator notes of the prior incident and
// of similar past incidents as plain lines, labelled unverified.
func renderOperatorNotes(w io.Writer, inv *domain.Investigation) {
	line := func(subject string, n *domain.OperatorNote) {
		fmt.Fprintf(w, "Operator note on %s (unverified; %s, %s): %s\n", evidence.Safe(subject), evidence.Safe(n.Actor), n.RecordedAt.UTC().Format(time.RFC3339), evidence.Safe(n.Text))
	}
	if pk := inv.PriorKnowledge; pk != nil && pk.OperatorNote != nil {
		line("prior incident "+pk.IncidentID, pk.OperatorNote)
	}
	for _, s := range inv.SimilarIncidents {
		if s.OperatorNote != nil {
			line("similar incident "+s.Resource, s.OperatorNote)
		}
	}
}

// bundleExit is 2 for a missing or invalid bundle, which is bad input like a
// bad --config, and 1 when reading an existing one failed (permissions, I/O).
func bundleExit(err error) int {
	var pe *fs.PathError
	if errors.As(err, &pe) && !errors.Is(err, fs.ErrNotExist) {
		return 1
	}
	return 2
}
