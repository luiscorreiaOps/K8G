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
	"sync"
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
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

var Version = "0.1.0-dev"

// Commit is set by release builds; other builds read it from the Go
// toolchain's build information (see buildCommit).
var Commit = ""

type ExitError struct {
	Code    int
	Message string
}

func (e *ExitError) Error() string        { return e.Message }
func fail(code int, message string) error { return &ExitError{code, message} }
func Execute(ctx context.Context, args []string, out, errOut io.Writer) int {
	return executeWithInput(ctx, args, nil, out, errOut)
}

// executeWithInput is Execute reading the console's input from in (nil:
// standard input).
func executeWithInput(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	tw := tui.NewWriter(out)
	root := New(tw, errOut)
	root.SetArgs(args)
	if in != nil {
		root.SetIn(in)
	}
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
	var otelLogs bool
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
	root := &cobra.Command{Use: "k8g", Short: rootSummary, SilenceUsage: true, SilenceErrors: true}
	root.SetOut(out)
	root.SetErr(errOut)
	logs := &logFlags{}
	logs.register(root)
	f := root.PersistentFlags()
	f.BoolVar(&inCluster, "in-cluster", false, "Use the Pod's mounted ServiceAccount instead of a kubeconfig")
	f.StringVar(&path, "config", "", "JSON configuration file with defaults for these flags")
	var rankingEventKey string
	f.StringVar(&rankingEventKey, rankingEventKeyFlag, "", "Key file (0600) that authenticates the ranking event log in --db, or off; must agree with --config")
	f.StringVar(&kubeconfig, "kubeconfig", "", "Kubeconfig file to use (default: $KUBECONFIG or ~/.kube/config)")
	f.StringVar(&cfg.Context, "context", "", "Kubeconfig context to use (default: the current context)")
	f.StringVarP(&cfg.Namespace, "namespace", "n", "default", "Namespace to check, or a comma-separated list of up to 50")
	f.BoolVarP(&all, "all-namespaces", "A", false, "Check every namespace")
	f.BoolVar(&certManager, "include-cert-manager", false, "Also check cert-manager Certificates (expiry)")
	f.BoolVar(&policyReports, "include-policy-reports", false, "Also read PolicyReports (Kyverno and others)")
	f.BoolVar(&ciliumPolicies, "include-cilium-policies", false, "Also read Cilium network policies")
	f.BoolVar(&calicoPolicies, "include-calico-policies", false, "Also read Calico network policies")
	f.BoolVar(&antreaPolicies, "include-antrea-policies", false, "Also read Antrea network policies")
	f.BoolVar(&clusterPolicyReports, "include-cluster-policy-reports", false, "Also read ClusterPolicyReports (needs cluster-wide read)")
	f.BoolVar(&trivyReports, "include-trivy-reports", false, "Also read Trivy Operator vulnerability reports")
	f.BoolVar(&gatewayAPI, "include-gateway-api", false, "Also check Gateway API gateways and routes")
	f.BoolVar(&vpa, "include-vpa", false, "Also check VerticalPodAutoscalers")
	f.BoolVar(&fluxCD, "include-fluxcd", false, "Also check Flux CD Kustomizations and HelmReleases")
	f.BoolVar(&gatekeeperConstraints, "include-gatekeeper-constraints", false, "Also read OPA Gatekeeper constraint violations")
	f.BoolVar(&kumaMeshInsight, "include-kuma-mesh", false, "Also check Kuma mesh dataplanes and mTLS certificates")
	f.BoolVar(&schedulingSimulation, "include-scheduling-simulation", false, "Also simulate where Pending Pods could be scheduled (lists every Pod and Node)")
	f.StringVarP(&output, "output", "o", "table", "Output format: table, json or yaml")
	f.BoolVar(&explainFindings, "explain", false, "Add a plain-language note to each finding: meaning, causes, checks")
	f.StringVar(&cfg.Timeout, "timeout", "30s", "Time limit for collecting (for investigate, the whole run)")
	f.Int64Var(&cfg.PageSize, "page-size", 100, "Objects per API request (1-1000)")
	f.IntVar(&cfg.MaxObjects, "max-objects", 10000, "Stop collecting after this many objects")
	f.StringVar(&cfg.LLM, "llm", "off", "AI model mode: off, or choice (investigate only)")
	f.BoolVar(&allowExec, "allow-exec-auth", false, "Allow the kubeconfig's credential plugin (e.g. aws eks get-token) to run; only for kubeconfigs you trust")
	f.BoolVar(&requireComplete, "require-complete", false, "Exit with 3 if any list could not be collected completely")
	f.StringVar(&failOn, "fail-on", "", "Exit with 6 when a finding reaches this severity: warning or critical; external and local-rule findings count at most as warning unless --external-analyzer-max-severity critical")
	f.StringVar(&otelEndpoint, "otel-endpoint", "", "Send traces of this run to an OTLP/HTTP collector (no evidence or secrets)")
	f.BoolVar(&otelLogs, "otel-logs", false, "Also send this run's own log events to --otel-endpoint, as written locally without colors (redacted, one line each)")
	f.StringVar(&prometheusEndpoint, "prometheus-endpoint", "", "Prometheus URL; adds CPU, memory and volume saturation findings")
	headerFlags.register(f, "prometheus")
	f.Float64Var(&prometheusThreshold, "prometheus-saturation-threshold", metricsprobe.DefaultThresholdPercent, "Saturation percentage that makes a finding")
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
			machine := output == "json" || output == "yaml" || cmd.Name() == "mcp" || cmd.Name() == "console" || cmd.HasParent() && cmd.Parent().Name() == "completion" || cmd.Name() == "completion"
			if machine {
				caps.Color = false
			}
			tw.Set(caps)
			// Tables fit a terminal: a long last column wraps under itself.
			// Pipes, files and machine formats keep every row whole.
			if machine {
				tw.SetWidth(0)
			} else {
				tw.SetWidth(doctorWidth(tw))
			}
		}
		// Initialized once for every subcommand, not per command: long-running
		// servers also emit spans and metrics, and PersistentPostRunE shuts the
		// provider down when RunE returns.
		if otelLogs && otelEndpoint == "" {
			return fail(2, "--otel-logs needs --otel-endpoint: there is nowhere to send the log events")
		}
		if otelEndpoint != "" {
			shutdown, initErr := telemetry.Init(cmd.Context(), otelEndpoint, Version)
			if initErr != nil {
				return fail(2, "cannot initialize OTel exporter: "+initErr.Error())
			}
			otelShutdown = shutdown
			if otelLogs {
				writer, logErr := telemetry.NewLogWriter(cmd.Context(), otelEndpoint, Version, nil)
				if logErr != nil {
					return fail(2, "cannot initialize OTel log exporter: "+logErr.Error())
				}
				// Installing the tee returns the sink it replaced, which
				// becomes its local half: the terminal or file still gets
				// every line, byte for byte.
				writer.SetLocal(logx.From(cmd.Context()).SetOutput(writer))
				traceShutdown := shutdown
				otelShutdown = func(ctx context.Context) error {
					return errors.Join(writer.Shutdown(ctx), traceShutdown(ctx))
				}
			}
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
			cfg.Learned, cfg.ExternalAnalyzers, cfg.Remediation, cfg.Ranking, cfg.Serve, cfg.Query, cfg.AI, cfg.SRE, cfg.Source = loaded.Learned, loaded.ExternalAnalyzers, loaded.Remediation, loaded.Ranking, loaded.Serve, loaded.Query, loaded.AI, loaded.SRE, loaded.Source
			cfg.Rightsize = loaded.Rightsize
		}
		if err := cfg.Validate(); err != nil {
			return fail(2, err.Error())
		}
		cmd.SetContext(withAICLIDecl(cmd.Context(), &cfg))
		decl, err := resolveRankingDecl(rankingEventKey, f.Changed(rankingEventKeyFlag), &cfg)
		if err != nil {
			return err
		}
		cmd.SetContext(withRankingDecl(cmd.Context(), decl))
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
		if cfg.LLM == "choice" && mf.model == "" && mf.setup.configFile == "" && mf.cliSelected() == "" {
			return fail(2, "choice requires explicit --model-endpoint and --model (or --model-provider and --model, --model-config or --model-cli)")
		}
		if anomalyAIExplain && cfg.LLM != "choice" {
			return fail(2, "--anomaly-ai-explain requires --llm choice")
		}
		markdownReport := output == "markdown" && (cmd.CommandPath() == "k8g incidents report" || cmd.CommandPath() == "k8g sla report")
		if output != "table" && output != "json" && output != "yaml" && !markdownReport {
			return fail(2, "output must be table, json or yaml (markdown only for incidents report and sla report)")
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
	root.AddCommand(&cobra.Command{
		Use: "version",
		Long: `Prints the K8G version and the commit it was built from. Include
both when you report a problem.`,
		Example: `# Print the version
k8g version`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Labels in the brand red, values plain; no color for a pipe,
			// NO_COLOR or --color never.
			caps, _ := helpTerminal(cmd, out)
			label := func(l string) string { return caps.Paint(tui.Fox, l) }
			text := label("K8G Version:") + " " + Version + "\n"
			if c := buildCommit(); c != "" {
				text += label("Commit:") + "      " + c + "\n"
				if t := buildTime(); t != "" {
					text += label("Committed:") + "   " + t + "\n"
				}
			}
			_, err := io.WriteString(out, text)
			return err
		},
	})
	conf := &cobra.Command{
		Use:   "config",
		Short: "Manage local configuration",
		Long: `A configuration file holds your usual values for the global flags:
kubeconfig context, namespace, timeout, page size, object limit, AI model
mode and learning settings. Pass it to any command with --config so you
do not have to repeat them. A flag given on the command line always wins
over the file.

Use 'k8g config init' to create a file with the defaults, then edit it.
'k8g config export' and 'k8g config import' back up and restore your
settings (this file, the console settings, model profiles, local rules,
learned packs and, if you ask, the incidents database), never keys.`,
		Example: `# Create k8g-config.json with the defaults
k8g config init
# Use it for a scan
k8g scan --config k8g-config.json
# Back up your settings, then restore them on a new machine
k8g config export --out k8g-backup.tgz --config k8g-config.json
k8g config import k8g-backup.tgz --dry-run`,
	}
	var configFile string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Create a configuration file with the default values",
		Long: `Writes a new JSON configuration file with K8G's default values. The
file is private to you (mode 0600), and an existing file is never
overwritten. Edit it, then pass it to any command with --config.`,
		Example: `# Create k8g-config.json in the current directory
k8g config init
# Create a file for one team's namespace, then use it
k8g config init --file shop.json
k8g scan --config shop.json`,
		Args: cobra.NoArgs,
	}
	initCmd.RunE = func(cmd *cobra.Command, args []string) error {
		if err := config.Save(configFile); err != nil {
			return fail(1, "cannot create configuration: "+err.Error())
		}
		fmt.Fprintln(out, "Created", configFile)
		return nil
	}
	initCmd.Flags().StringVar(&configFile, "file", "k8g-config.json", "Path of the new file; an existing file is never overwritten")
	conf.AddCommand(initCmd)
	conf.AddCommand(configBackupCommands(out, errOut)...)
	root.AddCommand(conf)
	root.AddCommand(compareCommand(out, &output, &requireComplete, &failOn))
	root.AddCommand(explainCommand(out, &output))
	root.AddCommand(guardianCommand(out, &output))
	root.AddCommand(cloudContextCommand(out, &cfg, &kubeconfig, &inCluster, &allowExec, &output))
	root.AddCommand(logsCommand(out, &cfg, &kubeconfig, &inCluster, &allowExec))
	// proxiesLogged names each kubeconfig proxy once per run, not once per
	// sample or request.
	var proxiesLogged sync.Map
	collectOnly := func(ctx context.Context, only []schema.GroupVersionResource) (domain.Bundle, error) {
		timeout, _ := time.ParseDuration(cfg.Timeout)
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		opts := collector.Options{Only: only, InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, Namespace: cfg.Namespace, AllNamespaces: all, AllowExecAuth: allowExec, Timeout: timeout, PageSize: cfg.PageSize, MaxObjects: cfg.MaxObjects, CertManager: certManager, PolicyReports: policyReports, ClusterPolicyReports: clusterPolicyReports, TrivyReports: trivyReports, GatewayAPI: gatewayAPI, VPA: vpa, FluxCD: fluxCD, GatekeeperConstraints: gatekeeperConstraints, KumaMeshInsight: kumaMeshInsight, SchedulingSimulation: schedulingSimulation, CiliumPolicies: ciliumPolicies, CalicoPolicies: calicoPolicies, AntreaPolicies: antreaPolicies}
		log := logx.From(ctx).Named("collect")
		started := time.Now()
		client, restCfg, id, err := collector.Connect(opts)
		if err != nil {
			log.Debugf("cannot connect to the cluster: %s", err)
			return domain.Bundle{}, fail(1, err.Error())
		}
		if proxy := collector.ProxyHost(restCfg); proxy != "" {
			if _, seen := proxiesLogged.LoadOrStore(proxy, true); !seen {
				log.Infof("Kubernetes API requests go through proxy %s (proxy-url of the kubeconfig cluster)", proxy)
			}
		}
		b := collector.Collect(ctx, client, restCfg, id, opts)
		logCollection(log, b, time.Since(started), timeout)
		return b, nil
	}
	collect := func(ctx context.Context) (domain.Bundle, error) { return collectOnly(ctx, nil) }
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
	root.AddCommand(remediateCommand(out, &cfg, &output, connectForAuth))
	root.AddCommand(apiCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(mcpCommand(&cfg, collect))
	root.AddCommand(metricsCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(alertmanagerWebhookCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(otlpReceiveCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(genericWebhookCommands(out, errOut, &cfg, collect)...)
	root.AddCommand(sentryWebhookCommands(out, errOut, &cfg, collect)...)
	root.AddCommand(a2aCommands(out, errOut, &cfg, collect, connectForAuth)...)
	root.AddCommand(aguiCommands(out, errOut, &cfg, collect)...)
	root.AddCommand(guardianWebhookCommand(out, errOut))
	root.AddCommand(integrationsCommand(out, errOut))
	root.AddCommand(modelsCommand(out))
	root.AddCommand(aiCommand(out, &output))
	root.AddCommand(storeCommand(out))
	root.AddCommand(outboxCommand(out, &output))
	root.AddCommand(dbCommand(out))
	root.AddCommand(rulesCommand(out, &output))
	root.AddCommand(learnCommand(out, &output, learnedConf))
	// The console shows the cluster's kubeconfig name and version beside
	// its ID; both are display only and read nothing secret.
	cluster := consoleCluster{
		names: func() (string, string) {
			return collector.TargetNames(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context})
		},
		version: func(context.Context) string {
			timeout, _ := time.ParseDuration(cfg.Timeout)
			_, restCfg, _, err := collector.Connect(collector.Options{InCluster: inCluster, Kubeconfig: kubeconfig, Context: cfg.Context, AllowExecAuth: allowExec, Timeout: timeout})
			if err != nil {
				return ""
			}
			v, err := serverVersion(restCfg)
			if err != nil {
				return ""
			}
			return v
		},
	}
	root.AddCommand(consoleCommand(out, &cfg, &all, collect, cluster, logs))
	// rightsize reads workloads, their Pods and HPAs, nothing else.
	collectWorkloads := func(ctx context.Context) (domain.Bundle, error) { return collectOnly(ctx, rightsizeResources) }
	rsEnv := &rightsizeEnv{cfg: &cfg, collect: collectWorkloads, endpoint: &prometheusEndpoint, headers: &headerFlags, all: &all}
	root.AddCommand(rightsizeCommand(out, &output, rsEnv))
	root.AddCommand(askCommand(out, &output, &cfg, &all, collect, rsEnv))
	root.AddCommand(investigationsCommand(out, &output))
	root.AddCommand(casesCommand(out, &output))
	root.AddCommand(sloCommand(out, &output, &cfg), slaCommand(out, &output, &cfg))
	root.AddCommand(runbookDocsCommand(out, errOut, &output, &cfg))
	root.AddCommand(queryCommand(out, &output, &cfg))
	root.AddCommand(rbacCommand(out, &output, &cfg.Namespace, collect))
	root.AddCommand(reachCommand(out, &output, &cfg.Namespace, &all, collect))
	root.AddCommand(selectCommand(out, &output, &cfg, &all, collect))
	root.AddCommand(correlateCommand(out, &output, &cfg, &all, collect))
	root.AddCommand(whyCommand(out, &output, &cfg, &all, collect))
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
		analyzeStarted := time.Now()
		r := analyzers.Analyze(b)
		// Advisory findings count toward incidents and --fail-on at most at
		// this cap (domain.IncidentSeverity).
		r.AdvisorySeverityCap = extFlags.advisoryCap()
		if cmd.Name() != "topology" {
			extRunner.ApplyScoped(analyzeCtx, b, &r, externalScope(cmd, args))
			localRules.Apply(b, &r, time.Now())
			// Routine hours are those of when the evidence was collected,
			// so a replayed bundle is judged at its own time.
			extFlags.learned.annotate(cmd.Context(), &r, b.CollectedAt)
		}
		analyzeSpan.SetAttributes(telemetry.Int("findingsCount", len(r.Findings)), telemetry.String("status", r.Status))
		analyzeSpan.End()
		logFor(cmd, "analyze").Debugf("analyzed %d evidence record(s) into %d finding(s), status %s, in %s", len(b.Evidence), len(r.Findings), r.Status, logx.Duration(time.Since(analyzeStarted)))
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
			probeStarted := time.Now()
			probeFindings, perr := metricsprobe.Probe(probeCtx, promClient, r.Cluster, probeNamespace, prometheusThreshold, r.Status, time.Now().UTC())
			probeSpan.SetAttributes(telemetry.Int("findingsCount", len(probeFindings)), telemetry.Bool("failed", perr != nil))
			probeSpan.End()
			if perr != nil {
				logFor(cmd, "probes").WarnEvery("saturation-probe", "prometheus saturation probe failed after %s (15s limit per request): %s; no CPU, memory or PVC saturation findings this run", logx.Duration(time.Since(probeStarted)), evidence.SafeText(perr.Error(), 300))
			} else {
				logFor(cmd, "probes").Debugf("prometheus saturation probe returned %d finding(s) in %s", len(probeFindings), logx.Duration(time.Since(probeStarted)))
			}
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
			if runbooksPath != "" {
				// Refused up front, not only skipped at retrieval: the
				// runbook text would reach the model's prompt.
				if _, err := runbookdocs.CollectionID(runbooksPath); err != nil {
					return fail(2, "invalid --runbooks-path: "+err.Error())
				}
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
				denied := deniedScope(egressGuard, b.Namespace)
				if deniedRef(egressGuard, targetEvidence.Observation.Ref) {
					denied = targetEvidence.Observation.Ref.Namespace
				}
				if denied != "" {
					return fail(2, "the model egress policy denies sending data about namespace "+denied+" to a model outside this machine: rerun with --llm off or a loopback model")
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
			investigateStarted := time.Now()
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
					// Label detection is one more request to the same
					// backend, so --probe-timeout bounds it too.
					labelsCtx, cancelLabels := cmd.Context(), context.CancelFunc(func() {})
					if probeTimeout > 0 {
						labelsCtx, cancelLabels = context.WithTimeout(cmd.Context(), probeTimeout)
					}
					query := loki.TargetQuery(labelsCtx, client, targetEvidence.Observation.Ref.Kind, targetEvidence.Observation.Ref.Namespace, targetEvidence.Observation.Ref.Name)
					cancelLabels()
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
			logFor(cmd, "investigate").Debugf("investigation ran %d step(s), %d probe(s), %d model call(s) in %s; stop reason %s", len(result.Steps), len(result.ExternalProbes), result.Calls, logx.Duration(time.Since(investigateStarted)), orOff(result.StopReason))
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
		if err := render(out, r, output, cmd.Name(), explainFindings && cmd.Name() != "topology"); err != nil {
			return fail(1, "cannot write output")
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
			if failOnTriggered(failOn, finding, r.AdvisorySeverityCap) {
				return fail(6, "finding threshold triggered")
			}
		}
		return nil
	}
	for _, name := range []string{"scan", "diagnose", "investigate", "topology", "replay", "incidents"} {
		cmd := &cobra.Command{Use: name, Short: map[string]string{"scan": "Collect and analyze a read-only snapshot", "diagnose": "Analyze a target and its observed descendants", "topology": "Show declared resource relationships", "replay": "Analyze a local evidence bundle without network access"}[name], Long: snapshotHelp[name].long, Example: snapshotHelp[name].example, Args: cobra.NoArgs, RunE: run}
		if name == "diagnose" || name == "investigate" {
			cmd.Use = name + " [namespace/]kind/name"
			cmd.Args = cobra.ExactArgs(1)
		}
		if name == "investigate" {
			cmd.Short = "Run typed snapshot queries within a step budget; optional local A/B advisor"
			cmd.Flags().IntVar(&maxSteps, "max-steps", 1, "How many checks to run against the snapshot: 1-2, or 1-3 with --adaptive")
			cmd.Flags().BoolVar(&refreshTarget, "refresh-target", false, "Re-read the target once at the end and report whether it changed (one extra GET)")
			cmd.Flags().StringVar(&file, "file", "", "Investigate a saved evidence file instead of collecting from the cluster")
			cmd.Flags().StringVar(&decryptKeyFile, "decrypt-key-file", "", "Key file that opens an encrypted --file (*.json.enc); see 'k8g store new-key'")
			cmd.Flags().StringVar(&decryptExpectCluster, "expect-cluster", "", "Refuse a decrypted --file whose cluster identity differs from this value")
			mf.register(cmd, "Model URL: a loopback origin such as http://127.0.0.1:8088, or a provider base URL", "Model name served by --model-endpoint or the provider")
			cmd.Flags().BoolVar(&adaptive, "adaptive", false, "Re-rank after each check and stop early when one hypothesis is clear; needed for live probes")
			cmd.Flags().StringVar(&incidentsDB, "db", "", "SQLite file of incident history: adds past and concurrent incidents and records this run")
			cmd.Flags().StringVar(&runbooksPath, "runbooks-path", "", "Runbooks indexed by 'k8g docs index' to show the model; needs --db and --llm choice; must not be writable by others")
			embeddingOpts.register(cmd, "finds runbook passages and similar incidents for the model; needs --runbooks-path")
			cmd.Flags().BoolVar(&activeContext, "active-context", false, "With --llm choice, also show the model the target's neighbours and current status")
			cmd.Flags().DurationVar(&priorIncidentMaxAge, "max-prior-incident-age", 24*time.Hour, "Mark a past incident older than this as stale (it is still reported)")
			cmd.Flags().DurationVar(&changesWindow, "changes-window", changes.DefaultWindow, "How far back (1m-24h) to list changes before the failure, such as rollouts and rescales")
			cmd.Flags().DurationVar(&concurrentIncidentWindow, "concurrent-incident-window", time.Hour, "How far back to list unrelated incidents in the same namespace (correlation only)")
			cmd.Flags().StringVar(&lokiEndpoint, "loki-endpoint", "", "Loki URL; with --adaptive, also read the target's recent logs")
			cmd.Flags().IntVar(&logLimit, "log-limit", 50, "Most log lines to read from Loki")
			cmd.Flags().DurationVar(&logLookback, "log-lookback", loki.DefaultProbeLookback, "How far back (1m-24h) the Loki and Elasticsearch log searches reach")
			cmd.Flags().StringVar(&tempoEndpoint, "tempo-endpoint", "", "Tempo URL; with --adaptive, also search the target's recent traces")
			cmd.Flags().IntVar(&traceLimit, "trace-limit", 20, "Most traces to read from Tempo")
			cmd.Flags().StringVar(&elasticsearchEndpoint, "elasticsearch-endpoint", "", "Elasticsearch URL; with --adaptive, also search the target's recent logs")
			cmd.Flags().StringVar(&elasticsearchIndex, "elasticsearch-index", "", "Index, pattern or alias to search; required with --elasticsearch-endpoint")
			cmd.Flags().IntVar(&elasticsearchLimit, "elasticsearch-limit", 50, "Most hits to read from Elasticsearch")
			cmd.Flags().StringVar(&jaegerEndpoint, "jaeger-endpoint", "", "Jaeger query URL; with --adaptive, also search the target's recent traces")
			cmd.Flags().IntVar(&jaegerLimit, "jaeger-limit", 20, "Most traces to read from Jaeger")
			headerFlags.register(cmd.Flags(), "loki", "tempo", "elasticsearch", "jaeger")
			cmd.Flags().IntVar(&traceGraphLimit, "trace-graph-limit", tracegraph.DefaultMaxTracesPerInvestigation, "Most full traces fetched afterwards to map which service calls which (one call each)")
			cmd.Flags().DurationVar(&probeTimeout, "probe-timeout", 0, "Time limit for each backend or connectivity probe; 0 uses only the overall --timeout")
			cmd.Flags().BoolVar(&probeProgress, "probe-progress", false, "Print a line to stderr as each backend or connectivity probe finishes")
			cmd.Flags().StringVar(&connectivityProbeTo, "probe-connectivity-to", "", "host:port to connect to from inside the target Pod with exec; needs --adaptive and pods/exec RBAC")
			cmd.Flags().StringVar(&connectivityProbeContainer, "probe-connectivity-container", "", "Container to exec into for --probe-connectivity-to (default: the Pod's first)")
			cmd.Flags().StringVar(&connectivityProbePodTo, "probe-connectivity-pod-to", "", "host:port to connect to from a temporary probe Pod on the target's node; needs --adaptive, RBAC to create Pods and --probe-connectivity-image")
			cmd.Flags().StringVar(&connectivityProbeImage, "probe-connectivity-image", "", "Pinned image of this exact k8g build, run by the pod and ephemeral probes; never guessed")
			cmd.Flags().StringVar(&connectivityProbeEphemeralTo, "probe-connectivity-ephemeral-to", "", "host:port to connect to from an ephemeral container added to the target Pod, where it stays until the Pod is replaced; needs --adaptive, RBAC and --probe-connectivity-image")
			cmd.Flags().StringArrayVar(&connectivityProbePath, "probe-connectivity-path", nil, "One hop of a multi-hop path, in order, repeatable: ns/pod->host:port, with /container after pod for exec; needs --adaptive")
			cmd.Flags().StringVar(&connectivityProbePathMechanism, "probe-connectivity-path-mechanism", "exec", "How each path hop connects: exec, pod or ephemeral, as the single-hop flags above")
			cmd.Flags().StringVar(&baselineFile, "baseline-file", "", "Restart-count baseline file shared with 'watch --baseline-file'; reports unusual restarts")
			cmd.Flags().StringArrayVar(&anomalyExcludeFlags, "anomaly-exclude", nil, "Skip restart tracking for one Pod, as Pod/NS/NAME=REASON; repeatable, needs --baseline-file")
			cmd.Flags().BoolVar(&anomalyAIExplain, "anomaly-ai-explain", false, "Ask the model for a short advisory note on each unusual restart; needs --llm choice and --baseline-file")
			cmd.Flags().IntVar(&anomalyAIMaxFindings, "anomaly-ai-max-findings", 5, "Most unusual-restart findings sent to the model by --anomaly-ai-explain per run")
			rf.register(cmd)
		}
		if name == "scan" {
			cmd.Flags().StringVar(&incidentsDB, "db", "", "SQLite file from 'incidents --db' or 'watch --db', read by --ranking; scan writes nothing")
			rf.register(cmd)
		}
		if name == "incidents" {
			cmd.Short = "Group snapshot findings by workload ownership; optional offline bundle and persistent history"
			cmd.Flags().StringVar(&incidentsDB, "db", "", "SQLite file that records this run's incidents; read it with 'incidents list'")
			rf.register(cmd)
		}
		if name != "topology" {
			extFlags.register(cmd)
		}
		if name == "replay" || name == "incidents" {
			fileHelp := "Saved evidence file to analyze (from scan --export or watch --store-dir)"
			if name == "incidents" {
				fileHelp = "Group a saved evidence file instead of collecting from the cluster"
			}
			cmd.Flags().StringVar(&file, "file", "", fileHelp)
			cmd.Flags().StringVar(&decryptKeyFile, "decrypt-key-file", "", "Key file that opens an encrypted --file (*.json.enc); see 'k8g store new-key'")
			cmd.Flags().StringVar(&decryptExpectCluster, "expect-cluster", "", "Refuse a decrypted --file whose cluster identity differs from this value")
		}
		if name != "replay" {
			exportHelp := "Also save the collected evidence, minimized, to this new private (0600) file"
			if name == "incidents" {
				exportHelp += "; with --db, 'incidents export' finds it again"
			}
			cmd.Flags().StringVar(&export, "export", "", exportHelp)
		}
		if name == "incidents" {
			cmd.AddCommand(incidentsListCommand(out, &output), incidentsShowCommand(out, &output), incidentsExportCommand(out), incidentsFeedbackCommand(out, &output), incidentsReportCommand(out, &output))
		}
		root.AddCommand(cmd)
	}
	root.AddCommand(doctorCommand(out, &output, collect, connectForAuth, learnedConf))
	refuseUnknownSubcommands(root)
	applyHelp(root)
	return root
}

// refuseUnknownSubcommands makes a command group that does nothing by
// itself ("k8g cases", "k8g db") fail with exit code 2 on a word that is
// not one of its commands, instead of printing its help and succeeding,
// so a typo in a script is not taken for success. Alone it still prints
// its help.
func refuseUnknownSubcommands(c *cobra.Command) {
	for _, sub := range c.Commands() {
		refuseUnknownSubcommands(sub)
	}
	if c == c.Root() || !c.HasSubCommands() || c.Run != nil || c.RunE != nil {
		return
	}
	c.Args = cobra.ArbitraryArgs
	c.RunE = func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return cmd.Help()
		}
		return fail(2, fmt.Sprintf("unknown command %q for %q; see '%s --help'", evidence.Safe(args[0]), cmd.CommandPath(), cmd.CommandPath()))
	}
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

// render writes a report as JSON, YAML or the text layout of command (see
// renderReportText); explain adds the knowledge pack notes to the text.
func render(out io.Writer, r domain.Report, format, command string, explain bool) error {
	if format == "json" {
		enc := json.NewEncoder(evidence.JSONWriter(out))
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	if format == "yaml" {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		raw, err = safeYAML(raw)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	return renderReportText(out, r, command, explain)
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

// snapshotHelp is the help of the commands that analyze one snapshot:
// what each does, when to use it and its limits, with examples.
var snapshotHelp = map[string]struct{ long, example string }{
	"scan": {
		long: `Reads one namespace (-n, "default" unless you name one), a
comma-separated list of namespaces, or the whole cluster (-A) and checks
it for problems. You get a table of findings (severity, resource, the
rule that fired and what was observed) and a coverage table that says
what K8G could and could not read.

Start here when you do not know yet what is wrong. Then use investigate
to dig into one workload, incidents to see the findings grouped by
workload, or console to browse them interactively.

scan only reads (get and list); it never changes the cluster and stores
nothing unless you pass --export. A list it could not read shows up as
partial coverage, never as healthy. Exit codes: 3 with --require-complete
when coverage is partial, 6 with --fail-on when a finding reaches that
severity.

To add your own checks, see docs/local-rules.md and
docs/external-analyzers.md. Their findings are marked advisory: they keep
their own severity in the report, but an incident's severity comes from
built-in findings, and one made only of advisory findings is at most
warning (likewise for --fail-on) unless you declare
--external-analyzer-max-severity critical.`,
		example: `# Check one namespace
k8g scan -n shop
# Check every namespace and print JSON for a script
k8g scan -A -o json
# Fail a CI job (exit 6) when any critical finding appears
k8g scan -n shop --fail-on critical
# Add a plain-language note under each finding
k8g scan -n shop --explain
# Save the evidence to analyze later with replay, console or compare
k8g scan -n shop --export shop-snapshot.json`,
	},
	"diagnose": {
		long: `Checks one resource and everything it owns or selects: a
Deployment with its ReplicaSets and Pods, or a Service with the Pods it
selects. You get the same findings table as scan, limited to that
resource tree.

Name the target as kind/name, in the namespace given with -n, or as
namespace/kind/name when -n lists several namespaces. Use diagnose for a
quick filtered view; use investigate when you also want ranked causes
and the checks behind them.

diagnose reads a snapshot of the namespace and never changes the
cluster. Exit code 3 means the target was not found in the snapshot.`,
		example: `# Check a Deployment with its ReplicaSets and Pods
k8g diagnose deployment/checkout -n shop
# Check a Service and the Pods it selects, as JSON
k8g diagnose service/checkout -n shop -o json
# Name the namespace in the target when -n lists several
k8g diagnose shop/statefulset/db -n shop,payments`,
	},
	"investigate": {
		long: `Investigates one workload step by step and tells you its most
likely causes, each backed by evidence. K8G takes the most important
finding on the target, follows the matching runbook, runs a small number
of checks against the snapshot (--max-steps) and ranks the possible
causes by what those checks found. The ranking is a lead, not proof;
add -o json to see every piece of evidence behind it.

Use scan first to find what is broken, then investigate the workload it
points to. Name the target as kind/name, in the namespace given with -n,
or as namespace/kind/name.

By default everything runs on one read-only snapshot, nothing is stored
and no model is called. Each of these is optional and off by default:
- --llm choice lets a model pick which check runs first (at most one
  call). It never decides the outcome; if it fails or abstains, the
  runbook order is used.
- --adaptive with --loki-endpoint, --prometheus-endpoint,
  --tempo-endpoint, --elasticsearch-endpoint or --jaeger-endpoint also
  reads the target's recent logs, metrics or traces.
- --probe-connectivity-to, -pod-to and -ephemeral-to make a real TCP
  connection from the target Pod. They need extra RBAC; the pod variant
  creates a temporary Pod and the ephemeral variant adds a container
  that stays in the target Pod until it is replaced.
- --db adds past and concurrent incidents and records this run.

The --timeout flag limits the whole run, including model and backend
calls. See docs/ai/providers.md to set up a model.`,
		example: `# Investigate a Deployment
k8g investigate deployment/checkout -n shop
# Run two checks instead of one and print every field as JSON
k8g investigate deployment/checkout -n shop --max-steps 2 -o json
# Investigate a Pod from a saved snapshot, offline
k8g investigate pod/checkout-7d9f -n shop --file shop-snapshot.json
# Also read the target's recent logs from Loki
k8g investigate deployment/checkout -n shop --adaptive --loki-endpoint http://loki:3100
# Let a model on this machine choose the next check
k8g investigate deployment/checkout -n shop --llm choice --model-endpoint http://127.0.0.1:8088 --model qwen2.5-7b`,
	},
	"topology": {
		long: `Shows how the resources in a namespace relate, one line per
relation: which object owns which (Deployment, ReplicaSet, Pod), which
Service selects which Pods, which Pod mounts which claim and which claim
is bound to which volume.

Use it to see what a broken object affects, or why a Service has no
endpoints. It runs no checks; console shows the same relations as an
interactive map. topology only reads and never changes the cluster.`,
		example: `# Show the relations in one namespace
k8g topology -n shop
# As JSON, for a graph tool
k8g topology -n shop -o json`,
	},
	"replay": {
		long: `Analyzes an evidence file saved earlier, exactly as scan would,
without contacting the cluster or the network. Evidence files come from
scan --export, incidents --export or watch --store-dir.

Use it to review an incident after the fact, to share what you saw with
a colleague, or to test your own rules against known data. The file is
only read. A file encrypted by watch --store-key-file (*.json.enc) needs
--decrypt-key-file.`,
		example: `# Analyze a saved snapshot
k8g replay --file shop-snapshot.json
# Exit 6 if the snapshot has a warning or worse
k8g replay --file shop-snapshot.json --fail-on warning
# Analyze an encrypted snapshot saved by watch
k8g replay --file runs/snapshot-1a2b.json.enc --decrypt-key-file vault.key`,
	},
	"incidents": {
		long: `Groups findings into incidents by the workload that owns them,
so a Deployment with three crashing Pods is one incident, not three. You
get the findings table and an incident table: ID, workload, severity and
number of findings. Grouping by owner is a strong hint, not proof of a
shared cause.

Without --db nothing is stored. With --db, each run records its
incidents in a local SQLite file: when they were first and last seen,
how often they came back and when they resolved. The subcommands read
that file: list, show, export, feedback and report.

incidents only reads the cluster. Use --file to group a saved snapshot
instead of collecting.`,
		example: `# Group the findings of one namespace into incidents
k8g incidents -n shop
# Record the incidents in a local database to follow them over time
k8g incidents -n shop --db k8g.db
# List what the database holds
k8g incidents list --db k8g.db
# Group a saved snapshot, offline
k8g incidents --file shop-snapshot.json`,
	},
}
