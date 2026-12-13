// k8g-operator is a separate, optional controller-runtime process: today
// it only reconciles the GuardianPolicy CRD (see internal/operator), and
// nothing about the standalone CLI or any of its server modes depends on
// it running. --leader-elect enables controller-runtime's own leader
// election (a Lease object in the configured namespace) so more than one
// replica can run for HA without two leaders reconciling at once.
package main

import (
	"context"
	"flag"
	"os"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/operator"
	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/klog/v2/textlogger"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
)

// version is this operator binary's own version string reported on its OTel
// resource -- a separate, optional process from the main k8g CLI binary, so
// it carries its own identity rather than importing internal/cli for one.
const version = "0.1.0-dev"

func main() {
	var metricsAddr, healthAddr, leaderElectionNamespace, otelEndpoint string
	var enableLeaderElection bool
	flag.StringVar(&metricsAddr, "metrics-bind-address", "127.0.0.1:8080", "Literal address for the controller-runtime metrics endpoint")
	flag.StringVar(&healthAddr, "health-probe-bind-address", "127.0.0.1:8081", "Literal address for the liveness/readiness probe endpoint")
	flag.StringVar(&leaderElectionNamespace, "leader-election-namespace", "", "Namespace for the leader election Lease; empty uses this Pod's own namespace")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false, "Enable leader election so only one of several replicas reconciles at a time")
	flag.StringVar(&otelEndpoint, "otel-endpoint", "", "Optional OTLP/HTTP endpoint (e.g. http://otel-collector.observability.svc:4318) for Reconcile traces/metrics; empty disables telemetry entirely")

	// Incident/Investigation/RemediationPlan engine flags. Empty policyPath
	// (the default) disables RemediationPlanReconciler's own registration
	// entirely -- a deployment that only wants automatic investigation
	// (Incident/Investigation) never needs lab-remediation credentials at
	// all. Collect's own scope mirrors internal/cli's own
	// 'investigate'/'diagnose' commands exactly (see collector.Options).
	var inCluster bool
	var kubeconfig, kubeContext, namespace, collectTimeout string
	var policyPath, keyPath, executorFile, verifierFile, remediationContext, metricsEndpoint string
	var maxConcurrentReconciles int
	var clustersConfigPath string
	flag.BoolVar(&inCluster, "in-cluster", true, "Use the mounted Kubernetes ServiceAccount for Collect (the Investigation engine's own read access); false uses --collect-kubeconfig instead, for local testing")
	flag.StringVar(&kubeconfig, "collect-kubeconfig", "", "Kubeconfig file for Collect when --in-cluster=false -- named apart from controller-runtime's own built-in --kubeconfig flag (which configures this process's manager connection, registered on flag.CommandLine before main() runs), since Collect's default-cluster credential is a separate, optional concern")
	flag.StringVar(&kubeContext, "context", "", "Kubeconfig context for Collect")
	flag.StringVar(&namespace, "namespace", "", "Namespace Collect is scoped to; empty collects every namespace the ServiceAccount/kubeconfig can list")
	flag.StringVar(&collectTimeout, "collect-timeout", "30s", "Per-resource-type list timeout for Collect")
	flag.StringVar(&policyPath, "remediation-policy", "", "Trusted private lab policy (see 'k8g lab-remediate init'); empty disables the RemediationPlan engine entirely")
	flag.StringVar(&keyPath, "remediation-key", "", "Trusted private signing key matching --remediation-policy")
	flag.StringVar(&executorFile, "executor-kubeconfig", "", "Isolated executor credential file RemediationPlanReconciler patches targets with")
	flag.StringVar(&verifierFile, "verifier-kubeconfig", "", "Independent read-only verifier credential file RemediationPlanReconciler verifies outcomes with")
	flag.StringVar(&remediationContext, "remediation-context", "kind-k8g-lab", "Kubeconfig context the executor/verifier credential files must use (see 'k8g lab-remediate init' --lab-context) -- unrelated to --context, which scopes Collect's own read-only client")
	flag.StringVar(&metricsEndpoint, "remediation-metrics-endpoint", "", "Optional Prometheus-compatible base URL for a target's own declared SLOs; required only if --remediation-policy actually declares any")
	flag.IntVar(&maxConcurrentReconciles, "max-concurrent-reconciles", 1, "Worker goroutines per controller (GuardianPolicy, Incident, Investigation, RemediationPlan each get their own pool of this size); controller-runtime's own workqueue already dedups and rate-limits regardless of this value -- see internal/operator/options.go")
	flag.StringVar(&clustersConfigPath, "clusters-config", "", "Optional JSON file listing every cluster this operator manages, each with its own credentials and remediation authority (see internal/operator.ClustersConfig); empty preserves this process's original single-cluster behavior, built entirely from the flags above")
	flag.Parse()

	if otelEndpoint != "" {
		shutdown, err := telemetry.Init(context.Background(), otelEndpoint, version)
		if err != nil {
			ctrl.Log.Error(err, "unable to initialize OTel exporter")
			os.Exit(1)
		}
		defer func() { _ = shutdown(context.Background()) }()
	}

	// ctrl.SetLogger(ctrl.Log) is a real bug: ctrl.Log IS the delegating
	// logger SetLogger populates, so that call sets it to itself,
	// infinitely recursing the first time anything logs (confirmed live:
	// a real stack overflow on startup). textlogger is a real, independent
	// logr.Logger implementation already available transitively (klog is
	// already an indirect client-go dependency) -- no new go.sum entries.
	ctrl.SetLogger(textlogger.NewLogger(textlogger.NewConfig()))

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

	// clusters is this operator's own authoritative cluster list -- either
	// loaded from --clusters-config, or, when that flag is unset, a single
	// implicit "default" entry built from the flags above, preserving this
	// process's original single-cluster behavior exactly.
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
			cc.Remediation = &operator.ClusterRemediationConfig{PolicyPath: policyPath, KeyPath: keyPath, ExecutorKubeconfigPath: executorFile, VerifierKubeconfigPath: verifierFile, Context: remediationContext, MetricsEndpoint: metricsEndpoint}
		}
		clusters = operator.ClustersConfig{Clusters: []operator.ClusterConfig{cc}}
	}

	collectors := make(map[string]func(ctx context.Context) (domain.Bundle, error), len(clusters.Clusters))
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
		var policy remediation.Policy
		if err := remediation.ReadPrivate(cc.Remediation.PolicyPath, &policy); err != nil {
			ctrl.Log.Error(err, "unable to read remediation policy for cluster "+cc.Name)
			os.Exit(1)
		}
		var key remediation.SigningKey
		if err := remediation.ReadPrivate(cc.Remediation.KeyPath, &key); err != nil {
			ctrl.Log.Error(err, "unable to read remediation key for cluster "+cc.Name)
			os.Exit(1)
		}
		state, err := remediation.OpenState(policy)
		if err != nil {
			ctrl.Log.Error(err, "unable to open remediation state for cluster "+cc.Name)
			os.Exit(1)
		}
		defer state.Close()
		var metrics remediation.SLOQuerier
		if cc.Remediation.MetricsEndpoint != "" {
			metrics, err = prometheus.New(cc.Remediation.MetricsEndpoint, 15*time.Second)
			if err != nil {
				ctrl.Log.Error(err, "unable to configure remediation metrics endpoint for cluster "+cc.Name)
				os.Exit(1)
			}
		}
		remediations[cc.Name] = &operator.ClusterRemediation{
			Collect:      collect,
			Policy:       policy,
			PolicyPath:   cc.Remediation.PolicyPath,
			Key:          key,
			State:        state,
			ExecutorFile: cc.Remediation.ExecutorKubeconfigPath,
			VerifierFile: cc.Remediation.VerifierKubeconfigPath,
			KubeContext:  cc.Remediation.Context,
			Metrics:      metrics,
		}
	}
	defaultCluster := clusters.DefaultName()

	if err := (&operator.IncidentReconciler{Client: mgr.GetClient(), MaxConcurrentReconciles: maxConcurrentReconciles}).SetupWithManager(mgr); err != nil {
		ctrl.Log.Error(err, "unable to create Incident controller")
		os.Exit(1)
	}
	if err := (&operator.InvestigationReconciler{Client: mgr.GetClient(), Collectors: collectors, DefaultCluster: defaultCluster, MaxConcurrentReconciles: maxConcurrentReconciles}).SetupWithManager(mgr); err != nil {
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
