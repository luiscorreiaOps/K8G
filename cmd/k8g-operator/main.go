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

	"github.com/luiscorreiaOps/K8G/internal/operator"
	guardianv1alpha1 "github.com/luiscorreiaOps/K8G/internal/operator/v1alpha1"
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
		ctrl.Log.Error(err, "unable to register GuardianPolicy scheme")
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

	if err := (&operator.GuardianPolicyReconciler{Client: mgr.GetClient()}).SetupWithManager(mgr); err != nil {
		ctrl.Log.Error(err, "unable to create GuardianPolicy controller")
		os.Exit(1)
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
