package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/rest"
)

// doctorStep is one unit of doctor work; its checks keep the step's place
// in the output whatever order the steps finish in.
type doctorStep struct {
	name string
	run  func(context.Context) []doctorCheck
}

// runDoctorSteps runs every step at once and returns their checks in step
// order. Each step bounds its own requests, so the slowest dependency, not
// the sum of all of them, sets how long doctor takes.
func runDoctorSteps(ctx context.Context, steps []doctorStep, progress *tui.Progress) [][]doctorCheck {
	results := make([][]doctorCheck, len(steps))
	var wg sync.WaitGroup
	for i, s := range steps {
		wg.Go(func() {
			progress.Begin(s.name)
			defer progress.End(s.name)
			started := time.Now()
			results[i] = s.run(ctx)
			logDoctorStep(ctx, s.name, results[i], time.Since(started))
		})
	}
	wg.Wait()
	return results
}

// logDoctorStep writes one debug line per doctor step that checked
// something, with its outcome and timing; steps whose component is not
// configured are left out so the debug log stays short.
func logDoctorStep(ctx context.Context, name string, checks []doctorCheck, took time.Duration) {
	log := logx.From(ctx).Named("doctor")
	if !log.Enabled(logx.Debug) {
		return
	}
	var outcome []string
	for _, c := range checks {
		if c.Status != doctorNotConfigured {
			outcome = append(outcome, c.Name+" "+c.Status)
		}
	}
	if len(outcome) == 0 {
		return
	}
	log.Debugf("step %s: %s in %s", name, strings.Join(outcome, ", "), logx.Duration(took))
}

// doctorVersionTimeout bounds the first request to the API server, which
// tells an unreachable cluster or rejected credentials apart in seconds
// instead of after every list times out.
const doctorVersionTimeout = 10 * time.Second

// doctorCluster checks the connection with one cheap request (the server
// version), then collects a snapshot for the coverage and policy checks.
// It returns the snapshot when the collection ran.
func doctorCluster(ctx context.Context, collect func(context.Context) (domain.Bundle, error), connect func() (*rest.Config, string, error)) ([]doctorCheck, domain.Bundle, bool) {
	k8g := fmt.Sprintf("k8g %s (commit %s)", Version, Commit)
	needs := func(connection doctorCheck, versions doctorCheck) []doctorCheck {
		return []doctorCheck{
			connection,
			versions,
			{Name: "api-discovery", Status: doctorSkipped, Detail: "needs cluster-connection"},
			{Name: "networkpolicy-enforcement", Status: doctorSkipped, Detail: "needs cluster-connection"},
		}
	}
	skippedVersions := doctorCheck{Name: "versions", Status: doctorSkipped, Detail: k8g + "; Kubernetes version needs cluster-connection"}
	var restCfg *rest.Config
	connectErr := errors.New("no connector")
	versions := doctorCheck{}
	var proxyCheck *doctorCheck
	if connect != nil {
		restCfg, _, connectErr = connect()
		if connectErr != nil {
			return needs(doctorCheck{Name: "cluster-connection", Status: doctorFail, Detail: connectErr.Error()}, skippedVersions), domain.Bundle{}, false
		}
		v, err := serverVersion(restCfg)
		if err != nil {
			return needs(doctorCheck{Name: "cluster-connection", Status: doctorFail, Detail: fmt.Sprintf("the API server did not answer a version request within %s: %s", doctorVersionTimeout, err)}, skippedVersions), domain.Bundle{}, false
		}
		versions = doctorCheck{Name: "versions", Status: doctorOK, Detail: k8g + "; Kubernetes " + v}
		if proxy := collector.ProxyHost(restCfg); proxy != "" {
			proxyCheck = &doctorCheck{Name: "cluster-proxy", Status: doctorOK, Detail: "Kubernetes API requests go through proxy " + proxy + " (proxy-url of the kubeconfig cluster); it sees which API server K8G reaches and when, TLS still protects the requests"}
		}
	}
	b, err := collect(ctx)
	if err != nil {
		return needs(doctorCheck{Name: "cluster-connection", Status: doctorFail, Detail: err.Error()}, skippedVersions), domain.Bundle{}, false
	}
	r := analyzers.Analyze(b)
	coverage := doctorCheck{Name: "api-discovery", Status: doctorOK, Detail: coverageDetail(r.Status, b.Coverage)}
	if r.Status != "complete" {
		coverage.Status = doctorFail
	}
	if versions.Name == "" {
		versions = checkVersions(restCfg, connectErr)
	}
	checks := []doctorCheck{
		{Name: "cluster-connection", Status: doctorOK, Detail: "connected"},
		versions,
	}
	if proxyCheck != nil {
		checks = append(checks, *proxyCheck)
	}
	return append(checks, coverage, checkNetworkPolicyEnforcement(ctx, restCfg, connectErr)), b, true
}

// serverVersion asks the API server for its version within
// doctorVersionTimeout.
func serverVersion(cfg *rest.Config) (string, error) {
	c := rest.CopyConfig(cfg)
	c.Timeout = doctorVersionTimeout
	dc, err := discovery.NewDiscoveryClientForConfig(c)
	if err != nil {
		return "", err
	}
	v, err := dc.ServerVersion()
	if err != nil {
		return "", err
	}
	return v.GitVersion, nil
}

// doctorProgress returns an animated progress line on stderr, or nil when
// stderr is not an interactive terminal, TERM is dumb or --no-progress was
// given. Colors follow --color like the rest of the output.
func doctorProgress(cmd *cobra.Command, total int, off bool) *tui.Progress {
	if off || os.Getenv("TERM") == "dumb" {
		return nil
	}
	f, ok := cmd.ErrOrStderr().(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) { // #nosec G115 -- a file descriptor fits in int
		return nil
	}
	mode := tui.Auto
	if fl := cmd.Flag("color"); fl != nil {
		mode = tui.Mode(fl.Value.String())
	}
	caps := tui.Detect(f, mode, func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }) // #nosec G115 -- a file descriptor fits in int
	return tui.NewProgress(f, caps, "k8g doctor", total)
}
