package cli

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"github.com/spf13/cobra"
	"golang.org/x/term"
	"k8s.io/klog/v2"
)

// logFlags are the global --log-level, --log-format and --debug flags; their
// defaults come from K8G_LOG_LEVEL and K8G_LOG_FORMAT so a Deployment can set
// them without changing arguments.
type logFlags struct {
	level, format, color string
	debug                bool
}

func (f *logFlags) register(cmd *cobra.Command) {
	pf := cmd.PersistentFlags()
	pf.StringVar(&f.level, "log-level", envOr("K8G_LOG_LEVEL", "info"), "Log detail on stderr: debug, info, warn or error (env K8G_LOG_LEVEL)")
	pf.StringVar(&f.format, "log-format", envOr("K8G_LOG_FORMAT", "pretty"), "Log format on stderr: pretty or json (env K8G_LOG_FORMAT)")
	pf.BoolVar(&f.debug, "debug", false, "Same as --log-level debug: log every request and step")
	pf.StringVar(&f.color, "color", "auto", "Color: auto (terminals only; NO_COLOR turns it off), always or never")
}

// caps returns the terminal capabilities of file under --color.
func (f *logFlags) caps(file *os.File) tui.Caps {
	return tui.Detect(file, tui.Mode(f.color), func(f *os.File) bool { return term.IsTerminal(int(f.Fd())) })
}

// install builds the logger from the flags and attaches it to cmd's context.
func (f *logFlags) install(cmd *cobra.Command) error {
	level := f.level
	if f.debug {
		level = "debug"
	}
	lv, err := logx.ParseLevel(level)
	if err != nil {
		return fail(2, err.Error())
	}
	format, err := logx.ParseFormat(f.format)
	if err != nil {
		return fail(2, err.Error())
	}
	if f.color != string(tui.Auto) && f.color != string(tui.Always) && f.color != string(tui.Never) {
		return fail(2, "--color must be auto, always or never")
	}
	errOut := cmd.ErrOrStderr()
	file, _ := errOut.(*os.File)
	color := f.caps(file).Color
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	logger := logx.New(errOut, logx.Options{Level: lv, Format: format, Color: color})
	// client-go reports through klog (a request it could not cancel, an API
	// server deprecation warning, client-side throttling); route it through
	// the same logger so those lines carry K8G's format and level instead
	// of klog's own. logx.Logr drops the verbosities that print request
	// URLs and bodies.
	klogMu.Lock()
	klog.SetLogger(logx.Logr(logger.Named("client-go")))
	klogMu.Unlock()
	cmd.SetContext(logx.WithLogger(ctx, logger))
	return nil
}

// klogMu serializes installing klog's process-wide logger: a process runs
// one command, but tests run several commands at once in one process.
var klogMu sync.Mutex

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// logFor returns the command's logger for component (nil, which discards,
// when the command runs outside the root command, as in some unit tests).
func logFor(cmd *cobra.Command, component string) *logx.Logger {
	return logx.From(cmd.Context()).Named(component)
}

// runLogged frames a long-running command in the log: a banner with its
// effective configuration, a separator when shutdown is requested and a
// closing line with its uptime and outcome.
func runLogged(cmd *cobra.Command, log *logx.Logger, name string, fields []logx.Field, run func() error) error {
	start := time.Now()
	log.Banner("K8G "+name, append([]logx.Field{logx.F("version", versionLabel()), logx.F("pid", os.Getpid())}, fields...)...)
	ctx := cmd.Context()
	done := make(chan struct{})
	var wg sync.WaitGroup
	var announced atomic.Bool
	announce := func() {
		if announced.CompareAndSwap(false, true) {
			log.Section("shutdown requested; finishing in-flight work")
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			announce()
		case <-done:
		}
	}()
	err := run()
	close(done)
	wg.Wait()
	// A run that returns right after cancellation can win the race above.
	if ctx.Err() != nil {
		announce()
	}
	uptime := time.Since(start).Round(time.Second)
	if err != nil {
		log.Errorf("%s failed after %s: %s", name, uptime, err)
		log.Closing("%s stopped with an error after %s", name, uptime)
		return err
	}
	log.Closing("%s stopped cleanly after %s", name, uptime)
	return nil
}

// authSummary names the credentials a server accepts, never their values.
func authSummary(static string, serviceAccount bool, oidcIssuer string) string {
	parts := []string{static}
	if serviceAccount {
		parts = append(parts, "kubernetes serviceaccount (TokenReview + SubjectAccessReview)")
	}
	if oidcIssuer != "" {
		parts = append(parts, "oidc "+oidcIssuer)
	}
	return strings.Join(parts, ", ")
}

func orOff(value string) string {
	if value == "" {
		return "off"
	}
	return value
}

func tlsSummary(certFile, clientCAFile string) string {
	switch {
	case certFile == "":
		return "off (plain HTTP)"
	case clientCAFile != "":
		return "on, mutual TLS"
	default:
		return "on"
	}
}

// probeSummary lists the configured telemetry backends by kind.
func probeSummary(loki, prometheus, tempo, elasticsearch, jaeger string) string {
	var on []string
	for _, p := range []struct{ name, endpoint string }{{"loki", loki}, {"prometheus", prometheus}, {"tempo", tempo}, {"elasticsearch", elasticsearch}, {"jaeger", jaeger}} {
		if p.endpoint != "" {
			on = append(on, p.name+" "+p.endpoint)
		}
	}
	if len(on) == 0 {
		return "none"
	}
	return strings.Join(on, ", ")
}

// logCollection warns when a collection budget cut resource lists short,
// and writes at debug level one line per collected resource list and a
// summary, so a slow or partial collection can be traced to the exact list
// that caused it. limit is the --timeout that bounded the collection.
func logCollection(log *logx.Logger, b domain.Bundle, took, limit time.Duration) {
	var cut, failed, denied, clusterDenied, rejected []string
	objectLimit, deadline := false, false
	for _, c := range b.Coverage {
		if c.Status == "complete" {
			continue
		}
		where := c.Resource
		if len(c.IncompleteNamespaces) > 0 {
			where += " in " + strings.Join(c.IncompleteNamespaces, ",")
		}
		switch {
		case c.Reason == "object-budget-exhausted", c.Reason == "collection-budget-exhausted", c.Reason == "evidence-byte-budget-exhausted", c.Reason == "collection-deadline-exceeded", c.Reason == domain.NormalEventsDroppedReason:
			cut = append(cut, where+" ("+c.Reason+")")
			objectLimit = objectLimit || c.Reason == "object-budget-exhausted"
			deadline = deadline || c.Reason == "collection-deadline-exceeded"
		case c.Reason == "access-denied" || c.Reason == "unauthenticated" || c.Reason == "discovery-access-denied":
			if clusterScopedResource[c.Resource] {
				clusterDenied = append(clusterDenied, c.Resource)
			} else {
				denied = append(denied, where)
			}
		case c.Reason == "cross-scope-object-rejected":
			rejected = append(rejected, where)
		case c.Status == "unavailable" || c.Reason == "not-discovered" || strings.HasSuffix(c.Reason, "resource-unavailable"):
			// An optional API this cluster does not serve: expected.
		default:
			failed = append(failed, where+" ("+c.Reason+")")
		}
	}
	if len(cut) > 0 {
		hint := "scan a narrower namespace (-n)"
		if objectLimit {
			hint += " or raise --max-objects"
		}
		if deadline {
			hint += fmt.Sprintf(" or raise --timeout (now %s)", limit)
		}
		what := "collection budget reached"
		if deadline && !objectLimit {
			what = fmt.Sprintf("collection deadline reached after %s", logx.Duration(took))
		}
		log.WarnEvery("collection-budget", "%s, %d resource list(s) incomplete: %s; %s", what, len(cut), strings.Join(cut, ", "), hint)
	}
	if len(failed) > 0 {
		log.WarnEvery("collection-failed", "%d resource list(s) failed: %s; raise --timeout, or check the API server's reachability and load (k8g doctor)", len(failed), strings.Join(failed, ", "))
	}
	if len(denied) > 0 {
		log.WarnEvery("collection-denied", "access denied listing %d resource(s): %s; findings about them are missing (check RBAC with 'k8g doctor')", len(denied), strings.Join(denied, ", "))
	}
	if len(clusterDenied) > 0 {
		log.InfoEvery("collection-cluster-denied", "cluster-scoped lists not readable (%s); expected with a namespaced Role, so Node, volume and cluster RBAC findings are skipped", strings.Join(clusterDenied, ", "))
	}
	if len(rejected) > 0 {
		log.WarnEvery("collection-rejected", "the API server returned objects outside the requested scope for %s; they were dropped", strings.Join(rejected, ", "))
	}
	if !log.Enabled(logx.Debug) {
		return
	}
	objects, partial := 0, 0
	for _, c := range b.Coverage {
		objects += c.Objects
		where := c.Resource
		if c.Namespace != "" && !clusterScopedResource[c.Resource] {
			where += " in " + c.Namespace
		}
		line := fmt.Sprintf("%-8s %-44s %5d object(s), %d page(s)", c.Status, where, c.Objects, c.Pages)
		if c.Reason != "" {
			line += " -- " + c.Reason
		}
		if c.Status != "complete" {
			partial++
		}
		log.Debugf("%s", line)
	}
	log.Debugf("collected %d object(s) from %d resource list(s) in %s; %d list(s) incomplete", objects, len(b.Coverage), took.Round(time.Millisecond), partial)
}

// clusterScopedResource names the coverage resources of cluster-scoped
// lists, which a namespaced Role cannot grant.
var clusterScopedResource = func() map[string]bool {
	m := map[string]bool{}
	for _, gvr := range collector.ClusterScopedResources {
		m[gvr.String()] = true
	}
	return m
}()

// namespaceField is a server banner's namespace line: "all" under
// --all-namespaces, otherwise the namespace or list in effect.
func namespaceField(cmd *cobra.Command, namespace string) logx.Field {
	if all, err := cmd.Flags().GetBool("all-namespaces"); err == nil && all {
		return logx.F("namespace", "all")
	}
	return logx.F("namespace", namespace)
}

// healthCause is a failed health check's cause for its error line: the
// request URL is left out (the address is the user's own flag), a timeout
// says so plainly, and 401 says what it usually means.
func healthCause(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if uerr.Timeout() {
			return "no answer within 2s; check that the server is running at --address and is not overloaded"
		}
		err = uerr.Err
	}
	msg := err.Error()
	if strings.HasSuffix(msg, "HTTP 401") {
		msg += " (the token file does not match the server's)"
	}
	return msg
}
