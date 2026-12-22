package cli

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/spf13/cobra"
)

// logFlags are the global --log-level, --log-format and --debug flags; their
// defaults come from K8G_LOG_LEVEL and K8G_LOG_FORMAT so a Deployment can set
// them without changing arguments.
type logFlags struct {
	level, format string
	debug         bool
}

func (f *logFlags) register(cmd *cobra.Command) {
	pf := cmd.PersistentFlags()
	pf.StringVar(&f.level, "log-level", envOr("K8G_LOG_LEVEL", "info"), "Operational log level on stderr: debug, info, warn or error (env K8G_LOG_LEVEL)")
	pf.StringVar(&f.format, "log-format", envOr("K8G_LOG_FORMAT", "pretty"), "Operational log format on stderr: pretty (for people) or json (one object per line, for log pipelines) (env K8G_LOG_FORMAT)")
	pf.BoolVar(&f.debug, "debug", false, "Shorthand for --log-level debug: also log every HTTP request, collection step and outbound call")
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
	errOut := cmd.ErrOrStderr()
	color := false
	if file, ok := errOut.(*os.File); ok {
		color = logx.ColorFor(file)
	}
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}
	cmd.SetContext(logx.WithLogger(ctx, logx.New(errOut, logx.Options{Level: lv, Format: format, Color: color})))
	return nil
}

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
	log.Banner("K8G "+name, append([]logx.Field{logx.F("version", Version+" (commit "+Commit+")"), logx.F("pid", os.Getpid())}, fields...)...)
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

// logCollection writes, at debug level, one line per collected resource list
// and a summary, so a slow or partial collection can be traced to the exact
// list that caused it.
func logCollection(log *logx.Logger, b domain.Bundle, took time.Duration) {
	if !log.Enabled(logx.Debug) {
		return
	}
	objects, partial := 0, 0
	for _, c := range b.Coverage {
		objects += c.Objects
		where := c.Resource
		if c.Namespace != "" {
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
