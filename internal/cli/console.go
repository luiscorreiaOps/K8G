package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// liveSource collects from the cluster with the root command's flags.
//
// The console's UI loop reads Scope on every frame and runs :ns through
// SetScope, so neither may wait for a collection, which can take up to
// --timeout. mu guards only the requested scope and is never held across
// a collection; run admits one collection at a time, and only the holder
// of run writes the requested scope into cfg and all, which collect reads.
type liveSource struct {
	cfg     *config.Config
	all     *bool
	collect func(context.Context) (domain.Bundle, error)
	// base is a copy of cfg taken at start, to validate new scopes
	// without reading cfg while a collection uses it.
	base config.Config
	run  chan struct{}
	// contextName is the kubeconfig context in use, read once at start.
	contextName, clusterName string
	// cluster names the cluster for the overview; see consoleCluster.
	cluster consoleCluster
	// version is the server version, asked once and kept.
	version string

	mu        sync.Mutex
	namespace string
	allNS     bool
}

// consoleCluster tells the live console what people call the cluster. Both
// are optional: without them the console shows the cluster ID alone.
type consoleCluster struct {
	// names returns the kubeconfig context and cluster names.
	names func() (contextName, clusterName string)
	// version returns the Kubernetes version, or "" when it cannot be read.
	version func(context.Context) string
}

func newLiveSource(cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error), cluster consoleCluster) *liveSource {
	s := &liveSource{cfg: cfg, all: all, collect: collect, base: *cfg, run: make(chan struct{}, 1), namespace: cfg.Namespace, allNS: *all, cluster: cluster}
	if cluster.names != nil {
		s.contextName, s.clusterName = cluster.names()
		// The label already shows the context; a cluster of the same
		// name is not repeated.
		if s.clusterName == s.contextName {
			s.clusterName = ""
		}
	}
	return s
}

func (s *liveSource) Label() string {
	switch {
	case s.base.Context != "":
		return "context " + evidence.Safe(s.base.Context)
	case s.contextName != "":
		return "context " + evidence.Safe(s.contextName)
	}
	return "current kubeconfig context"
}

func (s *liveSource) Scope() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.allNS {
		return "*"
	}
	return s.namespace
}

// SetScope validates like --namespace (DNS labels, up to 50) and applies
// to the next collection only.
func (s *liveSource) SetScope(scope string) error {
	if scope == "all" || scope == "*" {
		s.mu.Lock()
		s.allNS = true
		s.mu.Unlock()
		return nil
	}
	next := s.base
	next.Namespace = scope
	if err := next.Validate(); err != nil {
		return errors.New("invalid namespace scope: give one name or a comma-separated list of up to 50 DNS labels, or all")
	}
	s.mu.Lock()
	s.namespace, s.allNS = scope, false
	s.mu.Unlock()
	return nil
}

// Snapshot runs one collection with the scope requested so far. A call
// made while another collection runs waits for it, or for ctx to end;
// cancelling ctx (quitting the console) also ends the running collection.
func (s *liveSource) Snapshot(ctx context.Context) (*console.Snapshot, error) {
	select {
	case s.run <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-s.run }()
	s.mu.Lock()
	s.cfg.Namespace, *s.all = s.namespace, s.allNS
	s.mu.Unlock()
	// Collection warnings go to the Coverage screen, not over the UI. The
	// JSON format keeps each event's message apart from its timestamp,
	// level and component.
	var buf bytes.Buffer
	log := logx.New(&buf, logx.Options{Level: logx.Warn, Format: logx.JSON, Interval: time.Nanosecond})
	started := time.Now()
	b, err := s.collect(logx.WithLogger(ctx, log))
	if err != nil {
		return nil, err
	}
	snap := console.Analyze(b, time.Since(started), notes(buf.String()))
	// The version is asked once; only the holder of run writes it.
	if s.version == "" && s.cluster.version != nil {
		s.version = s.cluster.version(ctx)
	}
	snap.Cluster = console.ClusterInfo{Name: evidence.Safe(s.clusterName), Version: evidence.Safe(s.version)}
	return snap, nil
}

func (s *liveSource) Investigate(ctx context.Context, snap *console.Snapshot, target string) (domain.Report, error) {
	return console.Investigate(ctx, snap, target)
}

// noteMeta are the JSON log keys that are not part of a note.
var noteMeta = map[string]bool{"time": true, "level": true, "component": true, "msg": true}

// notes turns captured JSON log events into short notes: the message, then
// any structured fields as key=value like the pretty format writes them.
// A line that is not a JSON event is kept as it is.
func notes(log string) []string {
	var out []string
	for _, l := range strings.Split(log, "\n") {
		if l = strings.TrimSpace(l); l == "" {
			continue
		}
		var event map[string]any
		if json.Unmarshal([]byte(l), &event) == nil {
			if msg, ok := event["msg"].(string); ok {
				var b strings.Builder
				b.WriteString(msg)
				keys := make([]string, 0, len(event))
				for k := range event {
					if !noteMeta[k] {
						keys = append(keys, k)
					}
				}
				sort.Strings(keys)
				for _, k := range keys {
					value := fmt.Sprint(event[k])
					if strings.ContainsAny(value, " \t\"") {
						value = strconv.Quote(value)
					}
					fmt.Fprintf(&b, "  %s=%s", k, value)
				}
				l = b.String()
			}
		}
		l = strings.NewReplacer("\r\n", " | ", "\n", " | ", "\r", " | ").Replace(l)
		out = append(out, evidence.Safe(l))
	}
	return out
}

// replaySource serves one evidence file.
type replaySource struct {
	path string
	b    domain.Bundle
}

func (s *replaySource) Label() string { return "replay " + evidence.Safe(s.path) }
func (s *replaySource) Scope() string { return s.b.Namespace }
func (s *replaySource) SetScope(string) error {
	return errors.New("a replay file has a fixed scope; run the console on a cluster to change it")
}
func (s *replaySource) Snapshot(context.Context) (*console.Snapshot, error) {
	return console.Analyze(s.b, 0, nil), nil
}
func (s *replaySource) Investigate(ctx context.Context, snap *console.Snapshot, target string) (domain.Report, error) {
	return console.Investigate(ctx, snap, target)
}

// consoleAllNamespaces is the live console's starting scope. The console
// explores, so with no -n and no --config it opens on every namespace and
// :ns narrows it; a declared scope (-n, -A, or the namespace of --config)
// is kept as given.
func consoleAllNamespaces(flags *pflag.FlagSet, all bool) bool {
	return all || (!flags.Changed("namespace") && !flags.Changed("config"))
}

func consoleCommand(out io.Writer, cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error), cluster consoleCluster, logs *logFlags) *cobra.Command {
	var plain bool
	var file, answers, settingsPath, dbPath, language, sreFile string
	var tf aiToolsFlags
	mf := &modelFlags{}
	cmd := &cobra.Command{
		Use:     "console",
		Aliases: []string{"ui"},
		Short:   "Interactive read-only console: overview, findings, incidents, topology map and coverage; mouse, numbers, arrows or typed commands",
		Long: `Opens a full-screen view of one snapshot: an overview, the
findings, the incidents, a map of how resources relate and what K8G
could read. From there you can open any finding, explain its rule or
investigate a workload without retyping commands.

It opens on every namespace unless you pass -n or --config, and :ns
changes the scope while it runs. Use --file to explore a saved snapshot
offline.

Everything works by mouse, by typed number, by arrow keys with Enter,
or by typed commands such as :investigate shop/deployment/checkout,
:map, :explain, :ns and :find. Without a terminal, with TERM=dumb or
with --plain it shows numbered text pages instead.

With a model configured (the same model flags as investigate, or the
Preferences screen), a asks it one fixed question about the selected
item; --ai-answers auto asks when you open a finding or investigation.
Answers are unverified and never run anything.

From the command line (:) the console also runs a few read-only k8g
commands and shows their output: doctor, version, explain, cases and
incidents (with --db), k8g select and correlate, slo and sla (with
--sre-file), rightsize, ask list, models list and console settings show.
Words that are no command are a question, routed locally to one fixed
question ("meu app checkout caiu"); why an app is down is answered from
the snapshot's evidence without a model.

Preferences (the p key) holds the console's own settings: its AI model and
how it draws. They live in a console-only file that no other command
reads; 'k8g console settings' shows and changes them from the shell.

The console only reads; it never changes the cluster. See
docs/console.md.`,
		Example: `# Explore every namespace
k8g console
# Explore one namespace
k8g console -n shop
# Explore a saved snapshot, offline
k8g console --file shop-snapshot.json
# Numbered text pages instead of the full-screen view
k8g console -n shop --plain
# Ask a model on this machine about what you select
k8g console --model-endpoint http://127.0.0.1:11434 --model qwen2.5:7b`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var src console.Source
			if file != "" {
				b, err := evidence.Load(file)
				if err != nil {
					return fail(2, "cannot load evidence file: "+err.Error())
				}
				src = &replaySource{path: file, b: b}
			} else {
				*all = consoleAllNamespaces(cmd.Flags(), *all)
				src = newLiveSource(cfg, all, collect, cluster)
			}
			path, err := consoleSettingsPath(settingsPath)
			if err != nil {
				return fail(2, err.Error())
			}
			ai, err := newConsoleAI(cmd, src, path, mf, cfg, answers, logs.color, language, &tf)
			if err != nil {
				return err
			}
			defer ai.close()
			if dbPath != "" {
				if dbPath, err = consolecfg.ExpandHome(dbPath); err != nil {
					return fail(2, "--db: "+err.Error())
				}
			}
			if sreFile != "" {
				if sreFile, err = consolecfg.ExpandHome(sreFile); err != nil {
					return fail(2, "--sre-file: "+err.Error())
				}
				if sreFile, err = filepath.Abs(sreFile); err != nil {
					return fail(2, "--sre-file: "+err.Error())
				}
			}
			ai.db = dbPath
			ai.runs = newConsoleRun(cmd, dbPath, file, sreFile, path)
			ai.sreBackend = &consoleSRE{cfg: cfg, file: sreFile, db: dbPath, auditPath: consolecfg.AuditPath(path), slots: make(chan struct{}, sreSlots)}
			ai.Engine = &console.Engine{File: file, NamespaceScope: src.Scope, Language: ai.AILanguage, AI: ai, Investigator: src.Investigate}
			src = ai
			w := out
			if tw, ok := out.(interface{ Underlying() io.Writer }); ok {
				w = tw.Underlying()
			}
			stdout, _ := w.(*os.File)
			stdin, _ := cmd.InOrStdin().(*os.File)
			caps := logs.caps(stdout)
			full := !plain && stdout != nil && stdin != nil && term.IsTerminal(int(stdout.Fd())) && term.IsTerminal(int(stdin.Fd())) && os.Getenv("TERM") != "dumb"
			if !full {
				if stdout == nil || !term.IsTerminal(int(stdout.Fd())) {
					caps.Color = logs.color == "always"
				}
				width := console.Width(os.Getenv("COLUMNS"))
				if stdout != nil {
					// A real terminal (TERM=dumb, --plain) knows its width;
					// COLUMNS is rarely exported to programs.
					if cols, _, err := term.GetSize(int(stdout.Fd())); err == nil && cols > 0 {
						width = cols
					}
				}
				return console.RunPlain(cmd.Context(), src, caps, cmd.InOrStdin(), w, width)
			}
			return console.Run(cmd.Context(), src, caps, stdin, stdout)
		},
	}
	cmd.Flags().BoolVar(&plain, "plain", false, "Show numbered text pages instead of the full-screen view")
	cmd.Flags().StringVar(&file, "file", "", "Open a saved evidence file (from scan --export) instead of collecting")
	tf.register(cmd)
	cmd.Flags().StringVar(&language, "language", "", "Answer language: en or pt-BR (or ai.language in --config or the console settings; they must agree)")
	cmd.Flags().StringVar(&sreFile, "sre-file", "", "SLO and SLA declarations file: the SRE screen (s) shows and changes it, logging each change in sre-audit.log next to it; :slo and :sla pass it on to 'k8g slo' and 'k8g sla'")
	cmd.Flags().StringVar(&dbPath, "db", "", "Incidents database (from 'k8g incidents --db' or 'k8g watch --db') that :cases and :incidents list read; the console never writes it")
	cmd.Flags().StringVar(&answers, aiAnswersFlag, aiOnDemand, "AI answers: on-demand (a asks), auto (opening a finding or investigation asks) or off (nothing is sent); also ai.answers in --config and the console settings")
	cmd.PersistentFlags().StringVar(&settingsPath, "console-settings", "", "Console settings file (default: k8g/console.json in your user config directory); only the console reads it")
	mf.register(cmd, "Model URL for AI answers, e.g. http://127.0.0.1:11434 (as in 'k8g investigate')", "Model name served by the endpoint")
	cmd.AddCommand(consoleSettingsCommand(out, &settingsPath), consoleHistoryCommand(out, &settingsPath))
	return cmd
}

// consoleSettingsPath is --console-settings, or the default file.
func consoleSettingsPath(flag string) (string, error) {
	if flag != "" {
		return consolecfg.ExpandHome(flag)
	}
	return consolecfg.DefaultPath()
}
