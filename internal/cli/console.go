package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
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

	mu        sync.Mutex
	namespace string
	allNS     bool
}

func newLiveSource(cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error)) *liveSource {
	return &liveSource{cfg: cfg, all: all, collect: collect, base: *cfg, run: make(chan struct{}, 1), namespace: cfg.Namespace, allNS: *all}
}

func (s *liveSource) Label() string {
	if s.base.Context != "" {
		return "context " + s.base.Context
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
	return console.Analyze(b, time.Since(started), notes(buf.String())), nil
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

func consoleCommand(out io.Writer, cfg *config.Config, all *bool, collect func(context.Context) (domain.Bundle, error), logs *logFlags) *cobra.Command {
	var plain bool
	var file string
	cmd := &cobra.Command{
		Use:     "console",
		Aliases: []string{"ui"},
		Short:   "Interactive read-only console: overview, findings, incidents, topology map and coverage; mouse, numbers, arrows or typed commands",
		Long: `Interactive read-only console over one snapshot.

Every action works by mouse click, typed number, arrow keys with Enter, or a
typed command (:investigate ns/kind/name, :map, :explain, :ns, :find).
On a cluster it opens on every namespace unless -n or --config names a
scope; :ns changes it while it runs.
Without a terminal, with TERM=dumb or with --plain it runs as numbered text
pages read line by line. It never changes the cluster.`,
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
				src = newLiveSource(cfg, all, collect)
			}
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
	cmd.Flags().BoolVar(&plain, "plain", false, "Numbered text pages read line by line instead of the full-screen view (also used without a terminal or with TERM=dumb)")
	cmd.Flags().StringVar(&file, "file", "", "Open an exported evidence bundle (scan --export) instead of collecting from the cluster")
	return cmd
}
