package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/selfrun"
)

// consoleRun lets the console run its allowlisted k8g commands
// (internal/console decides which, and checks every argument): it runs
// this same binary through internal/selfrun, passes on the console's own
// flags that each command takes, and records every run in the console's
// audit log.
type consoleRun struct {
	exe, exeErr string
	db          string
	// file is the console's --file, passed to select and correlate so
	// they read the same snapshot; sreFile is its --sre-file, passed to
	// slo and sla.
	file, sreFile string
	// config is the console's --config, made absolute, passed to every
	// run.
	config string
	// prometheus is the console's --prometheus-endpoint, passed only to
	// rightsize.
	prometheus string
	live       bool
	// root is the command tree, to learn which flags a command takes.
	root *cobra.Command
	// given are the console's own flags that were set, by name; cluster
	// are the ones that only commands reading the cluster get.
	given      map[string]string
	auditPath  string
	settingsTo string
}

var errNoRunner = errors.New("this console cannot run k8g commands")

// clusterFlags are passed only to commands that read the cluster.
// --config is not one: every run gets it (newConsoleRun).
var clusterFlags = map[string]bool{"kubeconfig": true, "context": true, "allow-exec-auth": true, "in-cluster": true, "timeout": true}

// passedFlags are the console's flags passed on: the cluster's, the
// model's (any flag of the console named model or model-*), --db and
// --console-settings.
func passedFlag(name string) bool {
	return clusterFlags[name] || name == "model" || strings.HasPrefix(name, "model-")
}

// clusterCommands read the cluster, so they get the console's cluster
// flags (the others never do).
var clusterCommands = map[string]bool{"doctor": true, "select": true, "correlate": true, "rightsize": true}

// snapshotCommands read the console's --file instead of the cluster when
// it has one.
var snapshotCommands = map[string]bool{"select": true, "correlate": true, "rightsize": true}

// dbCommands read the console's --db.
var dbCommands = map[string]bool{"cases": true, "incidents": true, "slo": true, "sla": true}

func newConsoleRun(cmd *cobra.Command, db, file, sreFile, settingsPath string) *consoleRun {
	r := &consoleRun{db: db, file: file, sreFile: sreFile, live: file == "", root: cmd.Root(), given: map[string]string{}, auditPath: consolecfg.AuditPath(settingsPath), settingsTo: settingsPath}
	if exe, err := os.Executable(); err != nil || exe == "" {
		r.exeErr = "the k8g binary was not found"
	} else {
		r.exe = exe
	}
	// --prometheus-endpoint is the root's flag: given to the console, it
	// is passed on to rightsize only.
	if f := cmd.Flag("prometheus-endpoint"); f != nil && f.Changed {
		r.prometheus = f.Value.String()
	}
	// --config is the root's flag too: every command the console runs
	// gets it, so a run follows the same declarations (denied
	// namespaces, the sre section, AI and model settings) as the console.
	if f := cmd.Flag("config"); f != nil && f.Changed && f.Value.String() != "" {
		r.config = f.Value.String()
		if abs, err := filepath.Abs(r.config); err == nil {
			r.config = abs
		}
	}
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if passedFlag(f.Name) {
			if f.Value.Type() == "stringArray" || f.Value.Type() == "stringSlice" {
				// Repeated flags are passed once per value.
				if sv, ok := f.Value.(pflag.SliceValue); ok {
					r.given[f.Name] = strings.Join(sv.GetSlice(), "\x00")
					return
				}
			}
			r.given[f.Name] = f.Value.String()
		}
	})
	return r
}

func (r *consoleRun) setup() console.RunSetup {
	return console.RunSetup{Missing: r.exeErr, DB: r.db, Live: r.live, Pass: r.pass, SRE: r.sreFile != ""}
}

// pass returns the console's flags the command at path takes, as
// --name=value: cluster flags only for doctor, the others only when the
// command defines them itself (not inherited from the root).
func (r *consoleRun) pass(path []string) []string {
	target, _, err := r.root.Find(path)
	if err != nil || target == r.root {
		return nil
	}
	cluster := clusterCommands[path[0]] && !(r.file != "" && snapshotCommands[path[0]])
	takes := func(name string) bool {
		return target.Flags().Lookup(name) != nil && r.root.PersistentFlags().Lookup(name) == nil || target.InheritedFlags().Lookup(name) != nil && r.root.PersistentFlags().Lookup(name) == nil
	}
	var out []string
	if r.config != "" {
		out = append(out, "--config="+r.config)
	}
	names := make([]string, 0, len(r.given))
	for n := range r.given {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		value := r.given[name]
		switch {
		case clusterFlags[name]:
			if !cluster {
				continue
			}
		case !takes(name):
			continue
		}
		for _, v := range strings.Split(value, "\x00") {
			out = append(out, "--"+name+"="+v)
		}
	}
	if r.file != "" && snapshotCommands[path[0]] && takes("file") {
		out = append(out, "--file="+r.file)
	}
	if r.prometheus != "" && path[0] == "rightsize" {
		out = append(out, "--prometheus-endpoint="+r.prometheus)
	}
	if r.sreFile != "" && (path[0] == "slo" || path[0] == "sla") && takes("sre-file") {
		out = append(out, "--sre-file="+r.sreFile)
	}
	// The database goes only to the commands that read it (cases,
	// incidents, slo, sla), never to doctor or the others that would
	// open it.
	if r.db != "" && dbCommands[path[0]] {
		switch {
		case takes("db"):
			out = append(out, "--db="+r.db)
		case takes("incidents-db"):
			out = append(out, "--incidents-db="+r.db)
		}
	}
	if r.settingsTo != "" && takes("console-settings") {
		out = append(out, "--console-settings="+r.settingsTo)
	}
	return out
}

func (r *consoleRun) run(ctx context.Context, args []string, columns int) console.RunOutput {
	res := selfrun.Run(ctx, r.exe, args, selfrun.Options{Timeout: console.RunTimeoutFor(args), MaxBytes: console.MaxOutput, MaxLines: console.MaxLines, Columns: columns})
	return console.RunOutput{Output: res.Output, Exit: res.Exit, Cut: res.Cut, TimedOut: res.TimedOut, Err: res.Err, Took: res.Took}
}

// record appends the run to the console's audit log: who, the command
// and its exit code, never its output. The flags the console passed on
// are logged by name only: their values (paths, endpoints) are the
// console's own, already known, and stay out of the log.
func (r *consoleRun) record(args []string, exit int, status string) error {
	code := exit
	logged := make([]string, 0, len(args))
	for _, a := range args {
		if name, _, ok := strings.Cut(strings.TrimPrefix(a, "--"), "="); ok && strings.HasPrefix(a, "--") && r.passedOn(name) {
			a = "--" + name
		}
		logged = append(logged, a)
	}
	return consolecfg.Append(r.auditPath, consolecfg.Entry{Actor: actor(), Event: "run", Command: "k8g " + strings.Join(logged, " "), ExitCode: &code, Status: status, Via: "console"})
}

// passedOn reports whether the console passes the flag name on by
// itself.
func (r *consoleRun) passedOn(name string) bool {
	switch name {
	case "db", "incidents-db", "console-settings", "file", "sre-file", "prometheus-endpoint", "config":
		return true
	}
	return passedFlag(name)
}

// RunSetup, Run and RecordRun make the console's source a console.Runner.
func (c *consoleAI) RunSetup() console.RunSetup {
	if c.runs == nil {
		return console.RunSetup{Missing: "this console cannot run k8g commands"}
	}
	return c.runs.setup()
}

func (c *consoleAI) Run(ctx context.Context, args []string, columns int) console.RunOutput {
	if c.runs == nil {
		return console.RunOutput{Exit: -1, Err: errNoRunner}
	}
	return c.runs.run(ctx, args, columns)
}

func (c *consoleAI) RecordRun(args []string, exit int, status string) error {
	if c.runs == nil {
		return errNoRunner
	}
	return c.runs.record(args, exit, status)
}
