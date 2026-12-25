package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/tui"
)

// sreAuditLog is the log of every change to a --sre-file, next to it:
// who, when, from where (cli or console), what and which fields.
const sreAuditLog = "sre-audit.log"

// sreAuditPath is the audit log of the declarations file at path.
func sreAuditPath(path string) string { return filepath.Join(filepath.Dir(path), sreAuditLog) }

// editSREFile applies e to the --sre-file at path: the edit is checked
// as a whole file, then with the declarations of --config (an SLA must
// name declared SLOs), recorded in the file's audit log, and written
// atomically (mode 0600). A missing file is created. dryRun checks and
// returns the new file without writing or recording anything. The CLI
// commands and the console change a --sre-file only through here.
func editSREFile(cfg *config.Config, path string, e sre.Edit, dryRun bool, via string) (sre.EditResult, []byte, error) {
	var res sre.EditResult
	if path == "" {
		return res, nil, fail(2, "this command changes --sre-file: pass the file to change (a missing file is created)")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return res, nil, fail(2, "--sre-file: "+evidence.SafeText(err.Error(), 200))
	}
	kind := e.RemoveKind
	if e.SLO != nil {
		kind = sre.KindSLO
	} else if e.SLA != nil {
		kind = sre.KindSLA
	}
	if cfg != nil && cfg.SRE != nil {
		src := "--config"
		if cfg.Source != "" {
			src = "--config " + evidence.Safe(cfg.Source)
		}
		if kind == sre.KindSLO && len(cfg.SRE.SLOs) > 0 || kind == sre.KindSLA && len(cfg.SRE.SLAs) > 0 {
			return res, nil, fail(2, fmt.Sprintf("the %ss are declared in %s: change them there; k8g edits only a --sre-file", kind, src))
		}
	}
	if !dryRun {
		// One edit at a time per file, across processes (the console and
		// a shell): each reads the file the one before it wrote.
		release, err := lockSREFile(sreAuditPath(abs))
		if err != nil {
			return res, nil, err
		}
		defer release()
	}
	raw, err := readSREFile(abs)
	if err != nil {
		return res, nil, err
	}
	source := "--sre-file " + evidence.Safe(abs)
	out, decl, res, err := sre.ApplyEdit(raw, source, e)
	if err != nil {
		return res, nil, fail(2, err.Error())
	}
	var fromCfg *sre.Declarations
	cfgSource := "--config"
	if cfg != nil {
		fromCfg = cfg.SRE
	}
	if _, err := sre.Resolve(fromCfg, cfgSource, &decl, source); err != nil {
		return res, nil, fail(2, err.Error())
	}
	if dryRun || res.Action == sre.EditUnchanged {
		return res, out, nil
	}
	// The file must still be what the edit read: a change made meanwhile
	// (another terminal, an editor) is not overwritten.
	if again, err := readSREFile(abs); err != nil || !bytes.Equal(again, raw) {
		return res, nil, fail(1, "--sre-file changed while this edit was made; nothing was written: run it again")
	}
	entry := consolecfg.Entry{Actor: actor(), Event: editEvent(res),
		Target: res.Kind + "/" + res.Name, File: abs, Changes: append(slices.Clone(res.Changed), refChanges(res.References)...), Via: via}
	// The change is recorded before it is written: a change the log
	// cannot record is not made.
	if err := consolecfg.Append(sreAuditPath(abs), entry); err != nil {
		return res, nil, fail(1, "cannot record the change in "+sreAuditPath(abs)+", so nothing was written: "+evidence.SafeText(err.Error(), 200))
	}
	if err := consolecfg.WriteAtomic(abs, out); err != nil {
		entry.Status, entry.Time = "failed", time.Time{}
		_ = consolecfg.Append(sreAuditPath(abs), entry)
		return res, nil, fail(1, "cannot write --sre-file: "+evidence.SafeText(err.Error(), 200))
	}
	return res, out, nil
}

// sreLockWait is how long an edit waits for another one on the same
// file.
const sreLockWait = 10 * time.Second

// lockSREFile takes the edit lock of a --sre-file: its sre-audit.log,
// locked while the edit reads, records and writes.
func lockSREFile(path string) (func(), error) {
	f, err := openSRELock(path)
	if err != nil {
		return nil, fail(1, "cannot open "+evidence.Safe(path)+" to lock the edit, so nothing was written: "+evidence.SafeText(err.Error(), 200))
	}
	deadline := time.Now().Add(sreLockWait)
	for {
		ok, err := trySRELock(f)
		if err != nil {
			_ = f.Close()
			return nil, fail(1, "cannot lock "+evidence.Safe(path)+": "+evidence.SafeText(err.Error(), 200))
		}
		if ok {
			return func() { sreUnlock(f); _ = f.Close() }, nil
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fail(1, "another edit of this --sre-file has run for over 10s; nothing was written: run it again")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// editEvent names an edit in the audit logs: slo-add, sla-update, ...
func editEvent(res sre.EditResult) string {
	return res.Kind + "-" + map[string]string{sre.EditAdded: "add", sre.EditUpdated: "update", sre.EditRemoved: "remove"}[res.Action]
}

func refChanges(slas []string) []string {
	var out []string
	for _, a := range slas {
		out = append(out, "sla/"+a+" availability.slos (renamed)")
	}
	return out
}

// readSREFile reads a --sre-file with the rules of --config (owned by
// this user or root, writable by no one else, bounded); a missing file
// is empty.
func readSREFile(path string) ([]byte, error) {
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, fail(2, "--sre-file is a symbolic link; k8g changes only the file itself")
	} else if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	raw, err := config.ReadTrusted(path, sre.MaxDeclarationBytes)
	if err != nil {
		return nil, fail(2, "cannot read --sre-file: "+evidence.SafeText(err.Error(), 300))
	}
	return raw, nil
}

// fileDeclarations are the declarations of the --sre-file alone, empty
// when it does not exist yet.
func fileDeclarations(path string) (sre.Declarations, error) {
	d := sre.Declarations{APIVersion: sre.DeclarationsVersion}
	if path == "" {
		return d, nil
	}
	raw, err := readSREFile(path)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return d, err
	}
	d, err = sre.ParseDeclarations(raw, "--sre-file "+evidence.Safe(path))
	if err != nil {
		return d, fail(2, err.Error())
	}
	return d, nil
}

// readOne reads one SLO or SLA from --from-file (a path, or - for
// standard input): JSON or YAML, keys spelled exactly, unknown fields
// refused.
func readOne(cmd *cobra.Command, path string, into any) error {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(cmd.InOrStdin(), sre.MaxDeclarationBytes+1))
	} else {
		raw, err = config.ReadTrusted(path, sre.MaxDeclarationBytes)
	}
	if err != nil {
		return fail(2, "cannot read --from-file: "+evidence.SafeText(err.Error(), 300))
	}
	if len(raw) > sre.MaxDeclarationBytes {
		return fail(2, "--from-file is larger than the declarations bound")
	}
	js := raw
	if t := bytes.TrimSpace(raw); len(t) == 0 || t[0] != '{' {
		if js, err = yaml.YAMLToJSONStrict(raw); err != nil {
			return fail(2, "--from-file: invalid YAML (a key may be repeated): "+evidence.SafeText(err.Error(), 200))
		}
	}
	if err := evidence.RejectDuplicates(js); err != nil {
		return fail(2, "--from-file: invalid JSON or a repeated key")
	}
	if err := sre.CheckKeysAs(js, into); err != nil {
		return fail(2, "--from-file: "+evidence.SafeText(err.Error(), 200))
	}
	dec := json.NewDecoder(bytes.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fail(2, "--from-file: invalid declaration or unknown field: "+evidence.SafeText(err.Error(), 200))
	}
	return nil
}

// sloSetFlags are the fields 'k8g slo set' changes.
type sloSetFlags struct {
	fromFile, rename, forRes, template, subject string
	objective                                   float64
	window, service, description                string
	good, bad, total, step                      string
	latency, threshold                          string
	incNamespace, incResource, minSeverity      string
	incCluster                                  string
	start, watchedSince                         string
	dryRun                                      bool
	// was is the file's SLO when the edit was built (Edit.Was).
	was []byte
}

func sloSetCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	var o sloSetFlags
	cmd := &cobra.Command{Use: "set NAME", Short: "Add or change one SLO in --sre-file; every change is logged",
		Long: `Adds the SLO NAME to --sre-file, or changes it: only the fields given
change. The file is checked as a whole before it is written (as
'k8g slo validate' would), keeps its comments and order, and every change
is recorded in sre-audit.log next to it: who, when, from where and which
fields. --dry-run shows the result and writes nothing.

--for builds the SLI of one resource from a template, which you can then
read and change like any other:

  availability  kube-state-metrics in the declared Prometheus: the share
                of desired replicas available (Deployment, StatefulSet,
                DaemonSet), or of samples a Pod was Ready;
  incidents     the cases of --db: the share of time the resource had no
                open incident, counted from --watched-since (now when not
                given).

--from-file takes a whole SLO (YAML or JSON, - for standard input), as
'k8g slo show' prints it.

Only the file on this machine changes: the cluster is never written, and
Prometheus and --db are only read.`,
		Example: `# Track a Deployment's availability, 99.5% over 30 days
k8g slo set checkout-availability --for deployment/checkout -n shop --sli availability --objective 99.5 --sre-file sre.yaml
# Change the objective only
k8g slo set checkout-availability --objective 99.9 --sre-file sre.yaml
# A ratio SLI written by hand
k8g slo set api-errors --objective 99 --window 7d --bad 'sum(increase(http_requests_total{code=~"5.."}[$window]))' \
  --total 'sum(increase(http_requests_total[$window]))' --sre-file sre.yaml
# Edit in a file
k8g slo show checkout-availability --sre-file sre.yaml > slo.yaml && vi slo.yaml
k8g slo set checkout-availability --from-file slo.yaml --sre-file sre.yaml`,
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			s, rename, was, err := o.build(cmd, cfg, flags, args[0])
			if err != nil {
				return err
			}
			e := sre.Edit{SLO: &s, Was: was}
			if rename != "" {
				e.Replaces = args[0]
			}
			res, _, err := editSREFile(cfg, flags.file, e, o.dryRun, "cli")
			if err != nil {
				return err
			}
			return renderEdit(out, *output, res, s, flags.file, o.dryRun)
		}}
	f := cmd.Flags()
	f.StringVar(&o.fromFile, "from-file", "", "Start from this SLO (YAML or JSON; - reads standard input)")
	f.StringVar(&o.rename, "rename", "", "Give the SLO this new name (SLAs in the file that name it follow)")
	f.StringVar(&o.forRes, "for", "", "Build the SLI for this resource: [NAMESPACE/]KIND/NAME (namespace from -n otherwise)")
	f.StringVar(&o.template, "sli", "", "With --for: availability (kube-state-metrics) or incidents (--db cases)")
	f.StringVar(&o.subject, "subject", "", "The resource the SLO is about, [NAMESPACE/]KIND/NAME, or none (set by --for)")
	f.Float64Var(&o.objective, "objective", 0, "Objective in percent, 50 to 99.999 (required for a new SLO)")
	f.StringVar(&o.window, "window", "", "Rolling Nd (1d to 90d) or calendar-month (default 30d for a new SLO)")
	f.StringVar(&o.service, "service", "", "Service the SLO belongs to")
	f.StringVar(&o.description, "description", "", "One line about the SLO")
	f.StringVar(&o.good, "good", "", "Ratio SLI: good events per step (PromQL with $window)")
	f.StringVar(&o.bad, "bad", "", "Ratio SLI: bad events per step, instead of --good")
	f.StringVar(&o.total, "total", "", "Ratio SLI: total events per step")
	f.StringVar(&o.step, "step", "", "Ratio or latency SLI step: 1m, 5m, 10m, 15m, 30m or 1h")
	f.StringVar(&o.latency, "latency-query", "", "Latency SLI: latency in seconds per step (PromQL with $window)")
	f.StringVar(&o.threshold, "threshold", "", "Latency SLI: a step is good at or under this duration (300ms)")
	f.StringVar(&o.incNamespace, "incidents-namespace", "", "Incident SLI: namespace of the cases")
	f.StringVar(&o.incResource, "incidents-resource", "", "Incident SLI: Kind/name of the cases' root resource")
	f.StringVar(&o.incCluster, "incidents-cluster", "", "Incident SLI: only the cases of this cluster identity hash, when one --db records several clusters")
	f.StringVar(&o.minSeverity, "min-severity", "", "Incident SLI: count only info, warning or critical and worse")
	f.StringVar(&o.start, "start", "", "Incident SLI: an episode counts from detected (default) or onset")
	f.StringVar(&o.watchedSince, "watched-since", "", "Incident SLI: RFC 3339 time K8G started recording the scope with --db")
	f.BoolVar(&o.dryRun, "dry-run", false, "Check and show the result; write nothing")
	return cmd
}

// build is the SLO 'slo set' declares: the file's current one (or
// --from-file's, or --for's template), with the flags given applied.
func (o *sloSetFlags) build(cmd *cobra.Command, cfg *config.Config, flags *sreFlags, name string) (sre.SLO, string, []byte, error) {
	s, rename, err := o.declare(cmd, cfg, flags, name)
	return s, rename, o.was, err
}

// declare builds the SLO and notes in o.was what the file held.
func (o *sloSetFlags) declare(cmd *cobra.Command, cfg *config.Config, flags *sreFlags, name string) (sre.SLO, string, error) {
	f := cmd.Flags()
	d, err := fileDeclarations(flags.file)
	if err != nil {
		return sre.SLO{}, "", err
	}
	s, exists := d.FindSLO(name)
	// The edit is refused if the SLO changes before it is written.
	o.was = sre.Fingerprint(nil)
	if exists {
		o.was = sre.Fingerprint(s)
	}
	if o.fromFile != "" {
		var from sre.SLO
		if err := readOne(cmd, o.fromFile, &from); err != nil {
			return s, "", err
		}
		if from.Name == "" {
			from.Name = name
		}
		if from.Name != name {
			return s, "", fail(2, fmt.Sprintf("--from-file declares slo %q, not %q: use --rename to change the name", evidence.Safe(from.Name), evidence.Safe(name)))
		}
		s, exists = from, true
	}
	if o.forRes != "" {
		ns, kind, rname, err := splitFor(o.forRes, cfg)
		if err != nil {
			return s, "", err
		}
		if o.template == "" {
			return s, "", fail(2, "--for needs --sli availability or --sli incidents")
		}
		var since time.Time
		if o.watchedSince != "" {
			if since, err = time.Parse(time.RFC3339, o.watchedSince); err != nil {
				return s, "", fail(2, "--watched-since must be an RFC 3339 time")
			}
		}
		obj, win := s.Objective, s.Window
		if !exists {
			obj, win = 99, "30d"
		}
		t, err := sre.TemplateSLO(sre.Template{SLI: o.template, Namespace: ns, Kind: kind, Resource: rname, Name: name, Objective: obj, Window: win, WatchedSince: since, Cluster: o.incCluster, Now: time.Now()})
		if err != nil {
			return s, "", fail(2, err.Error())
		}
		if exists {
			s.SLI, s.Subject = t.SLI, t.Subject
			if s.Description == "" {
				s.Description = t.Description
			}
		} else {
			s = t
		}
		if !f.Changed("objective") && !exists {
			return s, "", fail(2, "a new SLO needs --objective (percent, such as 99.5)")
		}
		exists = true
	} else if o.template != "" {
		return s, "", fail(2, "--sli builds an SLI from a template and needs --for")
	}
	if !exists {
		s = sre.SLO{Name: name, Window: "30d"}
		if !f.Changed("objective") {
			return s, "", fail(2, "a new SLO needs --objective (percent, such as 99.5) and an SLI (--for, --good/--bad and --total, --latency-query, or --incidents-*)")
		}
	}
	if f.Changed("objective") {
		s.Objective = o.objective
	}
	for flag, field := range map[string]*string{"window": &s.Window, "service": &s.Service, "description": &s.Description} {
		if f.Changed(flag) {
			*field = map[string]string{"window": o.window, "service": o.service, "description": o.description}[flag]
		}
	}
	if err := o.applySLI(f.Changed, &s); err != nil {
		return s, "", err
	}
	if f.Changed("subject") {
		if o.subject == "none" || o.subject == "" {
			s.Subject = nil
		} else {
			ns, kind, rname, err := splitFor(o.subject, cfg)
			if err != nil {
				return s, "", err
			}
			s.Subject = &sre.Subject{Namespace: ns, Resource: kind + "/" + rname}
		}
	}
	if o.rename != "" {
		s.Name = o.rename
	}
	return s, o.rename, nil
}

// applySLI applies the SLI flags: those of one kind only; the same kind
// changes the fields given, another kind replaces the SLI.
func (o *sloSetFlags) applySLI(changed func(string) bool, s *sre.SLO) error {
	groups := map[string][]string{
		sre.SLIRatio:     {"good", "bad", "total"},
		sre.SLILatency:   {"latency-query", "threshold"},
		sre.SLIIncidents: {"incidents-namespace", "incidents-resource", "incidents-cluster", "min-severity", "start", "watched-since"},
	}
	kind := ""
	for k, names := range groups {
		for _, n := range names {
			if changed(n) {
				if kind != "" && kind != k {
					return fail(2, "SLI flags of two kinds were given: an SLO has one SLI (ratio, latency or incidents)")
				}
				kind = k
			}
		}
	}
	if changed("step") && kind == "" {
		kind = s.SLI.Kind()
		if kind == sre.SLIIncidents || kind == "" {
			return fail(2, "--step applies to a ratio or latency SLI")
		}
	}
	if kind == "" {
		return nil
	}
	if s.SLI.Kind() != kind {
		s.SLI = sre.SLI{}
	}
	switch kind {
	case sre.SLIRatio:
		r := s.SLI.Ratio
		if r == nil {
			r = &sre.RatioSLI{}
		}
		if changed("good") {
			r.Good, r.Bad = o.good, ""
		}
		if changed("bad") {
			r.Bad, r.Good = o.bad, ""
		}
		if changed("good") && changed("bad") {
			return fail(2, "a ratio SLI declares --good or --bad, not both")
		}
		if changed("total") {
			r.Total = o.total
		}
		if changed("step") {
			r.Step = o.step
		}
		s.SLI.Ratio = r
	case sre.SLILatency:
		l := s.SLI.Latency
		if l == nil {
			l = &sre.LatencySLI{}
		}
		if changed("latency-query") {
			l.Query = o.latency
		}
		if changed("threshold") {
			l.Threshold = o.threshold
		}
		if changed("step") {
			l.Step = o.step
		}
		s.SLI.Latency = l
	case sre.SLIIncidents:
		i := s.SLI.Incidents
		if i == nil {
			i = &sre.IncidentSLI{}
		}
		for flag, field := range map[string]*string{"incidents-namespace": &i.Namespace, "incidents-resource": &i.Resource, "incidents-cluster": &i.Cluster, "min-severity": &i.MinSeverity, "start": &i.Start, "watched-since": &i.WatchedSince} {
			if changed(flag) {
				*field = map[string]string{"incidents-namespace": o.incNamespace, "incidents-resource": o.incResource, "incidents-cluster": o.incCluster, "min-severity": o.minSeverity, "start": o.start, "watched-since": o.watchedSince}[flag]
			}
		}
		s.SLI.Incidents = i
	}
	return nil
}

// splitFor reads [NAMESPACE/]KIND/NAME; the namespace defaults to -n.
func splitFor(ref string, cfg *config.Config) (ns, kind, name string, err error) {
	parts := strings.Split(ref, "/")
	switch len(parts) {
	case 2:
		kind, name = parts[0], parts[1]
		if cfg != nil {
			ns = cfg.Namespace
		}
	case 3:
		ns, kind, name = parts[0], parts[1], parts[2]
	default:
		return "", "", "", fail(2, "a resource is [NAMESPACE/]KIND/NAME, such as shop/deployment/checkout")
	}
	if strings.Contains(ns, ",") || ns == "" || ns == "*" {
		return "", "", "", fail(2, "a resource needs one namespace: -n NAMESPACE, or NAMESPACE/KIND/NAME")
	}
	if kind == "" || name == "" {
		return "", "", "", fail(2, "a resource is [NAMESPACE/]KIND/NAME, such as shop/deployment/checkout")
	}
	if err := sre.CheckResource(ns, kind, name); err != nil {
		return "", "", "", fail(2, evidence.SafeText(err.Error(), 200)+": a resource is [NAMESPACE/]KIND/NAME, such as shop/deployment/checkout")
	}
	return ns, kind, name, nil
}

func sloRemoveCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	var dryRun bool
	cmd := &cobra.Command{Use: "remove NAME", Short: "Remove one SLO from --sre-file; the change is logged",
		Long:    `Removes the SLO NAME from --sre-file. An SLO an SLA still names is not removed: change the SLA first. The change is recorded in sre-audit.log next to the file.`,
		Example: `k8g slo remove checkout-availability --sre-file sre.yaml`,
		Args:    cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			res, _, err := editSREFile(cfg, flags.file, sre.Edit{Remove: args[0], RemoveKind: sre.KindSLO}, dryRun, "cli")
			if err != nil {
				return err
			}
			return renderEdit(out, *output, res, nil, flags.file, dryRun)
		}}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Check and show the result; write nothing")
	return cmd
}

// showCommand prints one declaration as YAML (or JSON), to edit and give
// back with 'set --from-file'.
func showCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags, kind string) *cobra.Command {
	return &cobra.Command{Use: "show NAME", Short: "Print one " + strings.ToUpper(kind) + " declaration, to edit and give back with set --from-file",
		Example: fmt.Sprintf("k8g %s show NAME --sre-file sre.yaml > %s.yaml", kind, kind),
		Args:    cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			d, err := flags.declarations(cfg)
			if err != nil {
				return err
			}
			var v any
			if kind == sre.KindSLO {
				s, ok := d.FindSLO(args[0])
				if !ok {
					return fail(3, fmt.Sprintf("no SLO named %q is declared; 'k8g slo list' shows them", evidence.Safe(args[0])))
				}
				v = s
			} else {
				a, ok := d.FindSLA(args[0])
				if !ok {
					return fail(3, fmt.Sprintf("no SLA named %q is declared; 'k8g sla list' shows them", evidence.Safe(args[0])))
				}
				v = a
			}
			if *output == "json" {
				return writeStructured(out, "json", v)
			}
			// In the declarations' field order, as set writes it.
			raw, err := sre.DeclarationYAML(v)
			if err != nil {
				return err
			}
			_, err = out.Write(raw)
			return err
		}}
}

// renderEdit reports a set or remove.
func renderEdit(out io.Writer, output string, res sre.EditResult, decl any, path string, dryRun bool) error {
	if output == "json" || output == "yaml" {
		return writeStructured(out, output, struct {
			sre.EditResult
			File   string `json:"file"`
			DryRun bool   `json:"dryRun"`
		}{res, path, dryRun})
	}
	v := newReportView(out)
	g := v.caps.G()
	state := v.caps.Paint(tui.OK, g.Check+" "+res.Action)
	if res.Action == sre.EditUnchanged {
		state = v.caps.Paint(tui.Meta, "unchanged")
	}
	if dryRun {
		state = v.caps.Paint(tui.Info, "dry run: "+res.Action+", nothing written")
	}
	v.title(res.Kind+" "+map[bool]string{true: "remove", false: "set"}[res.Action == sre.EditRemoved], v.caps.Paint(tui.Strong, evidence.Safe(res.Name))+"  "+state, evidence.Safe(path))
	if len(res.Changed) > 0 {
		v.field(3, 8, "changed", strings.Join(res.Changed, ", "))
	}
	if len(res.References) > 0 {
		v.field(3, 8, "also", "renamed in sla "+strings.Join(res.References, ", "))
	}
	if dryRun && decl != nil {
		raw, _ := sre.DeclarationYAML(decl)
		v.line("")
		for _, l := range strings.Split(strings.TrimRight(string(raw), "\n"), "\n") {
			v.line("   " + v.caps.Paint(tui.Meta, evidence.Safe(l)))
		}
	}
	if !dryRun && res.Action != sre.EditUnchanged {
		v.wrapped(3, 2, tui.Meta, "recorded in "+evidence.Safe(sreAuditPath(path)))
		if res.Kind == sre.KindSLO && res.Action != sre.EditRemoved {
			v.wrapped(3, 2, tui.Meta, "next: k8g slo status "+res.Name+" --sre-file "+path)
		}
	}
	return v.flush(out)
}

// slaSetFlags are the fields 'k8g sla set' changes; the nested parts
// (credits, maintenance windows, the response commitment) come from
// --from-file or the console.
type slaSetFlags struct {
	fromFile, rename                  string
	party, service, owner, period, tz string
	effectiveFrom, effectiveUntil     string
	availability, failOn              []string
	dryRun                            bool
	was                               []byte
}

func slaSetCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	var o slaSetFlags
	cmd := &cobra.Command{Use: "set NAME", Short: "Add or change one SLA in --sre-file; every change is logged",
		Long: `Adds the SLA NAME to --sre-file, or changes it: only the fields given
change. --availability SLO[,SLO...]=TARGET declares the availability
commitments (repeat it for several; they replace the current ones, and a
commitment over the same SLOs keeps its credits). Credits, maintenance
windows and the response commitment come from --from-file (YAML or JSON,
- for standard input, as 'k8g sla show' prints it) or from the console's
SRE screen.

The file is checked as a whole before it is written, keeps its comments
and order, and every change is recorded in sre-audit.log next to it.
Only the file on this machine changes: the cluster is never written.`,
		Example: `k8g sla set checkout-gold --party customer-a --service checkout --owner team-sre \
  --period month --timezone America/Sao_Paulo --availability checkout-availability=99.5 --sre-file sre.yaml
k8g sla show checkout-gold --sre-file sre.yaml > sla.yaml && vi sla.yaml
k8g sla set checkout-gold --from-file sla.yaml --sre-file sre.yaml`,
		Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			a, err := o.build(cmd, flags, args[0])
			if err != nil {
				return err
			}
			e := sre.Edit{SLA: &a, Was: o.was}
			if o.rename != "" {
				e.Replaces = args[0]
			}
			res, _, err := editSREFile(cfg, flags.file, e, o.dryRun, "cli")
			if err != nil {
				return err
			}
			return renderEdit(out, *output, res, a, flags.file, o.dryRun)
		}}
	f := cmd.Flags()
	f.StringVar(&o.fromFile, "from-file", "", "Start from this SLA (YAML or JSON; - reads standard input)")
	f.StringVar(&o.rename, "rename", "", "Give the SLA this new name")
	f.StringVar(&o.party, "party", "", "Who the commitment is with (customer-a, internal:payments)")
	f.StringVar(&o.service, "service", "", "The service committed")
	f.StringVar(&o.owner, "owner", "", "Who owns the commitment")
	f.StringVar(&o.period, "period", "", "Measured per month or quarter (default month for a new SLA)")
	f.StringVar(&o.tz, "timezone", "", "IANA time zone of the periods (default UTC for a new SLA)")
	f.StringVar(&o.effectiveFrom, "effective-from", "", "First day in effect, YYYY-MM-DD (empty: always)")
	f.StringVar(&o.effectiveUntil, "effective-until", "", "Last day in effect, YYYY-MM-DD (empty: open)")
	f.StringArrayVar(&o.availability, "availability", nil, "Availability commitment SLO[,SLO...]=TARGET; repeat for several")
	f.StringSliceVar(&o.failOn, "fail-on", nil, "States that make 'k8g sla check' fail: breached, at-risk, unknown")
	f.BoolVar(&o.dryRun, "dry-run", false, "Check and show the result; write nothing")
	return cmd
}

func (o *slaSetFlags) build(cmd *cobra.Command, flags *sreFlags, name string) (sre.SLA, error) {
	f := cmd.Flags()
	d, err := fileDeclarations(flags.file)
	if err != nil {
		return sre.SLA{}, err
	}
	a, exists := d.FindSLA(name)
	o.was = sre.Fingerprint(nil)
	if exists {
		o.was = sre.Fingerprint(a)
	}
	if o.fromFile != "" {
		var from sre.SLA
		if err := readOne(cmd, o.fromFile, &from); err != nil {
			return a, err
		}
		if from.Name == "" {
			from.Name = name
		}
		if from.Name != name {
			return a, fail(2, fmt.Sprintf("--from-file declares sla %q, not %q: use --rename to change the name", evidence.Safe(from.Name), evidence.Safe(name)))
		}
		a, exists = from, true
	}
	if !exists {
		a = sre.SLA{Name: name, Period: sre.PeriodMonth, Timezone: "UTC"}
	}
	for flag, field := range map[string]*string{"party": &a.Party, "service": &a.Service, "owner": &a.Owner, "period": &a.Period, "timezone": &a.Timezone, "effective-from": &a.EffectiveFrom, "effective-until": &a.EffectiveUntil} {
		if f.Changed(flag) {
			*field = map[string]string{"party": o.party, "service": o.service, "owner": o.owner, "period": o.period, "timezone": o.tz, "effective-from": o.effectiveFrom, "effective-until": o.effectiveUntil}[flag]
		}
	}
	if f.Changed("availability") {
		var next []sre.AvailabilityCommitment
		for _, spec := range o.availability {
			c, err := parseCommitment(spec)
			if err != nil {
				return a, err
			}
			for _, old := range a.Availability {
				if slices.Equal(old.SLOs, c.SLOs) {
					c.Credits, c.AllowStricterThanSLO = old.Credits, old.AllowStricterThanSLO
				}
			}
			next = append(next, c)
		}
		a.Availability = next
	}
	if f.Changed("fail-on") {
		a.FailOn = o.failOn
	}
	if o.rename != "" {
		a.Name = o.rename
	}
	return a, nil
}

// parseCommitment reads SLO[,SLO...]=TARGET.
func parseCommitment(spec string) (sre.AvailabilityCommitment, error) {
	slos, target, ok := strings.Cut(spec, "=")
	t, err := strconv.ParseFloat(target, 64)
	if !ok || err != nil || slos == "" {
		return sre.AvailabilityCommitment{}, fail(2, "--availability is SLO[,SLO...]=TARGET, such as checkout-availability=99.5")
	}
	return sre.AvailabilityCommitment{SLOs: strings.Split(slos, ","), Target: t}, nil
}

func slaRemoveCommand(out io.Writer, output *string, cfg *config.Config, flags *sreFlags) *cobra.Command {
	var dryRun bool
	cmd := &cobra.Command{Use: "remove NAME", Short: "Remove one SLA from --sre-file; the change is logged",
		Long:    `Removes the SLA NAME from --sre-file. The change is recorded in sre-audit.log next to the file.`,
		Example: `k8g sla remove checkout-gold --sre-file sre.yaml`,
		Args:    cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			res, _, err := editSREFile(cfg, flags.file, sre.Edit{Remove: args[0], RemoveKind: sre.KindSLA}, dryRun, "cli")
			if err != nil {
				return err
			}
			return renderEdit(out, *output, res, nil, flags.file, dryRun)
		}}
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Check and show the result; write nothing")
	return cmd
}
