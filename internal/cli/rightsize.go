package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/sre"
	"github.com/luiscorreiaOps/K8G/internal/sre/rightsize"
	"github.com/luiscorreiaOps/K8G/internal/tui"
	"github.com/luiscorreiaOps/K8G/internal/usagehistory"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// rightsizeEnv is what rightsize reads from the root command: the
// configuration, the collector and the root's --prometheus-endpoint and
// its header flags.
type rightsizeEnv struct {
	cfg      *config.Config
	collect  func(context.Context) (domain.Bundle, error)
	endpoint *string
	headers  *probeHeaderSet
	all      *bool
}

// rightsizeRun is one run's options.
type rightsizeRun struct {
	target, selector, since, file, timeZone string
	patch                                   bool
	queryTimeout, historyTimeout            time.Duration
	plain                                   *plaintextCredentials
}

// parseWindow reads 14d, 2w or a Go duration (36h).
func parseWindow(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	for suffix, unit := range map[string]time.Duration{"d": 24 * time.Hour, "w": 7 * 24 * time.Hour} {
		if n, ok := strings.CutSuffix(s, suffix); ok {
			v, err := strconv.Atoi(n)
			if err != nil || v <= 0 || v > 1000 {
				return 0, fmt.Errorf("invalid window %q", s)
			}
			return time.Duration(v) * unit, nil
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid window %q: use 14d, 2w or 36h", s)
	}
	return d, nil
}

// location is --timezone, else TZ, else UTC.
func rightsizeLocation(zone string) (*time.Location, error) {
	if zone == "" {
		zone = strings.TrimPrefix(os.Getenv("TZ"), ":")
	}
	if zone == "" {
		return time.UTC, nil
	}
	loc, err := time.LoadLocation(zone)
	if err != nil || zone == "Local" || strings.HasPrefix(zone, "/") {
		return nil, fail(2, "--timezone must be an IANA time zone such as America/Sao_Paulo, or UTC")
	}
	return loc, nil
}

// scope builds the run's scope from the flags; it returns usage errors.
func (e *rightsizeEnv) scope(o rightsizeRun) (rightsize.Scope, error) {
	if *e.all {
		return rightsize.Scope{}, fail(2, "rightsize reads one namespace: use -n, not -A")
	}
	ns := e.cfg.Namespace
	if strings.Contains(ns, ",") {
		return rightsize.Scope{}, fail(2, "rightsize reads one namespace at a time")
	}
	sc := rightsize.Scope{Namespace: ns, Selector: o.selector, Patch: o.patch}
	if o.target != "" {
		tns, kind, name, err := domain.ParseTarget(o.target)
		if err != nil {
			return sc, fail(2, err.Error()+" (e.g. deployment/web or shop/deployment/web)")
		}
		k, ok := rightsize.NormalizeKind(kind)
		if !ok {
			return sc, fail(2, "rightsize reads deployments, statefulsets and daemonsets, not "+evidence.Safe(kind))
		}
		if tns != "" {
			sc.Namespace = tns
		}
		sc.Kind, sc.Name = k, name
		if o.selector != "" {
			return sc, fail(2, "-l selects workloads in a namespace; it does not go with a named workload")
		}
	}
	window, err := parseWindow(o.since)
	if err != nil {
		return sc, fail(2, "--since: "+err.Error())
	}
	sc.Window = window
	if sc.Location, err = rightsizeLocation(o.timeZone); err != nil {
		return sc, err
	}
	if e.cfg.Rightsize != nil && e.cfg.Rightsize.Policy != nil {
		sc.Policy = *e.cfg.Rightsize.Policy
	}
	sc.Now = time.Now().UTC()
	if err := sc.Validate(); err != nil {
		return sc, fail(2, err.Error())
	}
	if o.queryTimeout <= 0 || o.queryTimeout > 60*time.Second {
		return sc, fail(2, "--prometheus-timeout must be between 1s and 60s")
	}
	if o.historyTimeout < 10*time.Second || o.historyTimeout > 30*time.Minute {
		return sc, fail(2, "--history-timeout must be between 10s and 30m")
	}
	return sc, nil
}

// report runs rightsize: workloads from the snapshot (--file, or
// collected read-only), usage from --prometheus-endpoint when set.
func (e *rightsizeEnv) report(cmd *cobra.Command, o rightsizeRun) (rightsize.Report, error) {
	sc, err := e.scope(o)
	if err != nil {
		return rightsize.Report{}, err
	}
	log := logFor(cmd, "rightsize")
	var reader rightsize.HistoryReader
	endpoint := *e.endpoint
	if endpoint != "" {
		client, err := prometheus.New(endpoint, o.queryTimeout)
		if err != nil {
			return rightsize.Report{}, fail(2, "invalid --prometheus-endpoint: "+err.Error())
		}
		if client.Headers, err = e.headers.prometheus.resolve(endpoint); err != nil {
			return rightsize.Report{}, fail(2, err.Error())
		}
		if err := o.plain.check(cmd, e.cfg, log, endpoint, "a credential header", hasCredentialHeader(client.Headers)); err != nil {
			return rightsize.Report{}, err
		}
		names, err := e.cfg.Rightsize.Names()
		if err != nil {
			return rightsize.Report{}, fail(2, err.Error())
		}
		r, err := usagehistory.New(client, names)
		if err != nil {
			return rightsize.Report{}, fail(2, err.Error())
		}
		reader = r
	} else if _, err := e.headers.prometheus.resolve(""); err != nil {
		return rightsize.Report{}, fail(2, err.Error())
	}
	var b domain.Bundle
	if o.file != "" {
		if b, err = evidence.Load(o.file); err != nil {
			return rightsize.Report{}, fail(bundleExit(err), "cannot read evidence file: "+err.Error())
		}
	} else {
		if b, err = e.collect(cmd.Context()); err != nil {
			return rightsize.Report{}, err
		}
	}
	what := "namespace " + sc.Namespace
	if sc.Name != "" {
		what = strings.ToLower(sc.Kind) + "/" + sc.Name + " in namespace " + sc.Namespace
	} else if sc.Selector != "" {
		what += " (selector " + sc.Selector + ")"
	}
	usage := "snapshot only, no Prometheus"
	if reader != nil {
		usage = "Prometheus"
	}
	log.Infof("%s ran rightsize on %s over %s; usage from %s; nothing is applied", actor(), evidence.Safe(what), o.since, usage)
	ctx, cancel := context.WithTimeout(cmd.Context(), o.historyTimeout)
	defer cancel()
	started := time.Now()
	rep, err := sre.Rightsize(ctx, rightsize.NewSource(rightsize.WorkloadsFromBundle(b), reader), sc)
	switch {
	case errors.Is(err, rightsize.ErrNotFound):
		return rep, fail(3, evidence.Safe(err.Error())+"; 'k8g scan' lists the workloads")
	case err != nil:
		log.Warnf("rightsize of %s failed after %s: %s", evidence.Safe(what), time.Since(started).Round(time.Millisecond), evidence.SafeText(err.Error(), 300))
		return rep, fail(1, "cannot read usage history: "+evidence.SafeText(err.Error(), 300))
	}
	if rep.Cluster == "" {
		rep.Cluster = b.Cluster
	}
	log.Infof("rightsize of %s: %d workload(s) in %s", evidence.Safe(what), len(rep.Workloads), time.Since(started).Round(time.Millisecond))
	return rep, nil
}

func (o *rightsizeRun) register(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&o.since, "since", "14d", "Usage window to read: 1d to 90d (14d, 2w or a duration such as 36h)")
	f.StringVar(&o.timeZone, "timezone", "", "IANA time zone of the hourly profile and routines; defaults to TZ, else UTC")
	f.DurationVar(&o.queryTimeout, "prometheus-timeout", 30*time.Second, "Time limit for each Prometheus request (1s to 60s)")
	f.DurationVar(&o.historyTimeout, "history-timeout", 5*time.Minute, "Time limit for reading the whole usage history")
	o.plain = &plaintextCredentials{}
	o.plain.register(f)
}

func rightsizeCommand(out io.Writer, output *string, env *rightsizeEnv) *cobra.Command {
	o := rightsizeRun{}
	var rankBy string
	cmd := &cobra.Command{
		Use:   "rightsize [WORKLOAD]",
		Short: "Recommend CPU and memory requests, limits and autoscaling from real usage",
		Long: `Reads a workload's real CPU and memory usage from Prometheus over a
window (--since, default 14d) and recommends requests, limits and HPA
settings, each with the facts behind it, how much data backs it and a
confidence (high, medium or low) with the reason. Without a workload it
ranks every Deployment, StatefulSet and DaemonSet of the namespace by
the CPU and memory it would release and by risk.

The method, the exact formulas and the defaults are in docs/sre.md. In
short: the CPU request is the p95 of usage plus 15%, the memory request
the p99 plus 15%, the memory limit the highest working set plus 20% and
never below a recent OOM kill; a CPU limit is advised as "none" or as a
generous value, with the throttling seen and the trade-off. Spikes far
above their hour's usual level are left out of the requests when rare; a
steady memory growth within pod lives is flagged as a probable leak and
not sized for. Usage that follows a routine (workday peaks) that held on
held-out days gets scheduled scaling advice.

Workloads come from the cluster (read-only) or a saved snapshot
(--file). Usage comes from --prometheus-endpoint (cAdvisor and
kube-state-metrics; other names go in the rightsize section of --config).
Without it you get the snapshot's requests, limits, restarts and OOM
kills, and no recommendation: the usage percentiles are missing. Less
than a day of data is "insufficient data", never a guess.

Nothing is ever applied: --patch prints a YAML preview to review. The
command logs who ran it and on what. Exit codes: 0 done (including
insufficient data), 1 the usage history could not be read, 2 invalid
flags, 3 the workload does not exist.`,
		Example: `# One Deployment, 14 days of usage, with a patch preview
k8g rightsize deployment/checkout -n shop --prometheus-endpoint http://127.0.0.1:9090 --patch
# Rank the namespace's workloads by risk, 30 days
k8g rightsize -n shop --since 30d --rank risk --prometheus-endpoint https://prometheus.example.com
# Only workloads labelled tier=web, from a saved snapshot, as JSON
k8g rightsize -n shop -l tier=web --file snapshot.json --prometheus-endpoint http://127.0.0.1:9090 -o json
# Without Prometheus: current settings, restarts and OOM kills only
k8g rightsize statefulset/db -n data`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				o.target = args[0]
			}
			if rankBy != "waste" && rankBy != "risk" {
				return fail(2, "--rank must be waste or risk")
			}
			rep, err := env.report(cmd, o)
			if err != nil {
				return err
			}
			switch *output {
			case "json", "yaml":
				return writeStructured(out, *output, rep)
			}
			return renderRightsize(out, rep, o.target != "", rankBy)
		},
	}
	o.register(cmd)
	cmd.Flags().StringVarP(&o.selector, "selector", "l", "", "Equality label selector of the workloads (a=b,c!=d,e); namespace-wide mode only")
	cmd.Flags().StringVar(&o.file, "file", "", "Read workloads from a saved evidence file (scan --export) instead of the cluster")
	cmd.Flags().BoolVar(&o.patch, "patch", false, "Add a YAML patch preview of the recommended settings (never applied)")
	cmd.Flags().StringVar(&rankBy, "rank", "waste", "Namespace-wide order: waste (cores and GiB released) or risk")
	return cmd
}

// rightsizeFor is one workload's report for 'k8g ask workload/rightsize'.
func (e *rightsizeEnv) rightsizeFor(cmd *cobra.Command, target, file string, plain *plaintextCredentials) (rightsize.WorkloadReport, string, error) {
	if target == "" {
		return rightsize.WorkloadReport{}, "", fail(2, "workload/rightsize needs a target: [namespace/]kind/name")
	}
	o := rightsizeRun{target: target, file: file, since: "14d", queryTimeout: 30 * time.Second, historyTimeout: 5 * time.Minute, plain: plain}
	rep, err := e.report(cmd, o)
	if err != nil {
		return rightsize.WorkloadReport{}, "", err
	}
	if *e.endpoint == "" || len(rep.Workloads) == 0 || rep.Workloads[0].Status == rightsize.StatusNoUsage {
		return rightsize.WorkloadReport{}, "", fail(2, "workload/rightsize needs usage history: add --prometheus-endpoint")
	}
	return rep.Workloads[0], rep.Window, nil
}

// renderRightsize prints a report for people: the namespace ranking, or
// one workload's containers, facts and advice.
func renderRightsize(out io.Writer, rep rightsize.Report, single bool, rankBy string) error {
	v := newReportView(out)
	usage := "Prometheus"
	if rep.Usage == "none" {
		usage = "no usage history"
	}
	subject := "namespace " + v.caps.Paint(tui.Strong, evidence.Safe(rep.Namespace))
	if single && len(rep.Workloads) == 1 {
		w := rep.Workloads[0].Workload
		subject = v.resource(domain.ResourceRef{Kind: w.Kind, Namespace: w.Namespace, Name: w.Name})
	}
	v.title("rightsize", subject, rep.Window+" window", usage, rep.TimeZone, "nothing applied")
	if len(rep.Workloads) == 0 {
		v.line("")
		v.wrapped(3, 0, tui.Meta, "No Deployment, StatefulSet or DaemonSet in scope.")
		return v.flush(out)
	}
	if !single {
		v.rightsizeRanking(rep, rankBy)
	} else {
		v.rightsizeWorkload(rep.Workloads[0])
	}
	v.heading("LIMITS")
	for _, l := range rep.Limitations {
		v.wrapped(3, 2, tui.Meta, "- "+l)
	}
	v.line("")
	return v.flush(out)
}

// recCell is "now -> recommended" for a table cell.
func (v *reportView) recCell(c rightsize.ContainerReport, resource, setting string) string {
	var r *rightsize.Recommendation
	for i := range c.Recommendations {
		if c.Recommendations[i].Resource == resource && c.Recommendations[i].Setting == setting {
			r = &c.Recommendations[i]
		}
	}
	if r == nil {
		return "-"
	}
	cur := "unset"
	if r.Current != nil {
		cur = amountText(resource, *r.Current)
	}
	arrow := v.caps.G().Arrow
	switch r.Action {
	case "set":
		if r.Current != nil && r.Current.Text == r.Recommended.Text {
			return cur + " (fits)"
		}
		return cur + " " + arrow + " " + r.Recommended.Text
	case "keep":
		return cur + " (keep)"
	case "none":
		return cur + " " + arrow + " none"
	}
	return cur + " (no data)"
}

func containerConfidence(c rightsize.ContainerReport) string {
	rank := map[string]int{rightsize.Low: 0, rightsize.Medium: 1, rightsize.High: 2}
	conf := ""
	for _, r := range c.Recommendations {
		if r.Action == "insufficient-data" {
			continue
		}
		if conf == "" || rank[r.Confidence] < rank[conf] {
			conf = r.Confidence
		}
	}
	if conf == "" {
		return c.Status
	}
	return conf
}

func (v *reportView) rightsizeRanking(rep rightsize.Report, rankBy string) {
	order := rep.ByWaste
	if rankBy == "risk" {
		order = rep.ByRisk
	}
	byKey := map[string]rightsize.WorkloadReport{}
	for _, w := range rep.Workloads {
		byKey[w.Workload.Key()] = w
	}
	v.heading("WORKLOADS BY " + strings.ToUpper(rankBy))
	v.block(func(w io.Writer) {
		fmt.Fprintln(w, "WORKLOAD\tCONTAINER\tCPU REQUEST\tMEMORY REQUEST\tRELEASES\tRISK\tCONFIDENCE")
		for _, k := range order {
			wr := byKey[k]
			name := evidence.Safe(strings.ToLower(wr.Workload.Kind) + "/" + wr.Workload.Name)
			saves := fmt.Sprintf("%s, %s", coresText(wr.Savings.CPUCores), gibText(wr.Savings.MemoryGiB))
			if wr.Status != rightsize.StatusOK {
				saves = "-"
			}
			if len(wr.Containers) == 0 {
				fmt.Fprintf(w, "%s\t-\t-\t-\t%s\t%s\t%s\n", name, saves, wr.Risk.Level, wr.Status)
			}
			for i, c := range wr.Containers {
				row := name
				s, risk := saves, wr.Risk.Level
				if i > 0 {
					row, s, risk = "", "", ""
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", row, evidence.Safe(c.Name), v.recCell(c, "cpu", "request"), v.recCell(c, "memory", "request"), s, risk, containerConfidence(c))
			}
		}
	})
	total := rightsize.Savings{}
	for _, w := range rep.Workloads {
		if w.Status == rightsize.StatusOK {
			total.CPUCores += w.Savings.CPUCores
			total.MemoryGiB += w.Savings.MemoryGiB
		}
	}
	v.line("")
	if rep.Usage != "none" {
		v.wrapped(3, 2, tui.Strong, fmt.Sprintf("In all: %s and %s of requests (negative: more is needed).", coresText(total.CPUCores), gibText(total.MemoryGiB)))
	}
	for _, k := range rep.ByRisk {
		wr := byKey[k]
		if wr.Risk.Level == rightsize.High {
			v.wrapped(3, 2, tui.Warning, "! "+evidence.Safe(k)+": "+evidence.Safe(strings.Join(wr.Risk.Reasons, "; ")))
		}
	}
	v.wrapped(3, 0, tui.Meta, "Name one workload (k8g rightsize deployment/NAME) for its facts, confidence and advice.")
}

// amountText is a current amount for people: its quantity text, or for
// a byte count that is no whole MiB (as Prometheus reports it) Mi or Gi
// with decimals.
func amountText(resource string, a rightsize.Amount) string {
	if resource == "memory" && a.Value >= 1<<20 && strings.Trim(a.Text, "0123456789") == "" {
		return rsBytes(a.Value)
	}
	return a.Text
}

// deltaText says what a savings figure means: released or needed.
func deltaText(v float64, unit string) string {
	switch {
	case v > 0:
		return "releases " + strconv.FormatFloat(v, 'f', 2, 64) + " " + unit
	case v < 0:
		return "needs " + strconv.FormatFloat(-v, 'f', 2, 64) + " " + unit + " more"
	}
	return "unchanged"
}

func coresText(c float64) string {
	if c < 0 {
		return "needs " + strconv.FormatFloat(-c, 'f', 2, 64) + " cores"
	}
	return strconv.FormatFloat(c, 'f', 2, 64) + " cores"
}

func gibText(g float64) string {
	if g < 0 {
		return "needs " + strconv.FormatFloat(-g, 'f', 2, 64) + " GiB"
	}
	return strconv.FormatFloat(g, 'f', 2, 64) + " GiB"
}

func (v *reportView) rightsizeWorkload(w rightsize.WorkloadReport) {
	v.heading("CONTAINERS")
	v.block(func(out io.Writer) {
		fmt.Fprintln(out, "CONTAINER\tCPU REQUEST\tCPU LIMIT\tMEMORY REQUEST\tMEMORY LIMIT\tCONFIDENCE")
		for _, c := range w.Containers {
			fmt.Fprintf(out, "%s\t%s\t%s\t%s\t%s\t%s\n", evidence.Safe(c.Name), v.recCell(c, "cpu", "request"), v.recCell(c, "cpu", "limit"), v.recCell(c, "memory", "request"), v.recCell(c, "memory", "limit"), containerConfidence(c))
		}
	})
	if len(w.Containers) == 0 {
		v.wrapped(3, 0, tui.Meta, "No container data.")
	}
	for _, c := range w.Containers {
		v.heading(strings.ToUpper(evidence.Safe(c.Name)))
		cov := c.Coverage
		if c.Status != rightsize.StatusNoUsage {
			v.field(3, 9, "data", fmt.Sprintf("%d points over %s from %d pod(s), %.1f%% of steps, %d gap(s)%s, %d invalid dropped", cov.Points, cov.Span, cov.Pods, cov.Ratio*100, cov.Gaps, longest(cov.LongestGap), cov.Dropped))
		}
		if c.CPU != nil {
			s := c.CPU
			line := fmt.Sprintf("p50 %s, p90 %s, p95 %s, p99 %s, max %s", rsCores(s.P50), rsCores(s.P90), rsCores(s.P95), rsCores(s.P99), rsCores(s.Max))
			if s.ThrottledRatio != nil {
				line += fmt.Sprintf("; throttled %.1f%% of periods", *s.ThrottledRatio*100)
			}
			v.field(3, 9, "cpu", line)
		}
		if c.Memory != nil {
			s := c.Memory
			v.field(3, 9, "memory", fmt.Sprintf("p50 %s, p95 %s, p99 %s, max %s", rsBytes(s.P50), rsBytes(s.P95), rsBytes(s.P99), rsBytes(s.Max)))
		}
		events := fmt.Sprintf("%d restart(s), %d OOM kill(s)", c.Restarts, c.OOM.Kills)
		if c.OOM.Source == "snapshot" {
			events += " (snapshot)"
		}
		v.field(3, 9, "events", events)
		for _, miss := range c.Missing {
			v.wrapped(3, 2, tui.Warning, "! "+miss)
		}
		for _, r := range c.Recommendations {
			v.rightsizeRec(r)
		}
		if r := c.Risk; r != nil {
			v.wrapped(3, 2, tui.Plain, fmt.Sprintf("Risk with these values: OOM %s, throttling %s. Of the samples seen, %.1f%% exceed the CPU request, %.1f%% the memory request and %.1f%% the memory limit.", r.OOM, r.Throttling, r.CPUAboveRequest*100, r.MemoryAboveRequest*100, r.MemoryAboveLimit*100))
		}
	}
	if a := w.Autoscaling; a != nil {
		v.heading("AUTOSCALING")
		head := a.Advice
		if a.Advice != "not-applicable" {
			head += fmt.Sprintf(": min %d, max %d, CPU target %d%%", a.MinReplicas, a.MaxReplicas, a.TargetUtilization)
		}
		v.wrapped(3, 2, tui.Strong, head)
		v.wrapped(5, 2, tui.Meta, a.Formula)
		for _, f := range a.Facts {
			v.wrapped(5, 2, tui.Plain, "- "+evidence.Safe(f))
		}
		v.wrapped(5, 2, confidenceRole(a.Confidence), "confidence "+a.Confidence+": "+evidence.Safe(a.Reason))
	}
	if r := w.Routine; r != nil {
		v.heading("ROUTINE")
		v.wrapped(3, 2, tui.Strong, r.Advice)
		for _, f := range r.Facts {
			v.wrapped(5, 2, tui.Plain, "- "+f)
		}
		if len(r.Facts) == 0 {
			v.wrapped(5, 2, tui.Meta, r.HeldOut)
		}
	}
	v.heading("SAVINGS AND RISK")
	if w.Status == rightsize.StatusOK {
		v.wrapped(3, 2, tui.Plain, "Against the current requests, across the mean replica count: CPU "+deltaText(w.Savings.CPUCores, "cores")+", memory "+deltaText(w.Savings.MemoryGiB, "GiB")+".")
	}
	v.wrapped(3, 2, riskRole(w.Risk.Level), "Current risk "+w.Risk.Level)
	for _, r := range w.Risk.Reasons {
		v.wrapped(5, 2, tui.Plain, "- "+evidence.Safe(r))
	}
	for _, n := range w.Notes {
		v.wrapped(3, 2, tui.Meta, evidence.Safe(n))
	}
	if w.Patch != "" {
		v.heading("PATCH PREVIEW (NOT APPLIED)")
		for _, l := range strings.Split(strings.TrimRight(w.Patch, "\n"), "\n") {
			v.line("   " + v.caps.Paint(tui.Keyword, evidence.Safe(l)))
		}
	}
}

func (v *reportView) rightsizeRec(r rightsize.Recommendation) {
	label := r.Resource + " " + r.Setting + ": "
	switch r.Action {
	case "set":
		label += r.Recommended.Text
	case "keep":
		label += "keep " + r.Recommended.Text
	case "none":
		label += "no limit"
		if r.Alternative != nil {
			label += " (or " + r.Alternative.Text + ")"
		}
	default:
		label += "insufficient data"
	}
	v.line("")
	v.wrapped(3, 2, tui.Strong, label)
	v.wrapped(5, 2, tui.Meta, r.Formula)
	for _, f := range r.Facts {
		v.wrapped(5, 2, tui.Plain, "- "+evidence.Safe(f))
	}
	v.wrapped(5, 2, confidenceRole(r.Confidence), "confidence "+r.Confidence+": "+evidence.Safe(r.Reason))
}

func confidenceRole(c string) tui.Role {
	switch c {
	case rightsize.High:
		return tui.OK
	case rightsize.Medium:
		return tui.Warning
	}
	return tui.Meta
}

func riskRole(r string) tui.Role {
	switch r {
	case rightsize.High:
		return tui.Critical
	case rightsize.Medium:
		return tui.Warning
	}
	return tui.OK
}

func longest(g string) string {
	if g == "" {
		return ""
	}
	return " (longest " + g + ")"
}

func rsCores(c float64) string {
	if c >= 1 {
		return strconv.FormatFloat(c, 'f', 2, 64)
	}
	return strconv.FormatFloat(c*1000, 'f', 0, 64) + "m"
}

func rsBytes(b float64) string {
	if b >= 1<<30 {
		return strconv.FormatFloat(b/(1<<30), 'f', 2, 64) + "Gi"
	}
	return strconv.FormatFloat(b/(1<<20), 'f', 0, 64) + "Mi"
}

// rightsizeResources are the kinds WorkloadsFromBundle reads: the
// workloads, the ReplicaSets that tie Deployment Pods to them, the Pods
// (restarts, OOM kills, spec) and the HPAs that scale them.
var rightsizeResources = []schema.GroupVersionResource{
	{Group: "apps", Version: "v1", Resource: "deployments"},
	{Group: "apps", Version: "v1", Resource: "replicasets"},
	{Group: "apps", Version: "v1", Resource: "statefulsets"},
	{Group: "apps", Version: "v1", Resource: "daemonsets"},
	{Version: "v1", Resource: "pods"},
	{Group: "autoscaling", Version: "v2", Resource: "horizontalpodautoscalers"},
}
