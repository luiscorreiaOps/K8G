package rightsize

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// ErrNotFound is returned when the scope names a workload the source does
// not have.
var ErrNotFound = errors.New("workload not found")

// DefaultMaxWorkloads bounds a namespace-wide run.
const DefaultMaxWorkloads = 200

// Validate checks a scope.
func (s Scope) Validate() error {
	if !ValidLabel(s.Namespace) {
		return errors.New("a valid namespace is required")
	}
	if s.Name != "" {
		if _, ok := NormalizeKind(s.Kind); !ok {
			return errors.New("the workload kind must be deployment, statefulset or daemonset")
		}
		if !ValidName(s.Name) {
			return fmt.Errorf("%q is not a valid workload name", s.Name)
		}
	}
	if s.Window < MinWindow || s.Window > MaxWindow {
		return fmt.Errorf("the window must be between %s and %s", fmtDuration(MinWindow), fmtDuration(MaxWindow))
	}
	if s.Now.IsZero() {
		return errors.New("the time the window ends is required")
	}
	if s.Location != nil && (s.Location == time.Local || s.Location.String() == "Local") {
		return errors.New("a named time zone is required, not the machine's local zone")
	}
	if _, err := ParseSelector(s.Selector); err != nil {
		return err
	}
	return s.Policy.Validate()
}

// staticSource is a Source over a fixed list of workloads.
type staticSource struct {
	workloads []Workload
	history   HistoryReader
}

// NewSource is a Source over workloads (from WorkloadsFromBundle, say)
// and a history reader; a nil reader reads no history.
func NewSource(workloads []Workload, history HistoryReader) Source {
	return staticSource{workloads, history}
}

func (s staticSource) Workloads(context.Context, Scope) ([]Workload, error) {
	return s.workloads, nil
}

func (s staticSource) History(ctx context.Context, w Workload, from, to time.Time) (History, error) {
	if s.history == nil {
		return History{}, ErrNoHistory
	}
	return s.history.History(ctx, w, from, to)
}

// Run analyses every workload of scope that src lists: one named workload,
// or all of the namespace that match the selector (at most
// scope.MaxWorkloads, the first by kind and name). A workload whose
// history cannot be read fails the run; ErrNoHistory instead reports the
// snapshot's facts only.
func Run(ctx context.Context, src Source, scope Scope) (Report, error) {
	if err := scope.Validate(); err != nil {
		return Report{}, err
	}
	if scope.Location == nil {
		scope.Location = time.UTC
	}
	scope.Policy = scope.Policy.withDefaults()
	if scope.Name != "" {
		scope.Kind, _ = NormalizeKind(scope.Kind)
	}
	if scope.MaxWorkloads <= 0 {
		scope.MaxWorkloads = DefaultMaxWorkloads
	}
	all, err := src.Workloads(ctx, scope)
	if err != nil {
		return Report{}, err
	}
	sel, _ := ParseSelector(scope.Selector)
	var ws []Workload
	for _, w := range all {
		if w.Namespace != scope.Namespace {
			continue
		}
		if scope.Name != "" && (w.Kind != scope.Kind || w.Name != scope.Name) {
			continue
		}
		if !sel.Matches(w.Labels) {
			continue
		}
		ws = append(ws, w)
	}
	sort.SliceStable(ws, func(i, j int) bool {
		if ws[i].Kind != ws[j].Kind {
			return ws[i].Kind < ws[j].Kind
		}
		return ws[i].Name < ws[j].Name
	})
	to := scope.Now.UTC()
	from := to.Add(-scope.Window)
	rep := Report{SchemaVersion: SchemaVersion, Namespace: scope.Namespace, GeneratedAt: to, From: from, To: to, Window: fmtDuration(scope.Window), TimeZone: scope.Location.String(), Usage: "prometheus", Policy: scope.Policy, Workloads: []WorkloadReport{}, ByWaste: []string{}, ByRisk: []string{}}
	if scope.Name != "" && len(ws) == 0 {
		return rep, fmt.Errorf("%w: %s/%s in namespace %s", ErrNotFound, strings.ToLower(scope.Kind), scope.Name, scope.Namespace)
	}
	if len(ws) > scope.MaxWorkloads {
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("only the first %d of %d workloads were analysed", scope.MaxWorkloads, len(ws)))
		ws = ws[:scope.MaxWorkloads]
	}
	hs, errs := histories(ctx, src, ws, from, to)
	noHistory := false
	for i, w := range ws {
		if rep.Cluster == "" {
			rep.Cluster = w.Cluster
		}
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		var hp *History
		switch err := errs[i]; {
		case noHistory, errors.Is(err, ErrNoHistory):
			noHistory = true
		case err != nil:
			return rep, fmt.Errorf("%s/%s: %w", strings.ToLower(w.Kind), w.Name, err)
		default:
			hp = &hs[i]
		}
		rep.Workloads = append(rep.Workloads, Analyze(w, hp, scope))
	}
	if noHistory {
		rep.Usage = "none"
		rep.Limitations = append(rep.Limitations, "No usage history was read (no Prometheus): CPU and memory percentiles, throttling and replica history are missing and nothing is recommended. The requests, memory limits, restarts and OOM kills shown come from the snapshot, which does not keep CPU limits.")
	}
	rep.Limitations = append(rep.Limitations,
		"CPU is averaged over each step, so bursts shorter than a step are smoothed; memory keeps each step's highest working set.",
		"Recommendations are a preview: nothing was applied, and nothing here writes to the cluster.")
	rank(&rep)
	return rep, nil
}

// historyParallel is how many workloads' histories are read at once in a
// namespace-wide run (each read has its own requests in flight).
const historyParallel = 4

// histories reads the history of every workload, historyParallel at a
// time, in the order of ws. Once one reports ErrNoHistory (no usage
// source) or the context ends, the reads not started are skipped with
// that error.
func histories(ctx context.Context, src Source, ws []Workload, from, to time.Time) ([]History, []error) {
	hs := make([]History, len(ws))
	errs := make([]error, len(ws))
	sem := make(chan struct{}, historyParallel)
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		stop error
	)
	for i := range ws {
		sem <- struct{}{}
		mu.Lock()
		skip := stop
		mu.Unlock()
		if skip == nil {
			skip = ctx.Err()
		}
		if skip != nil {
			<-sem
			errs[i] = skip
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			hs[i], errs[i] = src.History(ctx, ws[i], from, to)
			if errors.Is(errs[i], ErrNoHistory) {
				mu.Lock()
				stop = ErrNoHistory
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	return hs, errs
}

// rank orders the workloads by waste (cores plus GiB/4 released) and by
// current risk, most first; ties by kind and name.
func rank(r *Report) {
	idx := make([]int, len(r.Workloads))
	for i := range idx {
		idx[i] = i
	}
	order := func(less func(a, b WorkloadReport) int) []string {
		s := append([]int(nil), idx...)
		sort.SliceStable(s, func(i, j int) bool {
			a, b := r.Workloads[s[i]], r.Workloads[s[j]]
			if c := less(a, b); c != 0 {
				return c > 0
			}
			return a.Workload.Key() < b.Workload.Key()
		})
		out := make([]string, len(s))
		for i, k := range s {
			out[i] = r.Workloads[k].Workload.Key()
		}
		return out
	}
	r.ByWaste = order(func(a, b WorkloadReport) int {
		switch {
		case a.WasteScore > b.WasteScore:
			return 1
		case a.WasteScore < b.WasteScore:
			return -1
		}
		return 0
	})
	r.ByRisk = order(func(a, b WorkloadReport) int { return a.Risk.Score - b.Risk.Score })
}
