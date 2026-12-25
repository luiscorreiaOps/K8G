package cli

import (
	"cmp"
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/console"
	"github.com/luiscorreiaOps/K8G/internal/consolecfg"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/progress"
	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// consoleSRE is the console's SRE screen backend: it reads and changes
// the console's --sre-file through the same code as 'k8g slo' and
// 'k8g sla' (status, report, set, remove), so every console action has
// its command, and every change is checked, written and logged the same
// way, in sre-audit.log next to the file and in the console's audit log.
type consoleSRE struct {
	cfg       *config.Config
	file, db  string
	auditPath string
	// mu serializes changes to the file.
	mu sync.Mutex
}

func (c *consoleAI) sre() (*consoleSRE, error) {
	if c.sreBackend == nil {
		return nil, errors.New("this console has no SRE screen")
	}
	return c.sreBackend, nil
}

func (s *consoleSRE) flags() *sreFlags { return &sreFlags{file: s.file, db: s.db} }

// The console finds its SRE screen by asserting SREBackend: a method
// missing here would hide the screen instead of failing the build.
var _ console.SREBackend = (*consoleAI)(nil)

// SREFiles names the console's --sre-file and --db ("" when not given).
func (c *consoleAI) SREFiles() (file, db string) {
	if c.sreBackend == nil {
		return "", ""
	}
	return c.sreBackend.file, c.sreBackend.db
}

// SREDeclarations are the declarations the screen shows: --config's and
// --sre-file's. A file that does not exist yet has none.
func (c *consoleAI) SREDeclarations() (sre.Declarations, error) {
	s, err := c.sre()
	if err != nil {
		return sre.Declarations{}, err
	}
	f := s.flags()
	if f.file != "" {
		if raw, err := readSREFile(f.file); err == nil && len(strings.TrimSpace(string(raw))) == 0 {
			f.file = ""
		}
	}
	return f.declarations(s.cfg)
}

// SREStatus evaluates every SLO over its window and every SLA over the
// period spec (current, previous, YYYY-MM).
func (c *consoleAI) SREStatus(ctx context.Context, period string) (console.SREOverview, error) {
	s, err := c.sre()
	if err != nil {
		return console.SREOverview{}, err
	}
	d, err := c.SREDeclarations()
	if err != nil {
		return console.SREOverview{}, err
	}
	if period == "" {
		period = "current"
	}
	ov := console.SREOverview{SLOs: make([]sre.SLOStatus, len(d.SLOs)), SLAs: make([]sre.SLAStatus, len(d.SLAs)), Errors: map[string]string{}}
	var mu sync.Mutex
	// Each SLO and SLA is evaluated on its own, so one that cannot be read
	// (no --db for an incident SLI) does not hide the others; four at a
	// time.
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	// One step per SLO and SLA, for the screen's progress; the work
	// itself reports to nobody.
	tracker := progress.Start(ctx, len(d.SLOs)+len(d.SLAs))
	ctx = progress.Without(ctx)
	run := func(name string, work func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			tracker.Begin("evaluating " + name)
			defer tracker.Next()
			// A failure in one evaluation is that item's error, never the
			// console's end.
			defer func() {
				if r := recover(); r != nil {
					mu.Lock()
					ov.Errors[name] = "internal error while evaluating it"
					mu.Unlock()
				}
			}()
			work()
		}()
	}
	for i, slo := range d.SLOs {
		ov.SLOs[i] = sre.SLOStatus{Name: slo.Name, Objective: slo.Objective, Window: slo.Window, SLI: slo.SLI.Kind(), State: sre.StateNoData}
		run("slo/"+slo.Name, func() {
			rep, err := runSLOs(s.command(ctx), s.cfg, s.flags(), []string{slo.Name})
			mu.Lock()
			defer mu.Unlock()
			if err == nil && len(rep.SLOs) != 1 {
				err = errors.New("it was not evaluated")
			}
			if err != nil {
				ov.SLOs[i] = sre.SLOStatus{Name: slo.Name, Objective: slo.Objective, Window: slo.Window, SLI: slo.SLI.Kind(), State: sre.StateNoData, Error: err.Error()}
				return
			}
			ov.SLOs[i] = rep.SLOs[0]
		})
	}
	for i, a := range d.SLAs {
		ov.SLAs[i] = sre.SLAStatus{Name: a.Name, State: sre.SLAUnknown}
		run("sla/"+a.Name, func() {
			rep, err := runSLAs(s.command(ctx), s.cfg, s.flags(), []string{a.Name}, period)
			mu.Lock()
			defer mu.Unlock()
			if err == nil && len(rep.SLAs) != 1 {
				err = errors.New("it was not evaluated")
			}
			if err != nil {
				ov.SLAs[i] = sre.SLAStatus{Name: a.Name, State: sre.SLAUnknown}
				ov.Errors["sla/"+a.Name] = err.Error()
				return
			}
			ov.SLAs[i] = rep.SLAs[0]
		})
	}
	wg.Wait()
	return ov, nil
}

// SREReport measures SLOs over a period: those named, every one, or one
// resource's with its incidents (forRef [NAMESPACE/]KIND/NAME).
func (c *consoleAI) SREReport(ctx context.Context, names []string, forRef, cluster, period string) (sre.ItemReport, error) {
	s, err := c.sre()
	if err != nil {
		return sre.ItemReport{}, err
	}
	d, err := c.SREDeclarations()
	if err != nil {
		return sre.ItemReport{}, err
	}
	if forRef == "" && len(names) == 0 && len(d.SLOs) == 0 {
		return sre.ItemReport{}, errors.New("no SLO is declared yet")
	}
	return runItemReport(ctx, s.command(ctx), s.cfg, s.flags(), itemQuery{names: names, forRef: forRef, cluster: cluster, period: period})
}

// SREIncidents are the response metrics of the episodes detected over
// period ("" is the last 30 days) in cluster ("" for all) and namespaces
// (none for all), as 'k8g cases metrics' computes them from --db.
func (c *consoleAI) SREIncidents(ctx context.Context, cluster string, namespaces []string, period string) (sre.Metrics, error) {
	s, err := c.sre()
	if err != nil {
		return sre.Metrics{}, err
	}
	if s.db == "" {
		return sre.Metrics{}, errors.New("no --db")
	}
	p, err := sre.ParseReportPeriod(cmp.Or(period, "30d"), time.Now(), time.UTC)
	if err != nil {
		return sre.Metrics{}, err
	}
	store, err := openExistingStore(s.db, "the console's SRE screen")
	if err != nil {
		return sre.Metrics{}, err
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(ctx, sreReadTimeout)
	defer cancel()
	if len(namespaces) <= 1 {
		return caseMetrics(ctx, store, cluster, strings.Join(namespaces, ""), p.Span.From, p.Span.To)
	}
	// Several namespaces: the cases of each, as 'k8g cases metrics
	// --namespace' reads them one at a time, computed together.
	var all []sre.Case
	truncated := false
	for _, ns := range namespaces {
		got, more, err := store.CasesActive(ctx, incidentstore.CaseFilter{Cluster: cluster, Namespace: ns, Since: p.Span.From, Until: p.Span.To})
		if err != nil {
			return sre.Metrics{}, fail(1, "cannot read cases: "+evidence.SafeText(err.Error(), 300))
		}
		all, truncated = append(all, got...), truncated || more
	}
	m := sre.Compute(all, p.Span.From, p.Span.To)
	m.Truncated = truncated
	return m, nil
}

// SREEdit applies one change to --sre-file, as 'k8g slo set' and the
// others do, and records it in the console's audit log too.
func (c *consoleAI) SREEdit(e sre.Edit) (sre.EditResult, error) {
	s, err := c.sre()
	if err != nil {
		return sre.EditResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, _, err := editSREFile(s.cfg, s.file, e, false, "console")
	if err != nil {
		return res, err
	}
	if res.Action != sre.EditUnchanged {
		_ = consolecfg.Append(s.auditPath, consolecfg.Entry{Actor: actor(), Event: editEvent(res), Target: res.Kind + "/" + res.Name, File: s.file, Changes: res.Changed, Via: "console"})
	}
	return res, nil
}

// SREPreview is the file an edit would write, written nowhere.
func (c *consoleAI) SREPreview(e sre.Edit) ([]byte, sre.EditResult, error) {
	s, err := c.sre()
	if err != nil {
		return nil, sre.EditResult{}, err
	}
	res, out, err := editSREFile(s.cfg, s.file, e, true, "console")
	return out, res, err
}

// command is the command the runs report as: the console, with ctx
// and no logger, so nothing is written over the full-screen terminal.
func (s *consoleSRE) command(ctx context.Context) *cobra.Command {
	cmd := &cobra.Command{Use: "console"}
	cmd.SetContext(quiet(ctx))
	return cmd
}
