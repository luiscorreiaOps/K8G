package extanalyzer

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"google.golang.org/protobuf/proto"
)

// Runner calls a fixed set of analyzers. It is safe for sequential use
// across analysis passes (watch samples); Describe results are cached
// until a call fails.
type Runner struct {
	opts      Options
	analyzers []*analyzer
}

type analyzer struct {
	spec Spec
	t    transport

	mu   sync.Mutex
	desc *description
}

// New validates specs and options and prepares every analyzer without
// contacting it. It returns nil, nil when specs is empty.
func New(specs []Spec, o Options) (*Runner, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	if len(specs) > MaxAnalyzers {
		return nil, fmt.Errorf("at most %d external analyzers", MaxAnalyzers)
	}
	if err := o.normalize(); err != nil {
		return nil, err
	}
	r := &Runner{opts: o}
	seen := map[string]bool{}
	for _, s := range specs {
		if err := s.validate(); err != nil {
			_ = r.Close()
			return nil, err
		}
		if seen[s.Name] {
			_ = r.Close()
			return nil, fmt.Errorf("external analyzer name %s is configured twice", s.Name)
		}
		seen[s.Name] = true
		var t transport
		var err error
		if s.Transport == TransportExec {
			t, err = newExecTransport(s)
		} else {
			t, err = newGRPCTransport(s, o)
		}
		if err != nil {
			_ = r.Close()
			return nil, err
		}
		r.analyzers = append(r.analyzers, &analyzer{spec: s, t: t})
	}
	return r, nil
}

// Names returns the configured analyzer names in order.
func (r *Runner) Names() []string {
	if r == nil {
		return nil
	}
	out := make([]string, len(r.analyzers))
	for i, a := range r.analyzers {
		out[i] = a.spec.Name
	}
	return out
}

// Close releases every connection.
func (r *Runner) Close() error {
	if r == nil {
		return nil
	}
	var errs []error
	for _, a := range r.analyzers {
		errs = append(errs, a.t.Close())
	}
	return errors.Join(errs...)
}

type outcome struct {
	name      string
	version   string
	converted converted
	err       error
	// skipped is a learned-pack analyzer left out by Options.SkipLearned;
	// routines is whether it answers Routines.
	skipped, routines bool
	// ignored lists the capabilities K8G did not honor because the
	// analyzer is not LearnedAnalyzerName.
	ignored []string
}

// Apply is ApplyScoped with an empty Scope, for runs without a target.
func (r *Runner) Apply(ctx context.Context, b domain.Bundle, rep *domain.Report) {
	r.ApplyScoped(ctx, b, rep, Scope{})
}

// ApplyScoped runs the analyzers on b, at most Options.Concurrency at a
// time, and merges the accepted findings into rep. A failed analyzer adds
// an unavailable coverage entry and a limitation and marks rep partial, so
// the absence of its findings is never read as a clean result; none of its
// findings are kept. ApplyScoped itself never fails.
func (r *Runner) ApplyScoped(ctx context.Context, b domain.Bundle, rep *domain.Report, scope Scope) {
	if r == nil || len(r.analyzers) == 0 || rep == nil {
		return
	}
	log := logx.From(ctx).Named("extanalyzer")
	outcomes := make([]outcome, len(r.analyzers))
	slots := make(chan struct{}, r.opts.Concurrency)
	var wg sync.WaitGroup
	for i, a := range r.analyzers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				outcomes[i] = outcome{name: a.spec.Name, err: fail(reasonTimeout, ctx.Err())}
				return
			}
			defer func() { <-slots }()
			outcomes[i] = a.run(ctx, b, r.opts, scope, rep.Status)
		}()
	}
	wg.Wait()
	var coverage []domain.Coverage
	var accepted []string
	failed := false
	for _, o := range outcomes {
		if len(o.ignored) > 0 {
			log.WarnEvery("capabilities:"+o.name, "external analyzer %s declared %s; only the analyzer named %s may, so K8G ignored it", o.name, strings.Join(o.ignored, " and "), LearnedAnalyzerName)
			rep.Limitations = append(rep.Limitations, fmt.Sprintf("External analyzer %s declared the %s capability, which K8G honors only from the analyzer named %s; it was treated as a plain analyzer.", o.name, strings.Join(o.ignored, " and "), LearnedAnalyzerName))
		}
		if o.skipped {
			rep.Limitations = append(rep.Limitations, fmt.Sprintf("External analyzer %s serves learned knowledge and was skipped because learning is turned off.", o.name))
			continue
		}
		if o.err != nil {
			failed = true
			reason := reasonOf(o.err)
			limit := ""
			if reason == reasonTimeout {
				limit = fmt.Sprintf("; no answer within the %s per-call limit (--external-analyzer-timeout)", r.opts.Timeout)
			}
			log.WarnEvery("failed:"+o.name, "external analyzer %s unavailable (%s): %s%s", o.name, reason, sanitize(o.err.Error(), 300), limit)
			coverage = append(coverage, domain.Coverage{Resource: "external-analyzer/" + o.name, Namespace: b.Namespace, Status: "unavailable", Reason: "external-analyzer-" + reason})
			rep.Limitations = append(rep.Limitations, fmt.Sprintf("External analyzer %s was unavailable (%s: %s), so its checks were not evaluated this run.", o.name, reason, sanitize(o.err.Error(), 200)))
			continue
		}
		rep.Findings = append(rep.Findings, o.converted.findings...)
		if len(o.converted.findings) > 0 {
			accepted = append(accepted, o.name+"@"+o.version)
		}
		if dropped := describeDrops(o.converted.dropped); dropped != "" {
			log.WarnEvery("dropped:"+o.name, "external analyzer %s: findings dropped: %s", o.name, dropped)
			rep.Limitations = append(rep.Limitations, fmt.Sprintf("External analyzer %s returned findings that K8G dropped: %s.", o.name, dropped))
		}
		if o.converted.capped > 0 {
			rep.Limitations = append(rep.Limitations, fmt.Sprintf("External analyzer %s: %d finding(s) lowered to the configured maximum severity %s.", o.name, o.converted.capped, r.opts.MaxSeverity))
		}
	}
	if len(coverage) > 0 {
		// Copied: rep.Coverage may share its array with the bundle's.
		rep.Coverage = append(append([]domain.Coverage{}, rep.Coverage...), coverage...)
	}
	if failed && rep.Status != "partial" {
		rep.Status = "partial"
		for i := range rep.Findings {
			rep.Findings[i].Completeness = "partial"
		}
	}
	if len(accepted) > 0 {
		rep.Limitations = append(rep.Limitations, "Findings whose analyzer starts with \"ext.\" come from external analyzers ("+strings.Join(accepted, ", ")+"); K8G checked that each refers to a collected object but not its reasoning, they are not sent to models, and they never select typed runbooks or remediation operations.")
	}
	analyzers.SortFindings(rep.Findings)
	for i, o := range outcomes {
		if o.err == nil && o.routines {
			r.analyzers[i].annotate(ctx, b, rep, r.opts)
		}
	}
}

func describeDrops(dropped map[string]int) string {
	keys := make([]string, 0, len(dropped))
	for k := range dropped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", dropped[k], k))
	}
	return strings.Join(parts, ", ")
}

func (a *analyzer) describe(ctx context.Context, o Options) (description, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.desc != nil {
		return *a.desc, nil
	}
	callCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	resp, err := a.t.Describe(callCtx, &pb.DescribeRequest{ProtocolVersion: ProtocolVersion})
	if err != nil {
		return description{}, err
	}
	d, err := validateDescription(resp)
	if err != nil {
		return description{}, err
	}
	a.desc = &d
	return d, nil
}

// forget drops the cached description so the next pass describes again,
// for an analyzer that was replaced or restarted.
func (a *analyzer) forget() {
	a.mu.Lock()
	a.desc = nil
	a.mu.Unlock()
}

func (a *analyzer) run(ctx context.Context, b domain.Bundle, o Options, scope Scope, status string) outcome {
	out := outcome{name: a.spec.Name}
	d, err := a.describe(ctx, o)
	if err != nil {
		out.err = err
		return out
	}
	out.version = d.version
	// Routine context and the learned-pack role are trusted only from the
	// analyzer named learned: any other analyzer could otherwise attach
	// unverified "learned" context to every core finding.
	if a.spec.Name != LearnedAnalyzerName {
		if d.routines {
			out.ignored = append(out.ignored, CapabilityRoutines)
		}
		if d.learned {
			out.ignored = append(out.ignored, CapabilityLearnedPack)
		}
		d.routines, d.learned = false, false
	}
	if o.SkipLearned && d.learned {
		out.skipped = true
		return out
	}
	out.routines = d.routines && a.spec.Transport != TransportExec
	req, sent, err := buildRequest(b, d, o.Timeout, scope)
	if err != nil {
		out.err = fail(reasonError, err)
		return out
	}
	if len(sent) == 0 {
		return out
	}
	if size := proto.Size(req); size > MaxSendBytes {
		out.err = fail(reasonRequestTooLarge, fmt.Errorf("request is %d bytes, over %d", size, MaxSendBytes))
		return out
	}
	callCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	resp, err := a.t.Analyze(callCtx, req)
	if err != nil {
		a.forget()
		out.err = err
		return out
	}
	switch resp.GetStatus() {
	case pb.Status_STATUS_OK:
	case pb.Status_STATUS_ERROR:
		out.err = fail(reasonAnalyzerError, errors.New(sanitize(resp.GetError(), maxNextStep)))
		return out
	default:
		out.err = fail(reasonInvalidResponse, errors.New("response status is not set"))
		return out
	}
	out.converted = convert(a.spec.Name, d, resp, sent, o, status)
	return out
}
