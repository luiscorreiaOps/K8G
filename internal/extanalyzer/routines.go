package extanalyzer

import (
	"context"
	"fmt"
	"regexp"
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Bounds of a Routines exchange.
const (
	maxRoutineRules  = 256
	maxRoutineDetail = 300
	maxRoutineNote   = 512
	maxPackName      = 64
)

var routineEntryRE = regexp.MustCompile(`^routine:[a-z0-9][a-z0-9._-]{0,63}$`)

// annotate asks an analyzer with the "routines" capability what its
// learned routines say about the findings in rep, and attaches the
// answers it can verify as Finding.Learned. It only adds context: a
// failure is logged and noted, and never changes findings or the report's
// status.
func (a *analyzer) annotate(ctx context.Context, b domain.Bundle, rep *domain.Report, o Options) {
	asked := map[string]bool{}
	var rules []string
	for _, f := range rep.Findings {
		if f.Learned == nil && !asked[f.Analyzer] && len(rules) < maxRoutineRules {
			asked[f.Analyzer] = true
			rules = append(rules, f.Analyzer)
		}
	}
	if len(rules) == 0 {
		return
	}
	sort.Strings(rules)
	callCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	resp, err := a.t.Routines(callCtx, &pb.RoutinesRequest{ProtocolVersion: ProtocolVersion, At: timestamppb.New(b.CollectedAt), Rules: rules})
	if err != nil {
		logx.From(ctx).Named("extanalyzer").WarnEvery("routines:"+a.spec.Name, "external analyzer %s: routines unavailable (%s)", a.spec.Name, reasonOf(err))
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("External analyzer %s could not say which findings came at a learned routine hour (%s).", a.spec.Name, reasonOf(err)))
		return
	}
	byRule := map[string]*domain.LearnedContext{}
	dropped := 0
	for _, c := range resp.GetContexts() {
		rule := c.GetRule()
		if !asked[rule] || byRule[rule] != nil || c.GetGeneration() < 1 || !routineEntryRE.MatchString(c.GetEntry()) {
			dropped++
			continue
		}
		detail := sanitize(c.GetDetail(), maxRoutineDetail)
		pack := sanitize(c.GetPack(), maxPackName)
		if detail == "" || pack == "" {
			dropped++
			continue
		}
		byRule[rule] = &domain.LearnedContext{Pack: a.spec.Name + "/" + pack, Generation: int(c.GetGeneration()), Entry: c.GetEntry(), Context: "routine-hour", Detail: detail, Note: sanitize(c.GetNote(), maxRoutineNote)}
	}
	marked := 0
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if c := byRule[f.Analyzer]; c != nil && f.Learned == nil {
			cp := *c
			f.Learned = &cp
			marked++
		}
	}
	if marked > 0 {
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("%d finding(s) came at an hour when a routine learned by external analyzer %s repeats (marked learned.context=routine-hour); severity is unchanged.", marked, a.spec.Name))
	}
	if dropped > 0 {
		rep.Limitations = append(rep.Limitations, fmt.Sprintf("External analyzer %s returned %d routine context(s) K8G could not verify; they were dropped.", a.spec.Name, dropped))
	}
}
