package ask

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/sre/correlate"
)

// ErrNotFound is returned when the workload asked about is not in the
// snapshot.
var ErrNotFound = errors.New("not in this snapshot")

// WhyDown is what workload/why-down is about, kept structured so that K8G
// can also answer without a model (WhyDownFallback). Build it with
// NewWhyDown.
type WhyDown struct {
	// Target is what was asked about; Workload its ownership root (a
	// Pod's Deployment), or Target itself.
	Target   domain.ResourceRef `json:"target"`
	Workload domain.ResourceRef `json:"workload"`
	// Pods are the workload's Pods and their summary.
	Pods    correlate.Selection `json:"pods"`
	Summary correlate.Summary   `json:"summary"`
	// Failing are the Pods failing, not ready or pending; Comparison sets
	// them against the workload's other Pods (nil when all or none fail).
	Failing    correlate.Selection   `json:"failing"`
	Comparison *correlate.Comparison `json:"comparison,omitempty"`
	// Candidates are what the failing Pods (or all Pods, when none fails)
	// were correlated with (correlate.Related); Related their
	// correlations, in the same order, for those that could be resolved.
	Candidates []correlate.Candidate   `json:"candidates"`
	Related    []correlate.Correlation `json:"related"`
	// Findings are the findings on the workload itself.
	Findings []domain.Finding `json:"-"`
	// Investigation is console.Investigate on the workload: ranked
	// hypotheses with evidence and recent changes. Nil when it was not
	// run.
	Investigation *domain.Investigation `json:"-"`
}

// NewWhyDown gathers the data of workload/why-down about target (a
// workload or one of its Pods) from snapshot b and its report r. inv is
// the investigation of the workload, or nil. It selects the workload's
// Pods, summarizes them, compares the failing ones with the rest and
// correlates them with the resources correlate.Related picks (bounded by
// correlate.MaxRelated). It returns ErrNotFound when target is not in b
// and a correlate.ErrInvalid error for a malformed target.
func NewWhyDown(b domain.Bundle, r domain.Report, target domain.ResourceRef, inv *domain.Investigation) (WhyDown, error) {
	if k, ok := correlate.CanonicalKind(target.Kind); ok {
		target.Kind = k
	}
	workload, ok := correlate.Workload(b, target)
	if !ok {
		return WhyDown{}, ErrNotFound
	}
	w := WhyDown{Target: target, Workload: workload, Investigation: inv, Candidates: []correlate.Candidate{}, Related: []correlate.Correlation{}}
	q := correlate.Query{Kinds: []string{"Pod"}}
	if workload.Kind == "Pod" {
		q.Refs = []domain.ResourceRef{workload}
	} else {
		q.Owner = workload.Namespace + "/" + workload.Kind + "/" + workload.Name
		if workload.Namespace == "" {
			q.Owner = workload.Kind + "/" + workload.Name
		}
	}
	var err error
	if w.Pods, err = correlate.Select(b, r, q); err != nil {
		return WhyDown{}, err
	}
	w.Summary = correlate.Summarize(b, r, w.Pods)
	q.Status = strings.Join([]string{correlate.StatusFailing, correlate.StatusNotReady, correlate.StatusPending}, ",")
	if w.Failing, err = correlate.Select(b, r, q); err != nil {
		return WhyDown{}, err
	}
	if w.Failing.Total > 0 && w.Failing.Total < w.Pods.Total {
		c := correlate.Compare(b, r, w.Failing)
		w.Comparison = &c
	}
	focus := w.Failing
	if focus.Total == 0 {
		focus = w.Pods
	}
	if focus.Total > 0 {
		w.Candidates = correlate.Related(b, r, focus)
		refs := make([]domain.ResourceRef, len(w.Candidates))
		for i, c := range w.Candidates {
			refs[i] = c.Ref
		}
		if w.Related, err = correlate.CorrelateEach(b, r, focus, refs, correlate.DefaultWindow); err != nil && !errors.Is(err, correlate.ErrEmpty) {
			return WhyDown{}, err
		}
	}
	for _, f := range domain.SortedFindings(r.Findings) {
		if sameRef(f.Resource, workload) {
			w.Findings = append(w.Findings, f)
		}
	}
	return w, nil
}

func sameRef(a, b domain.ResourceRef) bool {
	return strings.EqualFold(a.Kind, b.Kind) && a.Namespace == b.Namespace && a.Name == b.Name
}

// related is the correlation of candidate c, if it was resolved.
func (w WhyDown) related(c correlate.Candidate) (correlate.Correlation, bool) {
	for _, r := range w.Related {
		if sameRef(r.With, c.Ref) {
			return r, true
		}
	}
	return correlate.Correlation{}, false
}

// ranked are the investigation's hypotheses that rank as a cause, most
// confident first.
func (w WhyDown) ranked() []domain.Hypothesis {
	if w.Investigation == nil {
		return nil
	}
	var hs []domain.Hypothesis
	for _, h := range w.Investigation.Hypotheses {
		if h.State == "contradicted" || h.State == "insufficient-evidence" || h.Confidence <= 0 {
			continue
		}
		hs = append(hs, h)
	}
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].Confidence > hs[j].Confidence })
	return hs
}

// FromWhyDown is workload/why-down's data: the workload and its Pods
// (counts by state, restarts, worst findings), the investigation's ranked
// hypotheses with evidence, the change timeline, how the failing Pods
// differ from the rest and how they relate to the resources picked by
// correlate.Related, and the resources an answer may point to. Bounded
// like every subject.
func FromWhyDown(w WhyDown, b domain.Bundle) Subject {
	s := newSubject(KindWorkload, refText(w.Workload), "workload/"+refText(w.Workload), b)
	s.resource(w.Workload)
	if !sameRef(w.Target, w.Workload) {
		s.resource(w.Target)
		s.fact("asked about", refText(w.Target))
	}
	s.fact("workload", refText(w.Workload))
	sum := w.Summary
	s.fact("pods", fmt.Sprintf("%d; %s", w.Pods.Total, countText(sum.Statuses)))
	if sum.Restarts.Sum > 0 {
		s.fact("restarts", fmt.Sprintf("%d in all over %d pods, most %d", sum.Restarts.Sum, sum.Restarts.Members, sum.Restarts.Max))
	}
	s.fact("nodes", countText(sum.Nodes))
	var versions []string
	for _, v := range sum.Versions {
		versions = append(versions, fmt.Sprintf("%s: %d pods", v.Name, v.Members))
	}
	s.fact("versions", strings.Join(versions, "; "))
	if w.Pods.Total == 0 {
		s.fact("pods", "none in this snapshot")
	}
	for _, f := range w.Findings {
		s.Findings = appendBounded(s.Findings, maxFindings, f.Severity+" "+f.Analyzer+" on the workload: "+f.Explanation+" "+s.cites(firstN(f.EvidenceRefs, 2)))
	}
	// Hypotheses first: their evidence takes the first labels.
	if w.Investigation != nil {
		inv := w.Investigation
		for _, h := range w.ranked() {
			s.resource(h.Resource)
			text := fmt.Sprintf("%s %s on %s (confidence %.2f): %s", h.State, h.Category, refText(h.Resource), h.Confidence, h.Explanation)
			if c := s.cites(firstN(h.EvidenceRefs, 2)); c != "" {
				text += " supported by " + c
			}
			s.Hypotheses = appendBounded(s.Hypotheses, maxHypotheses, text)
		}
		if rc := inv.RecentChanges; rc != nil {
			if rc.FirstFailureAt != "" {
				s.Timeline = appendBounded(s.Timeline, maxTimeline, rc.FirstFailureAt+" first failure "+s.cites(firstN(rc.FirstFailureEvidenceRefs, 1)))
			}
			for _, c := range rc.Changes {
				s.resource(c.Resource)
				s.Timeline = appendBounded(s.Timeline, maxTimeline, c.At+" "+c.Kind+" "+refText(c.Resource)+": "+c.Summary+" "+s.cites(firstN(c.EvidenceRefs, 1)))
			}
		}
	} else {
		s.fact("investigation", "not run")
	}
	for _, f := range sum.Findings {
		s.Findings = appendBounded(s.Findings, maxFindings, fmt.Sprintf("%s %s on %d pods %s", f.Severity, f.Rule, f.Members, s.cites(firstN(f.EvidenceRefs, 1))))
	}
	notes := map[string]bool{}
	for _, cand := range w.Candidates {
		corr, ok := w.related(cand)
		s.resource(cand.Ref)
		line := fmt.Sprintf("related %s (%s", refText(cand.Ref), cand.Why)
		if cand.Members > 0 {
			line += fmt.Sprintf(", %d pods", cand.Members)
		}
		line += ")"
		if ok && len(corr.WithState) > 0 {
			line += "; state: " + strings.Join(corr.WithState, ", ")
		}
		if ok && len(corr.Relations) == 0 {
			line += "; no relation found"
		}
		s.Lists = appendBounded(s.Lists, maxLists, line)
		if !ok {
			continue
		}
		for _, rel := range timingFirst(corr.Relations, 2) {
			s.Lists = appendBounded(s.Lists, maxLists, fmt.Sprintf("  %s %s (%s): %s %s", refText(cand.Ref), rel.Kind, rel.Coverage, rel.Summary, s.cites(firstN(rel.EvidenceRefs, 1))))
		}
		for _, n := range corr.NotObservable {
			notes[n] = true
		}
	}
	if c := w.Comparison; c != nil {
		n := 0
		for _, d := range c.Differences {
			if !d.Notable || n == 4 {
				break
			}
			if d.Dimension == "status" {
				continue
			}
			n++
			s.Lists = appendBounded(s.Lists, maxLists, fmt.Sprintf("failing pods vs the other %d: %s %s in %d of %d failing, %d of %d others", c.Rest, d.Dimension, d.Value, d.Selected, c.Selected, d.Rest, c.Rest))
		}
	}
	for _, c := range sum.Concentrations {
		if c.Status == correlate.StatusFailing {
			s.Lists = appendBounded(s.Lists, maxLists, fmt.Sprintf("%d of %d failing pods share %s %s", c.Members, c.Of, c.Dimension, c.Value))
		}
	}
	var ns []string
	for n := range notes {
		ns = append(ns, n)
	}
	sort.Strings(ns)
	for _, n := range ns {
		s.Lists = appendBounded(s.Lists, maxLists, "not observable: "+n)
	}
	var rules []string
	for _, f := range sum.Findings {
		if len(rules) < 3 {
			rules = append(rules, f.Rule)
		}
	}
	s.knowledge(rules...)
	return *s
}

// timingFirst are at most n relations, timing ones first.
func timingFirst(rels []correlate.Relation, n int) []correlate.Relation {
	var out []correlate.Relation
	for _, typ := range []string{correlate.TypeTiming, correlate.TypeStructural} {
		for _, r := range rels {
			if r.Type == typ && len(out) < n {
				out = append(out, r)
			}
		}
	}
	return out
}

// fallbackModel labels answers WhyDownFallback writes.
const fallbackModel = "k8g rules (no model)"

// fallbackText are the fixed words of WhyDownFallback in one language.
// What they wrap (explanations, rule meanings, relation summaries) is
// K8G's data and stays as written.
type fallbackText struct {
	label, ranked, signal, noPods, nothing, noEndpoint, related, pointsTo, alternative, also, check, notProof string
}

var fallbackTexts = map[Language]fallbackText{
	LanguageEnglish: {
		label:       "Why is this app down or failing?",
		ranked:      "Most likely (K8G's ranking, confidence %.2f): %s on %s: %s %s",
		signal:      "Strongest signal, from K8G's findings (no ranked hypothesis): %s %s on %d of %d pods",
		noPods:      "No Pod of %s is in this snapshot, and K8G has no ranked hypothesis for it.",
		nothing:     "K8G has no ranked hypothesis and no warning or critical finding for %s.",
		noEndpoint:  "%s has no ready endpoint (%s)",
		related:     "Related: ",
		pointsTo:    "Points to: ",
		alternative: "Alternative (confidence %.2f): %s on %s %s",
		also:        "Also: %s %s on %d of %d pods %s",
		check:       "Check: ",
		notProof:    "Relations and timing are not proof of cause.",
	},
	LanguagePortuguese: {
		label:       "Por que este app caiu ou está falhando?",
		ranked:      "Mais provável (ranking do K8G, confiança %.2f): %s em %s: %s %s",
		signal:      "Sinal mais forte, dos achados do K8G (nenhuma hipótese ranqueada): %s %s em %d de %d pods",
		noPods:      "Nenhum Pod de %s está neste snapshot, e o K8G não tem hipótese ranqueada para ele.",
		nothing:     "O K8G não tem hipótese ranqueada nem achado de severidade warning ou critical para %s.",
		noEndpoint:  "%s não tem endpoint pronto (%s)",
		related:     "Relacionado: ",
		pointsTo:    "Aponta para: ",
		alternative: "Alternativa (confiança %.2f): %s em %s %s",
		also:        "Também: %s %s em %d de %d pods %s",
		check:       "Verifique: ",
		notProof:    "Relações e proximidade no tempo não são prova de causa.",
	},
}

// Parts of a why-down answer, as WhyDownPart names them.
const (
	PartCause       = "cause"
	PartAlternative = "alternative"
	PartCheck       = "check"
)

// WhyDownPart says which part of a why-down answer line is, in every
// answer language: an alternative (Alternative..., Also: ...), the check
// (Check: ..., with rest the check itself) or the cause.
func WhyDownPart(line string) (part, rest string) {
	for _, t := range fallbackTexts {
		alt, _, _ := strings.Cut(t.alternative, " ")
		also, _, _ := strings.Cut(t.also, " ")
		switch {
		case strings.HasPrefix(line, alt), strings.HasPrefix(line, also):
			return PartAlternative, line
		case strings.HasPrefix(line, strings.TrimSpace(t.check)):
			return PartCheck, strings.TrimSpace(strings.TrimPrefix(line, strings.TrimSpace(t.check)))
		}
	}
	return PartCause, line
}

// WhyDownFallback is K8G's own answer to workload/why-down, written
// without a model from w and its subject s (FromWhyDown), in the language
// of o (English when none): the top ranked hypothesis with its evidence,
// or, when nothing ranks, the strongest finding; the related resources
// whose correlation holds (timing before the failures, a shared Node, a
// dependency with no ready endpoint), the alternatives and one read-only
// check. It points to the hypothesis's resource, else to the finding's,
// else to the workload: a related resource is listed as a correlation,
// never pointed to as the cause. It is deterministic and marked
// Deterministic, not Unverified; it states relations and timing, never
// proof of cause.
func WhyDownFallback(w WhyDown, s Subject, o Options) Answer {
	q, _ := Lookup("workload/why-down")
	tx, ok := fallbackTexts[o.Language]
	if !ok {
		tx = fallbackTexts[LanguageEnglish]
	}
	a := Answer{Question: q.Name(), Label: tx.label, Target: s.Target, Model: fallbackModel, Status: StatusAnswered, Deterministic: true, Cited: []Citation{}}
	// Only evidence the subject holds is cited, by its label.
	cited := map[string]bool{}
	cite := func(ids []string) string {
		var b strings.Builder
		for _, id := range ids {
			if l, ok := s.byID[id]; ok && !strings.Contains(b.String(), "["+l+"]") {
				b.WriteString("[" + l + "]")
				cited[l] = true
			}
			if b.Len() > 0 && strings.Count(b.String(), "[") == 2 {
				break
			}
		}
		return b.String()
	}
	line := func(text string) { a.Lines = append(a.Lines, evidence.SafeText(text, 1000)) }
	hs := w.ranked()
	fs := causeFirst(w.Summary.Findings)
	pointer := w.Workload
	switch {
	case len(hs) > 0:
		h := hs[0]
		line(fmt.Sprintf(tx.ranked, h.Confidence, h.Category, refText(h.Resource), h.Explanation, cite(h.EvidenceRefs)))
		pointer = h.Resource
	case len(fs) > 0:
		f := fs[0]
		text := fmt.Sprintf(tx.signal, f.Severity, f.Rule, f.Members, w.Pods.Total)
		if e, ok := knowledge.Lookup(f.Rule); ok && e.Meaning != "" {
			text += ": " + e.Meaning
		}
		line(text + " " + cite(f.EvidenceRefs))
		if len(f.Sample) > 0 {
			pointer = f.Sample[0]
		}
	case w.Pods.Total == 0:
		line(fmt.Sprintf(tx.noPods, refText(w.Workload)))
	default:
		line(fmt.Sprintf(tx.nothing, refText(w.Workload)))
	}
	var others []domain.ResourceRef
	var related []string
	// Related resources count only when Pods fail: for a healthy workload
	// they explain nothing.
	for _, cand := range w.Candidates {
		corr, ok := w.related(cand)
		if !ok || w.Failing.Total == 0 {
			continue
		}
		strong := cand.Why == correlate.WhyNoEndpoint
		for _, rel := range corr.Relations {
			switch {
			case rel.Kind == correlate.RelChangeBefore || rel.Kind == correlate.RelEventBefore || rel.Kind == correlate.RelFailedBefore:
				strong = true
			case rel.Kind == correlate.RelSameNode && rel.Holds == rel.Of && rel.Of >= 3:
				strong = true
			case rel.Verdict == "denied" && cand.Why != correlate.WhySelects:
				strong = true
			}
		}
		if !strong {
			continue
		}
		var parts []string
		if cand.Why == correlate.WhyNoEndpoint {
			parts = append(parts, fmt.Sprintf(tx.noEndpoint, refText(cand.Ref), strings.Join(corr.WithState, ", ")))
		}
		for _, rel := range timingFirst(corr.Relations, 2-len(parts)) {
			parts = append(parts, rel.Summary+" "+cite(rel.EvidenceRefs))
		}
		others = append(others, cand.Ref)
		related = append(related, tx.related+strings.Join(parts, "; "))
	}
	line(tx.pointsTo + resourceName(pointer))
	for _, r := range related[:min(4, len(related))] {
		line(r)
	}
	for _, h := range hs[min(1, len(hs)):min(3, len(hs))] {
		line(fmt.Sprintf(tx.alternative, h.Confidence, h.Category, refText(h.Resource), cite(h.EvidenceRefs)))
	}
	if len(hs) == 0 {
		for _, f := range fs[min(1, len(fs)):min(3, len(fs))] {
			line(fmt.Sprintf(tx.also, f.Severity, f.Rule, f.Members, w.Pods.Total, cite(f.EvidenceRefs)))
		}
	}
	check := checkFor(pointer)
	line(tx.check + check)
	line(tx.notProof)
	a.Commands = []Command{classify(check)}
	seen := map[string]bool{}
	for _, r := range append([]domain.ResourceRef{pointer}, others...) {
		k := pointerKey(r.Kind, r.Namespace, r.Name)
		if seen[k] || len(a.Pointers) == maxPointers {
			continue
		}
		seen[k] = true
		a.Pointers = append(a.Pointers, domain.ResourceRef{Kind: evidence.Safe(r.Kind), Namespace: evidence.Safe(r.Namespace), Name: evidence.Safe(r.Name)})
	}
	used := map[string]bool{}
	for _, l := range a.Lines {
		for _, m := range citation.FindAllString(l, -1) {
			for _, lb := range label.FindAllString(m, -1) {
				used[strings.ToUpper(lb)] = true
			}
		}
	}
	for _, e := range s.Evidence {
		if cited[e.Label] && used[e.Label] {
			a.Cited = append(a.Cited, Citation{Label: e.Label, EvidenceID: e.ID, Summary: e.Summary})
		}
	}
	return a
}

// symptoms are rules that describe a failure rather than point to its
// cause: a specific finding is offered before them.
var symptoms = []string{"crash-loop", "not-ready", "unavailable", "replicas-not", "restart", "missing-resource"}

// causeFirst are the warning and critical findings, specific rules
// before symptoms, worse and more widespread first (the summary's order).
func causeFirst(fs []correlate.FindingCount) []correlate.FindingCount {
	var specific, generic []correlate.FindingCount
	for _, f := range fs {
		if f.Severity != "warning" && f.Severity != "critical" {
			continue
		}
		symptom := false
		for _, s := range symptoms {
			symptom = symptom || strings.Contains(f.Rule, s)
		}
		if symptom {
			generic = append(generic, f)
		} else {
			specific = append(specific, f)
		}
	}
	return append(specific, generic...)
}

// checkFor is one read-only kubectl command about r.
func checkFor(r domain.ResourceRef) string {
	r = domain.ResourceRef{Kind: evidence.Safe(r.Kind), Namespace: evidence.Safe(r.Namespace), Name: evidence.Safe(r.Name)}
	kind := strings.ToLower(r.Kind)
	if r.Namespace == "" || clusterKinds[r.Kind] {
		return "kubectl describe " + kind + " " + r.Name
	}
	if r.Kind == "Pod" {
		return "kubectl -n " + r.Namespace + " logs " + r.Name + " --previous"
	}
	return "kubectl -n " + r.Namespace + " describe " + kind + " " + r.Name
}
