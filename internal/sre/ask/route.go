package ask

import (
	"regexp"
	"sort"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// MaxRouteRunes bounds the text Route reads; the rest is ignored.
const MaxRouteRunes = 300

// ansi are terminal escape sequences (CSI, OSC and two-byte ones), removed
// whole so that their parameters do not stick to a word.
var ansi = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|.?)`)

// MaxCandidates bounds Routed.Candidates.
const MaxCandidates = 7

// IndexEntry is one resource a text may name.
type IndexEntry struct {
	Ref domain.ResourceRef
	// Unhealthy is true when a warning or critical finding or an incident
	// is about the resource; unhealthy entries are offered first when the
	// text names nothing.
	Unhealthy bool
}

// Index lists the resources Route matches names against.
type Index interface {
	Entries() []IndexEntry
}

// Entries is an Index over a fixed list.
type Entries []IndexEntry

// Entries returns the list.
func (e Entries) Entries() []IndexEntry { return e }

// routedKinds are the kinds a text may name: workloads first, then Pods.
var routedKinds = map[string]int{"Deployment": 0, "StatefulSet": 0, "DaemonSet": 0, "CronJob": 0, "Job": 0, "Pod": 1}

// NewIndex is the Index of snapshot b with report r: its workloads and
// Pods (ReplicaSets are reached through their Deployment).
func NewIndex(b domain.Bundle, r domain.Report) Index {
	bad := map[string]bool{}
	key := func(ref domain.ResourceRef) string { return ref.Kind + "\x00" + ref.Namespace + "\x00" + ref.Name }
	for _, f := range r.Findings {
		if f.Severity == "warning" || f.Severity == "critical" {
			bad[key(f.Resource)] = true
		}
	}
	for _, inc := range r.Incidents {
		bad[key(inc.Resource)] = true
	}
	var out Entries
	for _, e := range b.Evidence {
		ref := e.Observation.Ref
		if _, ok := routedKinds[ref.Kind]; ok {
			out = append(out, IndexEntry{Ref: ref, Unhealthy: bad[key(ref)]})
		}
	}
	return out
}

// Routed is where Route sends a text: one fixed question and, when the
// text names exactly one resource, its Target. When it names several or
// none, Target is empty and Candidates (at most MaxCandidates) are the
// resources to choose from: nothing is guessed silently. Reason says, in
// fixed words, why this question and target were chosen.
type Routed struct {
	Question   Question             `json:"question"`
	Target     domain.ResourceRef   `json:"target"`
	Candidates []domain.ResourceRef `json:"candidates,omitempty"`
	Reason     string               `json:"reason"`
}

// Intents and their keywords, accents removed, lower case. A keyword of
// two words matches the two words in a row.
var intents = []struct {
	question string
	reason   string
	words    []string
}{
	{"workload/why-down", "the text asks why something is down or failing", []string{
		"caiu", "cair", "caindo", "fora", "parou", "parado", "parada", "quebrou", "quebrado", "quebrada", "morreu", "offline",
		"down", "crash", "crashing", "crashed", "crashloop", "falhando", "falha", "falhou", "falhas", "erro", "erros", "error", "errors",
		"failing", "failed", "fail", "fails", "broken", "restart", "restarts", "restarting", "reiniciando", "reinicia", "reiniciou",
		"why", "por que", "porque", "pq", "problema", "problem", "unhealthy", "indisponivel", "unavailable", "outage",
	}},
	{"investigation/hypotheses", "the text says something is slow; K8G collects no latency, so the investigation's hypotheses are the closest question", []string{
		"lento", "lenta", "lentidao", "devagar", "demorando", "slow", "slowly", "latency", "latencia", "timeout", "timeouts",
	}},
	{"incident/next-check", "the text asks what to check first", []string{
		"verificar", "checar", "check", "next step", "proximo passo", "o que olho", "what should",
	}},
	{"incident/summary", "the text asks what is happening", []string{
		"incidente", "incident", "acontecendo", "happening", "resumo", "summary", "resuma", "summarize",
	}},
	{"coverage/gaps", "the text asks about what the snapshot could not read", []string{
		"cobertura", "coverage", "parcial", "partial", "lacuna", "lacunas", "gaps", "faltando", "missing",
	}},
}

// filler are words that never name a resource on their own.
var filler = map[string]bool{
	"meu": true, "minha": true, "meus": true, "minhas": true, "o": true, "a": true, "os": true, "as": true, "um": true, "uma": true,
	"de": true, "do": true, "da": true, "dos": true, "das": true, "no": true, "na": true, "nos": true, "em": true, "e": true,
	"com": true, "esta": true, "ta": true, "ficou": true, "deu": true, "ele": true, "ela": true, "me": true, "fale": true,
	"fala": true, "diga": true, "aconteceu": true, "que": true, "por": true, "pra": true, "para": true, "app": true, "aplicacao": true,
	"aplicativo": true, "servico": true, "sistema": true, "the": true, "my": true, "is": true, "it": true, "its": true, "what": true,
	"whats": true, "happened": true, "tell": true, "in": true, "on": true, "of": true, "and": true, "with": true, "to": true,
	"pod": true, "pods": true, "deployment": true, "deploy": true, "namespace": true, "service": true, "please": true, "favor": true,
	"todo": true, "tudo": true, "all": true, "are": true, "was": true, "ai": true, "aqui": true, "here": true,
}

// normalize lowers s, removes accents, control and format characters,
// and turns every separator (space - _ . / : and other punctuation) into
// one space. It reads at most MaxRouteRunes runes.
func normalize(s string) []string {
	r := []rune(s)
	if len(r) > MaxRouteRunes {
		r = r[:MaxRouteRunes]
	}
	var b strings.Builder
	for _, c := range norm.NFD.String(string(r)) {
		switch {
		case unicode.Is(unicode.Mn, c):
		case unicode.IsLetter(c) || unicode.IsDigit(c):
			b.WriteRune(unicode.ToLower(c))
		default:
			b.WriteByte(' ')
		}
	}
	return strings.Fields(b.String())
}

// near reports whether a and b differ by at most one edit (insert,
// delete, substitute or swap of neighbours).
func near(a, b string) bool {
	if a == b {
		return true
	}
	ra, rb := []rune(a), []rune(b)
	if len(ra) > len(rb) {
		ra, rb = rb, ra
	}
	if len(rb)-len(ra) > 1 {
		return false
	}
	i := 0
	for i < len(ra) && ra[i] == rb[i] {
		i++
	}
	if len(ra) == len(rb) {
		if i+1 < len(ra) && ra[i] == rb[i+1] && ra[i+1] == rb[i] && string(ra[i+2:]) == string(rb[i+2:]) {
			return true
		}
		return string(ra[i+1:]) == string(rb[i+1:])
	}
	return string(ra[i:]) == string(rb[i+1:])
}

// keyword reports whether the words of kw appear in a row in words; a
// one-word keyword of five letters or more also matches one typo.
func keyword(words []string, kw string) bool {
	parts := strings.Fields(kw)
	for i := 0; i+len(parts) <= len(words); i++ {
		ok := true
		for j, p := range parts {
			w := words[i+j]
			if w != p && !(len(parts) == 1 && len([]rune(p)) >= 5 && near(w, p)) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// Match ranks, best first.
const (
	matchExact = iota + 1
	matchPrefix
	matchSubstring
	matchTypo
)

type scored struct {
	e       IndexEntry
	rank    int // matchExact.. matchTypo
	matched int // text words the match covers
	ns      bool
}

// isWord reports whether w can name a resource on its own.
func isWord(w string, keywords map[string]bool) bool {
	return !filler[w] && !keywords[w]
}

// score matches entry e's name against the text's words.
func score(e IndexEntry, words []string, keywords map[string]bool) (scored, bool) {
	name := normalize(e.Ref.Name)
	if len(name) == 0 {
		return scored{}, false
	}
	joined := strings.Join(name, "")
	s := scored{e: e}
	for _, w := range words {
		if w == strings.ToLower(e.Ref.Namespace) || (e.Ref.Namespace != "" && strings.Join(normalize(e.Ref.Namespace), "") == w) {
			s.ns = true
		}
	}
	// exact: every word of the name, in a row.
	for i := 0; i+len(name) <= len(words); i++ {
		if strings.Join(words[i:i+len(name)], " ") == strings.Join(name, " ") && (len(name) > 1 || isWord(name[0], keywords)) {
			s.rank, s.matched = matchExact, len(name)
			return s, true
		}
	}
	// prefix: the text's words in a row are the name's first words, or one
	// word starts the name.
	for k := len(name) - 1; k >= 1; k-- {
		for i := 0; i+k <= len(words); i++ {
			if strings.Join(words[i:i+k], " ") == strings.Join(name[:k], " ") && (k > 1 || isWord(name[0], keywords)) {
				s.rank, s.matched = matchPrefix, k
				return s, true
			}
		}
	}
	for _, w := range words {
		if len([]rune(w)) >= 3 && isWord(w, keywords) && strings.HasPrefix(joined, w) {
			s.rank, s.matched = matchPrefix, 1
			return s, true
		}
	}
	for _, w := range words {
		if len([]rune(w)) >= 3 && isWord(w, keywords) && strings.Contains(joined, w) {
			s.rank, s.matched = matchSubstring, 1
			return s, true
		}
	}
	for _, w := range words {
		if len([]rune(w)) < 4 || !isWord(w, keywords) {
			continue
		}
		for _, n := range name {
			if len([]rune(n)) >= 4 && near(w, n) {
				s.rank, s.matched = matchTypo, 1
				return s, true
			}
		}
	}
	return scored{}, false
}

// Route sends a person's text to one fixed question and target, locally
// and deterministically: keywords in Portuguese and English (accents,
// case and one typo ignored) pick the question; the resource names the
// text contains, matched with space - _ . / as the same separator, pick
// the target: an exact name first, then a name the text starts, then one
// it contains, then one a typo away; workloads before Pods; a namespace
// the text names breaks ties. Several equally good matches, or none,
// leave Target empty and list Candidates. The text itself is never kept,
// logged or sent: only the routed question and target are.
func Route(text string, idx Index) Routed {
	if r := []rune(text); len(r) > MaxRouteRunes {
		text = string(r[:MaxRouteRunes])
	}
	words := normalize(evidence.Safe(ansi.ReplaceAllString(text, " ")))
	keywords := map[string]bool{}
	var out Routed
	for _, in := range intents {
		for _, kw := range in.words {
			if !strings.Contains(kw, " ") {
				keywords[kw] = true
			}
		}
	}
	for _, in := range intents {
		for _, kw := range in.words {
			if keyword(words, kw) {
				out.Question, _ = Lookup(in.question)
				out.Reason = in.reason
				break
			}
		}
		if out.Reason != "" {
			break
		}
	}
	if out.Reason == "" {
		out.Question, _ = Lookup("workload/why-down")
		out.Reason = "no question keyword; why-down is the default question about an app"
	}
	if out.Question.Kind == KindCoverage {
		return out
	}
	var entries []IndexEntry
	if idx != nil {
		entries = idx.Entries()
	}
	var hits []scored
	for _, e := range entries {
		if s, ok := score(e, words, keywords); ok {
			hits = append(hits, s)
		}
	}
	if len(hits) == 0 {
		var bad []domain.ResourceRef
		for _, e := range entries {
			if e.Unhealthy && routedKinds[e.Ref.Kind] == 0 {
				bad = append(bad, e.Ref)
			}
		}
		sortRefs(bad)
		out.Candidates = capRefs(bad)
		out.Reason += "; the text names no resource of this snapshot"
		if len(bad) > 0 {
			out.Reason += ", so the workloads with problems are listed"
		}
		return out
	}
	better := func(a, b scored) bool {
		if a.rank != b.rank {
			return a.rank < b.rank
		}
		if a.matched != b.matched {
			return a.matched > b.matched
		}
		if a.ns != b.ns {
			return a.ns
		}
		ka, kb := routedKinds[a.e.Ref.Kind], routedKinds[b.e.Ref.Kind]
		if ka != kb {
			return ka < kb
		}
		if a.e.Unhealthy != b.e.Unhealthy {
			return a.e.Unhealthy
		}
		return lessRoute(a.e.Ref, b.e.Ref)
	}
	sort.SliceStable(hits, func(i, j int) bool { return better(hits[i], hits[j]) })
	top := hits[0]
	tied := 0
	for _, h := range hits {
		if h.rank == top.rank && h.matched == top.matched && h.ns == top.ns && routedKinds[h.e.Ref.Kind] == routedKinds[top.e.Ref.Kind] {
			tied++
		}
	}
	if tied == 1 {
		out.Target = top.e.Ref
		out.Reason += "; " + [...]string{"", "the name is in the text", "the text starts the name", "the text is part of the name", "the name is one typo away"}[top.rank]
		return out
	}
	var cands []domain.ResourceRef
	for _, h := range hits {
		cands = append(cands, h.e.Ref)
	}
	out.Candidates = capRefs(cands)
	out.Reason += "; several resources match equally, so none is chosen"
	return out
}

func lessRoute(a, b domain.ResourceRef) bool {
	if a.Namespace != b.Namespace {
		return a.Namespace < b.Namespace
	}
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return a.Name < b.Name
}

func sortRefs(rs []domain.ResourceRef) {
	sort.Slice(rs, func(i, j int) bool { return lessRoute(rs[i], rs[j]) })
}

// capRefs keeps MaxCandidates refs, sanitized.
func capRefs(rs []domain.ResourceRef) []domain.ResourceRef {
	if len(rs) > MaxCandidates {
		rs = rs[:MaxCandidates]
	}
	out := make([]domain.ResourceRef, len(rs))
	for i, r := range rs {
		out[i] = domain.ResourceRef{Kind: evidence.Safe(r.Kind), Namespace: evidence.Safe(r.Namespace), Name: evidence.Safe(r.Name)}
	}
	return out
}
