package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/knowledge"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"github.com/luiscorreiaOps/K8G/internal/runbook"
	"github.com/luiscorreiaOps/K8G/internal/runbookdocs"
)

// Bounds of the search_runbooks and describe_rule tools. Results stay
// small enough for a small model's context: at most MaxRunbookResults
// passages of at most MaxPassageRunes runes, plus a few incident records.
const (
	MaxRunbookQueryBytes = 512
	MaxRunbookResults    = 10
	DefaultRunbookK      = 5
	MaxPassageRunes      = 300
	maxRuleBytes         = 96
)

// ErrRunbooksNotIndexed is returned by a RunbookSearcher when the
// configured collection has no indexed chunks in the incidents database.
var ErrRunbooksNotIndexed = errors.New("runbook collection is not indexed")

// RunbookTarget is a resource whose entity-linked runbooks are boosted.
// Kind is the canonical entity-link spelling, e.g. Deployment.
type RunbookTarget struct {
	Kind, Namespace, Name string
}

// IncidentScope is the cluster and namespace whose past incidents may be
// returned. The tool derives it from this server's own collection scope,
// never from the caller.
type IncidentScope struct {
	Cluster, Namespace string
}

// RunbookSearchRequest is one validated search_runbooks call.
type RunbookSearchRequest struct {
	Query  string
	K      int
	Target *RunbookTarget
	// IncidentScope is nil when similar incidents are not searched.
	IncidentScope *IncidentScope
}

// RunbookPassage is one retrieved runbook chunk.
type RunbookPassage struct {
	Path    string `json:"path"`
	Heading string `json:"heading,omitempty"`
	Snippet string `json:"snippet"`
	// Score is the Reciprocal Rank Fusion score; Signals names the ranked
	// lists the passage appeared in (bm25, vector, entity).
	Score   float64  `json:"score"`
	Signals []string `json:"signals"`
}

// SimilarIncident is an identifier-only record of a past incident.
type SimilarIncident struct {
	Resource     string   `json:"resource"`
	Severity     string   `json:"severity,omitempty"`
	Lifecycle    string   `json:"lifecycle,omitempty"`
	Occurrences  int      `json:"occurrences,omitempty"`
	Rules        []string `json:"rules,omitempty"`
	Remediations []string `json:"remediations,omitempty"`
	LastSeen     string   `json:"lastSeen,omitempty"`
}

// RunbookSearchResult is the search_runbooks response. Mode is "hybrid"
// when embedding similarity took part and "lexical" (BM25 plus entity
// links) otherwise; Fallback says why vector search did not run.
type RunbookSearchResult struct {
	Mode             string            `json:"mode"`
	EmbeddingModel   string            `json:"embeddingModel,omitempty"`
	Fallback         string            `json:"fallback,omitempty"`
	Passages         []RunbookPassage  `json:"passages"`
	SimilarIncidents []SimilarIncident `json:"similarIncidents,omitempty"`
	Note             string            `json:"note,omitempty"`
}

// RunbookSearcher serves search_runbooks. internal/cli builds it from
// startup flags (--runbooks-path, --incidents-db and the embedding
// options with their egress guard); a call cannot choose the collection,
// the database or the endpoint.
type RunbookSearcher func(ctx context.Context, req RunbookSearchRequest) (RunbookSearchResult, error)

var searchRunbooksSchema = map[string]any{
	"type": "object", "additionalProperties": false, "required": []string{"query"},
	"properties": map[string]any{
		"query":  map[string]any{"type": "string", "minLength": 1, "maxLength": MaxRunbookQueryBytes, "description": "Free-text question or symptom, e.g. \"container OOMKilled after deploy\"; any language the runbooks use."},
		"k":      map[string]any{"type": "integer", "minimum": 1, "maximum": MaxRunbookResults, "description": "Passages to return (default 5)."},
		"target": map[string]any{"type": "string", "maxLength": 300, "description": "Optional Kind/namespace/name (or Kind/name), e.g. Deployment/payments/api: boosts runbooks that name this resource and, with --incidents-db, adds similar past incidents from this server's scope."},
	},
}

var describeRuleSchema = map[string]any{
	"type": "object", "additionalProperties": false, "required": []string{"rule"},
	"properties": map[string]any{
		"rule": map[string]any{"type": "string", "minLength": 2, "maxLength": maxRuleBytes, "description": "Finding analyzer ID as reported in a finding's analyzer field, e.g. pod.crash-loop."},
	},
}

var (
	dnsSegment  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	ruleIDShape = regexp.MustCompile(`^[a-z0-9][a-z0-9.:_-]{0,94}[a-z0-9]$`)
)

func parseRunbookTarget(s string) (*RunbookTarget, error) {
	parts := strings.Split(s, "/")
	if len(s) > 300 || len(parts) < 2 || len(parts) > 3 {
		return nil, errors.New("target must be Kind/namespace/name or Kind/name")
	}
	kind, ok := runbookdocs.CanonicalKind(parts[0])
	if !ok {
		return nil, errors.New("target Kind is not one runbook entity links recognize (e.g. Deployment, Pod, Service, Node)")
	}
	t := &RunbookTarget{Kind: kind, Name: parts[len(parts)-1]}
	if len(parts) == 3 {
		t.Namespace = parts[1]
		if !dnsSegment.MatchString(t.Namespace) {
			return nil, errors.New("target namespace must be a DNS-1123 name")
		}
	}
	if !dnsSegment.MatchString(t.Name) {
		return nil, errors.New("target name must be a DNS-1123 name")
	}
	return t, nil
}

// validQuery accepts printable text only, so a query cannot smuggle
// control or format characters into logs or an embedding request.
func validQuery(q string) bool {
	if len(q) > MaxRunbookQueryBytes || !utf8.ValidString(q) || strings.TrimSpace(q) == "" {
		return false
	}
	for _, r := range q {
		if r != ' ' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf)) {
			return false
		}
	}
	return true
}

func searchRunbooks(ctx context.Context, o Options, arguments json.RawMessage) CallResult {
	request := struct {
		Query  string `json:"query"`
		K      int    `json:"k"`
		Target string `json:"target"`
	}{K: DefaultRunbookK}
	if decode(arguments, &request) != nil {
		return errResult("invalid runbook search request: arguments must be an object with query (string), optional k (integer) and optional target (string)")
	}
	if request.K < 1 || request.K > MaxRunbookResults {
		return errResult(fmt.Sprintf("k must be between 1 and %d", MaxRunbookResults))
	}
	if !validQuery(request.Query) {
		return errResult(fmt.Sprintf("query must be 1-%d bytes of printable text", MaxRunbookQueryBytes))
	}
	req := RunbookSearchRequest{Query: strings.TrimSpace(request.Query), K: request.K}
	if request.Target != "" {
		target, err := parseRunbookTarget(request.Target)
		if err != nil {
			return errResult(err.Error())
		}
		req.Target = target
	}
	if o.RunbookSearch == nil {
		return errResult("search_runbooks requires this server to be started with --runbooks-path and --incidents-db")
	}
	log := logx.From(ctx).Named("mcp-tools")
	note := ""
	switch {
	case o.IncidentStore == nil:
	case req.Target == nil:
		note = "pass target to also search similar past incidents"
	default:
		req.IncidentScope, note = incidentScope(ctx, o, req.Target, log)
	}
	result, err := o.RunbookSearch(ctx, req)
	if errors.Is(err, ErrRunbooksNotIndexed) {
		return errResult("the configured runbook collection is not indexed; run 'k8g docs index' with the server's --runbooks-path and --incidents-db")
	}
	if err != nil {
		log.WarnEvery("search-runbooks", "search_runbooks failed: %s", err)
		return errResult("cannot search runbooks")
	}
	if result.Note == "" {
		result.Note = note
	}
	log.Debugf("search_runbooks: mode %s, %d passage(s), %d similar incident(s), query of %d bytes", result.Mode, len(result.Passages), len(result.SimilarIncidents), len(req.Query))
	return textResult(result)
}

// incidentScope resolves the cluster and namespace whose incident history
// may be searched: this server's own collection scope. A target in another
// namespace of a namespace-scoped server gets no incident history.
func incidentScope(ctx context.Context, o Options, target *RunbookTarget, log *logx.Logger) (*IncidentScope, string) {
	b, err := o.Collect(ctx)
	if err != nil {
		log.WarnEvery("collection", "a tool call could not collect from the cluster: %s", err)
		return nil, "similar incidents unavailable: collection failed"
	}
	namespace := b.Namespace
	switch {
	case namespace == "" && target.Namespace == "":
		return nil, "similar incidents need a target namespace on a server that scans all namespaces"
	case namespace == "":
		namespace = target.Namespace
	case target.Namespace != "" && target.Namespace != namespace:
		return nil, "similar incidents are limited to this server's namespace"
	}
	return &IncidentScope{Cluster: b.Cluster, Namespace: namespace}, ""
}

// RuleDescription is the describe_rule response.
type RuleDescription struct {
	Rule string `json:"rule"`
	// Entry is the pack entry that matched: the rule itself or a family
	// such as "falco:*".
	Entry            string        `json:"entry"`
	Source           string        `json:"source"`
	Meaning          string        `json:"meaning"`
	Causes           []string      `json:"causes"`
	Evidence         string        `json:"evidence"`
	SafeChecks       []string      `json:"safeChecks"`
	PreferredQueries []string      `json:"preferredQueries,omitempty"`
	DoNot            []string      `json:"doNot"`
	Pack             PackRef       `json:"pack"`
	TypedRunbook     *TypedRunbook `json:"typedRunbook,omitempty"`
	HasTypedRunbook  bool          `json:"hasTypedRunbook"`
}

// PackRef identifies the knowledge pack a description came from.
type PackRef struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

// TypedRunbook is the built-in procedure the planner runs for a rule.
type TypedRunbook struct {
	ID      string   `json:"id"`
	Version string   `json:"version"`
	Steps   []string `json:"steps"`
}

// ruleGuardrails apply to every rule; the pack has no per-rule list.
var ruleGuardrails = []string{
	"Do not change the cluster from this note: K8G tools are read-only and a change needs a reviewed plan and a signed approval (k8g remediate).",
	"Do not treat the listed causes as confirmed; check them against evidence first.",
	"Do not delete or restart the resource to clear the finding: that destroys the evidence (termination state, events) the checks rely on.",
}

func describeRule(arguments json.RawMessage) CallResult {
	request := struct {
		Rule string `json:"rule"`
	}{}
	if decode(arguments, &request) != nil || len(request.Rule) > maxRuleBytes || !ruleIDShape.MatchString(request.Rule) {
		return errResult("invalid rule: use a finding analyzer ID such as pod.crash-loop")
	}
	pack, err := knowledge.Default()
	if err != nil {
		return errResult("knowledge pack unavailable")
	}
	entry, ok := pack.Lookup(request.Rule)
	if !ok {
		return errResult("unknown rule: the knowledge pack has no entry for it; use an analyzer ID from a finding, such as pod.crash-loop")
	}
	out := RuleDescription{
		Rule: request.Rule, Entry: entry.Rule, Source: entry.Source, Meaning: entry.Meaning,
		Causes: entry.Causes, Evidence: entry.Evidence, SafeChecks: entry.Checks, PreferredQueries: entry.Queries,
		DoNot: ruleGuardrails, Pack: PackRef{Version: pack.Version, SHA256: pack.SHA256()},
	}
	if p, ok := runbook.Lookup(request.Rule); ok {
		out.TypedRunbook = &TypedRunbook{ID: p.ID, Version: p.Version, Steps: p.Steps}
		out.HasTypedRunbook = true
	}
	return textResult(out)
}

// rankReport attaches learned-ranking scores and their top contributions
// to r's findings and incidents with the active model of o.IncidentStore.
// It only reads: no feature snapshot, label or model is written.
func rankReport(ctx context.Context, o Options, r *domain.Report) error {
	if o.IncidentStore == nil {
		return errors.New("ranking requires an incidents database")
	}
	scope := o.RankingScope
	if scope == "" {
		scope = ranking.ScopeWithinSeverity
	}
	service := ranking.NewService(o.IncidentStore)
	model, err := service.ActiveModel(ctx)
	if err != nil {
		return err
	}
	ranker := ranking.Ranker{Model: model, Scope: scope, Now: service.Now(), History: service.History}
	_, err = ranker.Apply(ctx, r, nil)
	return err
}
