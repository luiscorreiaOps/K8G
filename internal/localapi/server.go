// Package localapi exposes authenticated read-only diagnostics on loopback only.
// Approval keys and executor credentials are deliberately outside this service.
package localapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/elasticsearch"
	"github.com/luiscorreiaOps/K8G/internal/observability/jaeger"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/reviewbudget"
	"github.com/luiscorreiaOps/K8G/internal/tracegraph"
	"golang.org/x/time/rate"
)

type Token struct {
	Token string `json:"token"`
}

func GenerateToken(path string) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = json.NewEncoder(f).Encode(Token{hex.EncodeToString(raw)})
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	return closed
}

// GenerateTokenRaw creates the same token file as GenerateToken and also
// writes the bare hex token (no newline) to "<path>.raw", so a Secret built
// from both can feed integrations that cannot parse JSON, such as a
// ServiceMonitor bearerTokenSecret. K8G itself reads only the JSON file.
func GenerateTokenRaw(path string) error {
	if err := GenerateToken(path); err != nil {
		return err
	}
	token, err := LoadToken(path)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path+".raw", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.WriteString(f, token)
	if err == nil {
		err = f.Sync()
	}
	closed := f.Close()
	if err != nil {
		return err
	}
	return closed
}

// LoadToken reads a token file written by one of the k8g *-token commands.
// Errors name the file, never its content.
func LoadToken(path string) (string, error) {
	token, err := loadToken(path)
	if err != nil {
		return "", fmt.Errorf("token file %s: %w", path, err)
	}
	return token, nil
}

func loadToken(path string) (string, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	defer root.Close()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Mode().Perm()&0137 != 0 {
		return "", errors.New("must be a regular file, owner-private (chmod 600) or read-only to its trusted group")
	}
	if err := ownedByUserOrRoot(opened); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(f, 1025))
	if err != nil || len(raw) > 1024 {
		return "", errors.New("invalid token file")
	}
	var token Token
	if err := decode(raw, &token); err != nil {
		// Never echo the content: it may be a token in the wrong format.
		return "", errors.New("not a K8G token file; create one with the matching k8g *-token command, for example `k8g metrics-token --file`")
	}
	decoded, err := hex.DecodeString(token.Token)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("the token must contain 32 random bytes")
	}
	return token.Token, nil
}

func Health(ctx context.Context, address, token string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("health target must be literal loopback")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address+"/healthz", nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("the server answered HTTP %d", response.StatusCode)
	}
	return nil
}

type Options struct {
	// Logger reports limits that refused work and timeouts that cut it
	// short (rate limited); nil discards them.
	Logger *logx.Logger

	Token   string
	Timeout time.Duration
	Version string
	Collect func(context.Context) (domain.Bundle, error)
	// TokenReviewer, if set, checks bearer tokens that do not match Token
	// (typically internal/k8sauth.Verifier.Verify, which also authorizes the
	// identity for this process's read scope). The returned username is
	// unused here.
	TokenReviewer func(ctx context.Context, token string) (string, error)
	// Advisor, if set, is consulted by POST /v1/investigate as with
	// `k8g investigate --llm choice`, with the deterministic fallback on
	// error. Advisor and the clients below are startup configuration, never
	// caller-supplied, so API callers cannot direct outbound requests (SSRF).
	Advisor planner.Advisor
	// Each non-nil client enables its probe in POST /v1/investigate's
	// {"adaptive":true} mode (see planner.RunAdaptiveWithProbes).
	LokiClient          *loki.Client
	PrometheusClient    *prometheus.Client
	TempoClient         *tempo.Client
	ElasticsearchClient *elasticsearch.Client
	JaegerClient        *jaeger.Client
	// LogLimit, TraceLimit, ElasticsearchLimit and JaegerLimit bound the
	// Loki, Tempo, Elasticsearch and Jaeger probes; zero uses each default.
	LogLimit, TraceLimit, ElasticsearchLimit, JaegerLimit int
	// TraceGraphLimit bounds tracegraph.FetchAndCorrelate's extra trace
	// fetches; 0 uses tracegraph.DefaultMaxTracesPerInvestigation.
	TraceGraphLimit int
	// IncidentStore, if set, adds PriorKnowledge and ConcurrentIncidents to
	// adaptive investigations. It stays open for the process lifetime.
	IncidentStore                                 *incidentstore.Store
	MaxPriorIncidentAge, ConcurrentIncidentWindow time.Duration
}
type Handler struct {
	reviews reviewbudget.Budget
	options Options
	slots   chan struct{}
	limit   *rate.Limiter
}

func New(o Options) (*Handler, error) {
	raw, err := hex.DecodeString(o.Token)
	if err != nil || len(raw) != 32 || o.Timeout < time.Second || o.Timeout > 10*time.Minute || o.Collect == nil {
		return nil, errors.New("invalid local API configuration")
	}
	return &Handler{options: o, slots: make(chan struct{}, 2), limit: rate.NewLimiter(rate.Every(time.Second), 2)}, nil
}
func (h *Handler) authenticate(r *http.Request) bool {
	expected := "Bearer " + h.options.Token
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) == 1 {
		return true
	}
	if h.options.TokenReviewer == nil {
		return false
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_, err := h.reviews.Review(ctx, h.options.TokenReviewer, header[len(prefix):])
	return err == nil
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.authenticate(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		respond(w, 401, map[string]string{"error": "authentication required"})
		return
	}
	if r.Header.Get("Origin") != "" {
		respond(w, 403, map[string]string{"error": "browser cross-origin requests are not supported"})
		return
	}
	if len(r.URL.RawQuery) != 0 {
		respond(w, 400, map[string]string{"error": "query parameters are not supported"})
		return
	}
	method := map[string]string{"/healthz": "GET", "/v1/capabilities": "GET", "/v1/scan": "GET", "/v1/incidents": "GET", "/v1/investigate": "POST", "/v1/plan": "POST"}[r.URL.Path]
	if method == "" {
		respond(w, 404, map[string]string{"error": "route not found"})
		return
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		respond(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	if r.URL.Path == "/healthz" {
		respond(w, 200, map[string]string{"status": "ready", "version": h.options.Version})
		return
	}
	if r.URL.Path == "/v1/capabilities" {
		model := "off"
		if h.options.Advisor != nil {
			model = "choice"
		}
		var externalProbes []string
		if h.options.LokiClient != nil {
			externalProbes = append(externalProbes, "logs")
		}
		if h.options.PrometheusClient != nil {
			externalProbes = append(externalProbes, "metrics")
		}
		if h.options.TempoClient != nil {
			externalProbes = append(externalProbes, "traces")
		}
		if h.options.ElasticsearchClient != nil {
			externalProbes = append(externalProbes, "logs-elasticsearch")
		}
		if h.options.JaegerClient != nil {
			externalProbes = append(externalProbes, "traces-jaeger")
		}
		respond(w, 200, map[string]any{"schemaVersion": domain.Version, "version": h.options.Version, "readOnly": true, "model": model, "execution": false, "scope": "configured-at-startup", "adaptive": true, "externalProbes": externalProbes, "incidentStore": h.options.IncidentStore != nil, "routes": []string{"GET /v1/scan", "GET /v1/incidents", "POST /v1/investigate", "POST /v1/plan"}})
		return
	}
	if !h.limit.Allow() {
		h.options.Logger.WarnEvery("rate", "request rate limit reached; requests are refused with 429")
		w.Header().Set("Retry-After", "1")
		respond(w, 429, map[string]string{"error": "diagnostic request rate exhausted"})
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		h.options.Logger.WarnEvery("concurrency", "all concurrent request slots are busy; requests are refused with 429")
		respond(w, 429, map[string]string{"error": "diagnostic concurrency budget exhausted"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.options.Timeout)
	defer cancel()
	defer func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			h.options.Logger.WarnEvery("timeout", "%s %s hit the %s request timeout; results may be partial (raise --timeout)", r.Method, r.URL.Path, h.options.Timeout)
		}
	}()
	var target string
	maxSteps := 1
	var adaptive bool
	var replicas int64
	if method == "POST" {
		if r.Header.Get("Content-Type") != "application/json" {
			respond(w, 415, map[string]string{"error": "application/json required"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		if err != nil || len(raw) > 4096 {
			respond(w, 413, map[string]string{"error": "request exceeds 4 KiB or cannot be read"})
			return
		}
		if r.URL.Path == "/v1/investigate" {
			request := struct {
				Target   string `json:"target"`
				MaxSteps int    `json:"maxSteps"`
				Adaptive bool   `json:"adaptive"`
			}{MaxSteps: 1}
			if decode(raw, &request) != nil {
				respond(w, 400, map[string]string{"error": "invalid investigation request"})
				return
			}
			// Mirrors planner.maxBoundedSteps/maxAdaptiveSteps: adaptive mode
			// adds one probe (Topology).
			maxStepsLimit := 2
			if request.Adaptive {
				maxStepsLimit = 3
			}
			if request.MaxSteps < 1 || request.MaxSteps > maxStepsLimit {
				respond(w, 400, map[string]string{"error": "invalid investigation request"})
				return
			}
			target, maxSteps, adaptive = request.Target, request.MaxSteps, request.Adaptive
		} else {
			var request struct {
				Target   string `json:"target"`
				Replicas int64  `json:"replicas"`
			}
			if decode(raw, &request) != nil || request.Replicas < 2 || request.Replicas > 10 {
				respond(w, 400, map[string]string{"error": "invalid plan request"})
				return
			}
			target, replicas = request.Target, request.Replicas
		}
		targetNamespace, targetKind, _, err := domain.ParseTarget(target)
		if err != nil {
			respond(w, 400, map[string]string{"error": err.Error()})
			return
		}
		if r.URL.Path == "/v1/plan" && targetNamespace != "" {
			respond(w, 400, map[string]string{"error": "plan target must be kind/name"})
			return
		}
		if r.URL.Path == "/v1/plan" && targetKind != "deployment" {
			respond(w, 400, map[string]string{"error": "only Deployment plans are supported"})
			return
		}
	}
	b, err := h.options.Collect(ctx)
	if err != nil {
		h.options.Logger.WarnEvery("collection", "a request could not collect from the cluster: %s", err)
		respond(w, 503, map[string]string{"error": "collection failed"})
		return
	}
	if ctx.Err() != nil {
		respond(w, 504, map[string]string{"error": "diagnostic deadline exceeded"})
		return
	}
	report := analyzers.Analyze(b)
	switch r.URL.Path {
	case "/v1/incidents":
		report.Incidents = incidents.Group(report)
	case "/v1/investigate":
		var targetRef domain.ResourceRef
		report, targetRef, err = scope(report, target)
		if err != nil {
			respond(w, 422, map[string]string{"error": err.Error()})
			return
		}
		var investigation planner.Result
		switch {
		case adaptive && (h.options.LokiClient != nil || h.options.PrometheusClient != nil || h.options.TempoClient != nil || h.options.ElasticsearchClient != nil || h.options.JaegerClient != nil):
			var probes []planner.NamedProbe
			if h.options.LokiClient != nil {
				query := loki.TargetQuery(ctx, h.options.LokiClient, targetRef.Kind, targetRef.Namespace, targetRef.Name)
				probes = append(probes, planner.NamedProbe{Name: "logs", Probe: loki.Probe{Client: h.options.LokiClient}, Query: query, Limit: h.options.LogLimit})
			}
			if h.options.PrometheusClient != nil {
				query := prometheus.TargetQuery(targetRef.Kind, targetRef.Namespace, targetRef.Name)
				probes = append(probes, planner.NamedProbe{Name: "metrics", Probe: prometheus.Probe{Client: h.options.PrometheusClient}, Query: query})
			}
			if h.options.TempoClient != nil {
				query := tempo.TargetQuery(targetRef.Kind, targetRef.Name)
				probes = append(probes, planner.NamedProbe{Name: "traces", Probe: tempo.Probe{Client: h.options.TempoClient}, Query: query, Limit: h.options.TraceLimit})
			}
			if h.options.ElasticsearchClient != nil {
				probes = append(probes, planner.NamedProbe{Name: "logs-elasticsearch", Probe: elasticsearch.Probe{Client: h.options.ElasticsearchClient}, Query: targetRef.Name, Limit: h.options.ElasticsearchLimit})
			}
			if h.options.JaegerClient != nil {
				// Jaeger search requires a service name, so the resource name
				// is used for it; Tags also filters on the target's OTel
				// resource attribute (see jaeger.TargetTags).
				probes = append(probes, planner.NamedProbe{Name: "traces-jaeger", Probe: jaeger.Probe{Client: h.options.JaegerClient, Tags: jaeger.TargetTags(targetRef.Kind, targetRef.Name)}, Query: targetRef.Name, Limit: h.options.JaegerLimit})
			}
			investigation, err = planner.RunAdaptiveWithProbes(ctx, b, report, h.options.Advisor, maxSteps, probes, nil)
			if err == nil && (h.options.TempoClient != nil || h.options.JaegerClient != nil) {
				candidates := make([]domain.ResourceRef, len(b.Evidence))
				for i, ev := range b.Evidence {
					candidates[i] = ev.Observation.Ref
				}
				investigation.TraceCorrelatedEdges = tracegraph.FetchAndCorrelate(ctx, investigation.ExternalProbes, h.options.TempoClient, h.options.JaegerClient, candidates, h.options.TraceGraphLimit)
			}
		case adaptive:
			investigation, err = planner.RunAdaptive(ctx, b, report, h.options.Advisor, maxSteps)
		default:
			investigation, err = planner.RunBounded(ctx, b, report, h.options.Advisor, maxSteps)
		}
		if err != nil {
			respond(w, 422, map[string]string{"error": "investigation rejected"})
			return
		}
		report.Investigation = &investigation
		if adaptive && h.options.IncidentStore != nil {
			// report.Findings is already scoped to the target, so Group
			// yields at most one Incident.
			if groups := incidents.Group(report); len(groups) > 0 {
				now := time.Now().UTC()
				pk, err := h.options.IncidentStore.PriorKnowledge(ctx, groups[0].ID, now, h.options.MaxPriorIncidentAge)
				if err != nil {
					respond(w, 500, map[string]string{"error": "cannot look up prior incident knowledge"})
					return
				}
				report.Investigation.PriorKnowledge = pk
				windowStart := now.Add(-h.options.ConcurrentIncidentWindow)
				if pk != nil && pk.FirstSeen.Before(windowStart) {
					windowStart = pk.FirstSeen
				}
				related, err := h.options.IncidentStore.CorrelateIncidents(ctx, b.Cluster, b.Namespace, groups[0].Resource, groups[0].ID, [2]time.Time{windowStart, now}, 20)
				if err != nil {
					respond(w, 500, map[string]string{"error": "cannot look up concurrent incidents"})
					return
				}
				report.Investigation.ConcurrentIncidents = append(report.Investigation.ConcurrentIncidents, related...)
			}
		}
	case "/v1/plan":
		plan, err := actionplan.Build(b, "Deployment", strings.Split(target, "/")[1], replicas, time.Now().UTC())
		if err != nil {
			respond(w, 422, map[string]string{"error": "plan rejected by freshness, scope or draft policy"})
			return
		}
		respond(w, 200, plan)
		return
	}
	respond(w, 200, report)
}
func decode(raw []byte, out any) error {
	if err := evidence.RejectDuplicates(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing JSON")
	}
	return nil
}
func respond(w http.ResponseWriter, status int, value any) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 16<<20 {
		status = 500
		raw = []byte(`{"error":"response serialization budget exceeded"}`)
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(evidence.EscapeJSON(raw), '\n'))
}
func scope(r domain.Report, target string) (domain.Report, domain.ResourceRef, error) {
	namespace, kind, name, err := domain.ParseTarget(target)
	if err != nil {
		return r, domain.ResourceRef{}, err
	}
	id, ref := "", domain.ResourceRef{}
	for _, n := range r.Topology.Nodes {
		if n.Observed && strings.EqualFold(n.Resource.Kind, kind) && n.Resource.Name == name && (namespace == "" || n.Resource.Namespace == namespace) {
			if id != "" {
				return r, ref, errors.New("ambiguous target; name it as namespace/kind/name")
			}
			id, ref = n.ID, n.Resource
		}
	}
	if id == "" {
		return r, ref, errors.New("target not observed in available evidence")
	}
	related := graph.Related(r.Topology, id)
	findings := []domain.Finding{}
	for _, f := range r.Findings {
		if related[f.Resource.Key()] {
			findings = append(findings, f)
		}
	}
	r.Findings = findings
	return r, ref, nil
}

func Serve(ctx context.Context, address string, h *Handler, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("listen address must include a literal loopback IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("local API may bind only to a literal loopback IP")
	}
	listener, err := httpserve.Listen(address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: logx.AccessLog(h.options.Logger, h), ErrorLog: logx.ServerErrorLog(h.options.Logger), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: h.options.Timeout + 2*time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192, BaseContext: func(net.Listener) context.Context { return ctx }}
	if ready != nil {
		ready(listener.Addr().String())
	}
	return httpserve.Run(ctx, server, 5*time.Second, func() error { return server.Serve(listener) })
}
