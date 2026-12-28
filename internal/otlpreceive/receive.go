// Package otlpreceive receives OTLP/HTTP log exports from an OpenTelemetry
// Collector and uses them as a trigger for K8G's own read-only
// collect-analyze-group pipeline, persisting the result to an
// incidentstore.Store, exactly as internal/alertwebhook does for
// Alertmanager.
//
// What it deliberately does not do: it never turns a record's text into a
// finding, never stores or logs a record body, and never raises a severity
// from what a sender claims. An exported log is an untrusted external
// signal; all it may do is make K8G look at the cluster now. Every finding
// still comes from K8G's own collection.
//
// Two signals are accepted, each with its own trigger: a log record at
// SeverityFloor or above, and a span whose status is ERROR. Both are read
// the same way -- the record or span itself is never inspected beyond that
// one field, and the resource attributes only far enough to name a
// namespace and one object for dedup.
//
// Metrics are refused. A metric point is not an event: deciding that one
// means a failure is a threshold, and a threshold belongs to the rules that
// can be reviewed and replayed ('k8g scan --local-rules', 'k8g slo'), not
// to an endpoint that would silently define it. Claiming to receive metrics
// while ignoring them would be worse than refusing the path.
package otlpreceive

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/analyzers"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/httpserve"
	"github.com/luiscorreiaOps/K8G/internal/incidents"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	collectorlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// Path is the OTLP/HTTP logs endpoint every collector expects, and
// TracesPath the traces one.
const (
	Path       = "/v1/logs"
	TracesPath = "/v1/traces"
)

// maxBodyBytes caps the request body regardless of Content-Length. The
// OTLP specification has no size limit, so this is K8G's: a collector
// batching more than this must lower its batch size.
const maxBodyBytes = 4 << 20

// dedupWindow suppresses repeat triggers for the same resource. A collector
// exports on its own schedule and a crash-looping Pod produces a steady
// stream; one collection per window per resource is enough.
const dedupWindow = 2 * time.Minute

// maxInFlightCollections keeps a burst of exports from starting parallel
// collections; extra requests are coalesced into the running one.
const maxInFlightCollections = 1

// dedupBound caps the dedup table. Entries older than dedupWindow are swept
// on each request; once full, a resource that is not already in the table
// triggers a collection without being recorded, so the table cannot grow
// with the number of distinct resource names a sender invents.
const dedupBound = 10000

// SeverityFloor is the lowest severity number that may trigger a
// collection. 13 is WARN in the OTLP severity range (1-24); anything below
// is ordinary application logging.
const SeverityFloor = 13

// namespaceAttribute is the resource attribute that scopes a record to a
// Kubernetes namespace, as the OTel semantic conventions define it.
const namespaceAttribute = "k8s.namespace.name"

// maxNameLen is the longest Kubernetes object name (a DNS subdomain). A
// longer attribute value cannot name a real object, so it is ignored rather
// than kept as a dedup key: a sender must not be able to park megabytes per
// entry in the dedup table.
const maxNameLen = 253

// maxConcurrentDecodes bounds how many exports are decoded at once, so
// parallel requests cannot multiply the memory one decode may use. Decoding
// takes milliseconds and an export is only a trigger, so one at a time is
// enough; a request that finds no free slot within decodeWait gets 429,
// which OTLP exporters retry.
const maxConcurrentDecodes = 1

const decodeWait = 5 * time.Second

type Options struct {
	// Logger reports limits that refused work; nil discards them.
	Logger *logx.Logger

	// Token is the bearer token a collector must present, as written by
	// "k8g otlp-receive-token" (64 hex characters).
	Token string
	// Namespace scopes what may trigger a collection: a record for another
	// namespace is counted and ignored.
	Namespace string
	// Timeout bounds one collection.
	Timeout time.Duration
	Collect func(context.Context) (domain.Bundle, error)
	Store   *incidentstore.Store
	// Notify, if set, is called after each background collection with how
	// many records were accepted and the collection or persistence error.
	Notify func(acceptedCount int, err error)
	// TokenReviewer, if set, accepts Kubernetes bearer tokens in addition
	// to Token (typically internal/k8sauth.Verifier.Verify).
	TokenReviewer func(ctx context.Context, token string) (string, error)
}

type Handler struct {
	options  Options
	mu       sync.Mutex
	lastSeen map[string]time.Time
	inFlight chan struct{}
	decoding chan struct{}
	// background tracks collections started after a response, so Serve
	// can wait for them before the caller closes the store.
	background sync.WaitGroup
}

func New(o Options) (*Handler, error) {
	if len(o.Token) != 64 || o.Namespace == "" || o.Timeout < time.Second || o.Timeout > 10*time.Minute || o.Collect == nil || o.Store == nil {
		return nil, errors.New("invalid otlp-receive server configuration")
	}
	return &Handler{options: o, lastSeen: map[string]time.Time{}, inFlight: make(chan struct{}, maxInFlightCollections), decoding: make(chan struct{}, maxConcurrentDecodes)}, nil
}

func (h *Handler) authenticate(r *http.Request) bool {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if subtle.ConstantTimeCompare([]byte(header), []byte(prefix+h.options.Token)) == 1 {
		return true
	}
	if h.options.TokenReviewer == nil || len(header) <= len(prefix) || !strings.HasPrefix(header, prefix) {
		return false
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	_, err := h.options.TokenReviewer(ctx, header[len(prefix):])
	return err == nil
}

// sweep drops dedup entries older than dedupWindow. It runs once per
// request, not once per resource: a request naming many resources must not
// walk the whole table for each of them.
func (h *Handler) sweep(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for k, seen := range h.lastSeen {
		if now.Sub(seen) > dedupWindow {
			delete(h.lastSeen, k)
		}
	}
}

// shouldTrigger reports false for a resource seen within dedupWindow.
func (h *Handler) shouldTrigger(resource string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if seen, ok := h.lastSeen[resource]; ok && now.Sub(seen) <= dedupWindow {
		return false
	}
	if len(h.lastSeen) >= dedupBound {
		// Full: trigger, but do not record. Dedup degrades, memory does not.
		return true
	}
	h.lastSeen[resource] = now
	return true
}

// decode parses an OTLP/HTTP logs request. The content type decides the
// encoding: protobuf is the default an OTel Collector sends, JSON is the
// documented alternative.
func decode(contentType string, body []byte) (*collectorlogs.ExportLogsServiceRequest, error) {
	req := &collectorlogs.ExportLogsServiceRequest{}
	media := contentType
	if i := strings.IndexByte(media, ';'); i >= 0 {
		media = media[:i]
	}
	switch strings.TrimSpace(strings.ToLower(media)) {
	case "application/json":
		if err := checkJSONBudget(body); err != nil {
			return nil, err
		}
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(body, req); err != nil {
			return nil, err
		}
	case "", "application/x-protobuf", "application/protobuf":
		if err := checkProtobufBudget(body); err != nil {
			return nil, err
		}
		if err := proto.Unmarshal(body, req); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unsupported content type")
	}
	return req, nil
}

// gunzip decompresses a gzip body, refusing anything that would exceed the
// same budget the compressed body had.
func gunzip(body []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	out, err := io.ReadAll(io.LimitReader(reader, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(out) > maxBodyBytes {
		return nil, errors.New("decompressed body exceeded size budget")
	}
	return out, nil
}

// resourceKey is the identity a record's resource attributes name, used for
// dedup only. It is built from namespace and the first of pod, deployment
// or node present; attribute values beyond those are never read.
func resourceKey(attributes []*commonpb.KeyValue) (namespace, key string) {
	if len(attributes) == 0 {
		return "", ""
	}
	parts := map[string]string{}
	for _, kv := range attributes {
		switch kv.GetKey() {
		case namespaceAttribute, "k8s.pod.name", "k8s.deployment.name", "k8s.node.name":
			if v := kv.GetValue().GetStringValue(); len(v) <= maxNameLen {
				parts[kv.GetKey()] = v
			}
		}
	}
	namespace = parts[namespaceAttribute]
	for _, k := range []string{"k8s.pod.name", "k8s.deployment.name", "k8s.node.name"} {
		if v := parts[k]; v != "" {
			return namespace, namespace + "/" + k + "/" + v
		}
	}
	return namespace, namespace + "/namespace"
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.authenticate(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != Path && r.URL.Path != TracesPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// The body is read before the decode slot is taken: a sender that
	// sends it slowly then holds only its own connection, never the slot
	// every other export -- and the chart's health probe -- needs. Reading
	// is bounded by maxBodyBytes and the server's read timeout.
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		http.Error(w, "cannot read request body", http.StatusBadRequest)
		return
	}
	if len(body) > maxBodyBytes {
		http.Error(w, "request body exceeded size budget", http.StatusRequestEntityTooLarge)
		return
	}
	wait := time.NewTimer(decodeWait)
	select {
	case h.decoding <- struct{}{}:
		wait.Stop()
	case <-wait.C:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many exports at once", http.StatusTooManyRequests)
		return
	case <-r.Context().Done():
		wait.Stop()
		return
	}
	defer func() { <-h.decoding }()
	// The OTLP/HTTP exporter compresses with gzip by default, so this is
	// the normal path, not an edge case. The decompressed body gets the
	// same budget as the compressed one, which also bounds a zip bomb.
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		body, err = gunzip(body)
		if err != nil {
			http.Error(w, "cannot decompress request body", http.StatusBadRequest)
			return
		}
	}
	if r.URL.Path == TracesPath {
		h.serveTraces(w, r.Header.Get("Content-Type"), body)
		return
	}
	req, err := decode(r.Header.Get("Content-Type"), body)
	if errors.Is(err, errTooManyElements) {
		http.Error(w, errTooManyElements.Error(), http.StatusRequestEntityTooLarge)
		return
	}
	if err != nil {
		http.Error(w, "invalid OTLP logs export", http.StatusBadRequest)
		return
	}
	var signals []signal
	for _, rs := range req.GetResourceLogs() {
		namespace, key := resourceKey(rs.GetResource().GetAttributes())
		severe := false
		for _, ss := range rs.GetScopeLogs() {
			for _, record := range ss.GetLogRecords() {
				if int(record.GetSeverityNumber()) >= SeverityFloor {
					severe = true
				}
			}
		}
		signals = append(signals, signal{namespace: namespace, key: key, severe: severe})
	}
	h.triage(signals, fmt.Sprintf("below severity %d", SeverityFloor))
	// An empty ExportLogsServiceResponse is OTLP's full success: a
	// collector must not retry a batch K8G deliberately filtered.
	raw, err := proto.Marshal(&collectorlogs.ExportLogsServiceResponse{})
	if err != nil {
		http.Error(w, "cannot encode response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// signal is one exported resource reduced to what decides a trigger: the
// namespace it names, its dedup key, and whether anything it carried passed
// this signal's floor.
type signal struct {
	namespace string
	key       string
	severe    bool
}

// triage counts the signals, starts at most one background collection, and
// reports how many were accepted. belowFloorReason names this signal's
// floor for the log line, since a log record and a span do not share one.
func (h *Handler) triage(signals []signal, belowFloorReason string) int {
	accepted, otherNamespace, belowFloor := 0, 0, 0
	trigger := false
	now := time.Now()
	h.sweep(now)
	for _, s := range signals {
		if !s.severe {
			belowFloor++
			continue
		}
		// The server is scoped to one namespace; a record for another is
		// not evidence about it.
		if s.namespace != h.options.Namespace {
			otherNamespace++
			continue
		}
		accepted++
		if h.shouldTrigger(s.key, now) {
			trigger = true
		}
	}
	if (otherNamespace > 0 || belowFloor > 0) && h.options.Logger != nil {
		h.options.Logger.WarnEvery("otlp-receive-filtered",
			"%d exported resource(s) were for another namespace and %d were %s; they did not trigger a collection",
			otherNamespace, belowFloor, belowFloorReason)
	}
	if trigger {
		h.collectInBackground(accepted)
	}
	return accepted
}

// collectInBackground runs the same read-only pipeline as "k8g incidents"
// and persists the result, bounded by maxInFlightCollections.
func (h *Handler) collectInBackground(accepted int) {
	select {
	case h.inFlight <- struct{}{}:
	default:
		if h.options.Logger != nil {
			h.options.Logger.WarnEvery("otlp-receive-inflight",
				"a collection is already running; this export was coalesced into it")
		}
		return
	}
	h.background.Go(func() {
		defer func() { <-h.inFlight }()
		ctx, cancel := context.WithTimeout(context.Background(), h.options.Timeout)
		defer cancel()
		bundle, err := h.options.Collect(ctx)
		if err == nil {
			report := analyzers.Analyze(bundle)
			report.Incidents = incidents.Group(report)
			err = h.options.Store.Upsert(ctx, bundle.Cluster, bundle.Namespace, report.Incidents,
				time.Now().UTC(), domain.ResolvableCoverage(report.Coverage), "")
		}
		if h.options.Notify != nil {
			h.options.Notify(accepted, err)
		}
	})
}

// Serve runs the receiver on address until ctx is done. It binds only to a
// literal loopback IP unless allowNonLoopback is set, which an in-cluster
// collector usually needs; then only the token protects it.
func Serve(ctx context.Context, address string, h *Handler, allowNonLoopback bool, ready func(string)) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errors.New("listen address must include a literal IP and port")
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("listen address must include a literal IP and port")
	}
	if !allowNonLoopback && !ip.IsLoopback() {
		return errors.New("otlp-receive server may bind only to a literal loopback IP unless --allow-nonloopback-bind is explicitly set")
	}
	listener, err := httpserve.Listen(address)
	if err != nil {
		return err
	}
	server := &http.Server{Handler: logx.AccessLog(h.options.Logger, h), ErrorLog: logx.ServerErrorLog(h.options.Logger),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdown) // Serve reports the outcome
		case <-done:
		}
	}()
	if ready != nil {
		ready(listener.Addr().String())
	}
	err = server.Serve(listener)
	if !httpserve.WaitBackground(&h.background, backgroundGrace) && h.options.Logger != nil {
		h.options.Logger.Warnf("a collection was still running at shutdown; what it found was not stored")
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// backgroundGrace is how long a shutdown waits for a running collection
// before the caller closes the store.
const backgroundGrace = 10 * time.Second

// Health checks that a running otlp-receive-serve answers: it exports an
// empty batch with the token, which the server authenticates, decodes and
// accepts without triggering anything, because there are no records in it.
// That is exactly what a readiness probe needs to know and nothing more.
//
// The address must be loopback, so this runs on the same host or in the
// same Pod: the listener is loopback by default and a probe that had to
// reach the Pod IP could not see it.
func Health(ctx context.Context, address, token string) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("health target must be literal loopback")
	}
	if len(token) != 64 {
		return errors.New("health check needs the server's token")
	}
	body, err := proto.Marshal(&collectorlogs.ExportLogsServiceRequest{})
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+address+Path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-protobuf")
	request.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect denied") }}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered HTTP %d", response.StatusCode)
	}
	return nil
}
