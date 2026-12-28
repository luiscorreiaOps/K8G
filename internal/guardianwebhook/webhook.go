// Package guardianwebhook implements the enforcement half of the Runtime
// Guardian: a ValidatingAdmissionWebhook that denies requests matching a
// declarative Policy (policy.go) loaded from a file or a GuardianPolicy
// CRD (policy_crd.go). Without a configured source it enforces
// DefaultPolicy, which protects the k8g-action-lab Namespace and its
// scale-demo Deployment. If a configured policy later fails to load, the
// last good policy stays in force (see Handler.readPolicy). Requests not
// matched by Policy.Rules are allowed.
package guardianwebhook

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// DefaultMaxInFlight is Handler.MaxInFlight's default. A worst-case
// review (an UPDATE just under the 1 MiB body cap whose objects are also
// decoded for diff predicates) allocates about 9 MiB, so 4 in flight stay
// within the chart's default 64Mi limit next to the webhook's baseline.
// Typical reviews are a few KiB and are evaluated in well under a
// millisecond, so 4 slots still absorb large bursts.
const DefaultMaxInFlight = 4

// maxReviewBytes caps the AdmissionReview body read into memory.
const maxReviewBytes = 1 << 20

// reviewReadTimeout bounds how long one AdmissionReview body may take to
// arrive. The body is read before an in-flight slot is taken, so a client
// that trickles its body (slowloris) only ever holds its own connection,
// never a slot a real review needs. The API server sends a few KiB at
// once, far inside this. A variable so tests can shorten it.
var reviewReadTimeout = 2 * time.Second

// Bodies being read (or waiting for a slot) are charged, by bytes actually
// received, to one of two separate budgets, each with a total and a
// per-remote-IP cap; a request that would exceed either cap of its lane
// gets 429 at once.
//
// Real AdmissionReviews are a few KiB, so every body starts in the small
// lane, capped at smallReviewBytes per request. A body that declares or
// reaches more moves to the large lane. Clients stalling large bodies can
// therefore exhaust only the large lane, never the small one the API
// server's ordinary reviews use; exhausting the small lane takes many
// stalled connections from many source IPs, renewed every
// reviewReadTimeout. Variables so tests can shrink them.
const smallReviewBytes = 64 << 10

var (
	maxSmallBufferedBytes          int64 = 4 << 20
	maxSmallBufferedBytesPerSource int64 = 512 << 10
	maxBufferedBytes               int64 = 8 << 20
	maxBufferedBytesPerSource      int64 = 3 << 20
)

// byteBudget tracks bytes charged in one lane, in total and per source.
type byteBudget struct {
	used int64
	by   map[string]int64
}

// inFlightWait is how long a review waits for a free slot before 429. It
// stays under the API server's webhook timeout (3s in the chart), so the
// answer arrives before the API server gives up on the call. A variable so
// tests can shorten it.
var inFlightWait = time.Second

const protectedNamespace = "k8g-action-lab"
const protectedDeployment = "scale-demo"

const (
	ModeEnforce  = "enforce"
	ModeShadow   = "shadow"
	ModeDisabled = "disabled"
)

// readMode reads the mode file on every request, so the kill switch and
// shadow toggle take effect without a restart. An empty, missing,
// unreadable or unrecognized file means ModeEnforce, so a misconfigured
// deployment never goes inert.
func readMode(path string) string {
	if path == "" {
		return ModeEnforce
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return ModeEnforce
	}
	switch strings.TrimSpace(string(raw)) {
	case ModeShadow:
		return ModeShadow
	case ModeDisabled:
		return ModeDisabled
	default:
		return ModeEnforce
	}
}

type Handler struct {
	ModeFile string
	// PolicyFile holds the policy to enforce, reloaded as described in
	// readPolicy. Empty (with no CRD source) means DefaultPolicy.
	PolicyFile string
	// PolicyCRDClient, PolicyCRDNamespace and PolicyCRDName select a
	// GuardianPolicy object as the policy source instead of PolicyFile,
	// with the same reload and last-good fallback. The CLI rejects
	// configuring both.
	PolicyCRDClient    PolicyCRDReader
	PolicyCRDNamespace string
	PolicyCRDName      string
	// PolicyRefresh, when positive, reuses the last policy read for this
	// long instead of reading the file or GuardianPolicy on every request,
	// so admission and /status traffic does not turn into one API server
	// GET per request. Zero reads on every request.
	PolicyRefresh time.Duration
	Log           io.Writer
	// Logger reports policy loads that failed, policy changes and
	// AdmissionReviews refused because every in-flight slot was busy; nil
	// discards them.
	Logger *logx.Logger
	// MaxInFlight bounds how many AdmissionReviews are read, decoded and
	// evaluated at once, so a burst cannot exhaust the container's memory
	// (each one buffers up to maxReviewBytes plus its decoded form). A
	// request that finds every slot busy waits up to inFlightWait, then
	// gets 429 and the API server applies the webhook's failurePolicy.
	// Zero or negative means DefaultMaxInFlight. /livez, /readyz and
	// /status are not counted. The body is read before a slot is taken (see
	// reviewReadTimeout), so a slot only covers decoding and evaluation.
	MaxInFlight int
	// RequireClientCert answers 401 to any AdmissionReview whose TLS
	// connection did not present a client certificate verified against the
	// server's ClientCAs (the CLI's --client-ca), and lets such a verified
	// client read /status. Without it, anyone who can reach the port can
	// submit AdmissionReviews; they cannot change what the API server
	// admits, but they do reach the decision log, which therefore records
	// clientAuthenticated=false and the remote address on every line.
	RequireClientCert bool
	// StatusToken, when set, lets a request bearing "Authorization:
	// Bearer <StatusToken>" read /status. /status answers 403 unless the
	// caller presents this token or (with RequireClientCert) a verified
	// client certificate, because the mode and policy version tell an
	// attacker whether enforcement is on.
	StatusToken string

	budgetMu sync.Mutex
	small    byteBudget
	large    byteBudget

	slotsOnce      sync.Once
	slots          chan struct{}
	mu             sync.Mutex
	lastGoodPolicy *Policy
	lastGoodAt     time.Time
	policyFailing  bool
	lastAttempt    time.Time
}

// current returns what the last read produced: the last good policy, or
// DefaultPolicy when none has loaded yet.
func (h *Handler) current() Policy {
	if h.lastGoodPolicy != nil {
		return *h.lastGoodPolicy
	}
	return DefaultPolicy()
}

// Ready reports whether the configured policy source has loaded at least
// once. With no source configured, the built-in default is always ready.
func (h *Handler) Ready(ctx context.Context) bool {
	if h.PolicyCRDClient == nil && h.PolicyFile == "" {
		return true
	}
	h.readPolicy(ctx)
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastGoodPolicy != nil
}

// readPolicy loads and validates the configured policy source on every
// request (or at most once per PolicyRefresh), so a ConfigMap or CRD
// update takes effect without a restart.
//
// A load failure never means "allow everything", and it does not replace
// a working custom policy with the much narrower DefaultPolicy: the last
// good policy keeps being enforced. Only a source that has never loaded
// falls back to DefaultPolicy. Either way policyFailing is set so Status
// surfaces the problem.
func (h *Handler) readPolicy(ctx context.Context) Policy {
	if h.PolicyRefresh > 0 && (h.PolicyCRDClient != nil || h.PolicyFile != "") {
		h.mu.Lock()
		if !h.lastAttempt.IsZero() && time.Since(h.lastAttempt) < h.PolicyRefresh {
			p := h.current()
			h.mu.Unlock()
			return p
		}
		h.lastAttempt = time.Now()
		h.mu.Unlock()
	}
	var p Policy
	var err error
	switch {
	case h.PolicyCRDClient != nil:
		p, err = LoadPolicyFromCRD(ctx, h.PolicyCRDClient, h.PolicyCRDNamespace, h.PolicyCRDName)
	case h.PolicyFile != "":
		p, err = LoadPolicy(h.PolicyFile)
	default:
		return DefaultPolicy()
	}
	if err == nil {
		h.mu.Lock()
		if h.lastGoodPolicy == nil || h.policyFailing || h.lastGoodPolicy.Version != p.Version || len(h.lastGoodPolicy.Rules) != len(p.Rules) {
			h.Logger.Infof("policy loaded: version %q, %d rule(s)", p.Version, len(p.Rules))
		}
		h.lastGoodPolicy = &p
		h.lastGoodAt = time.Now().UTC()
		h.policyFailing = false
		h.mu.Unlock()
		return p
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.policyFailing {
		// The transition into failing is an error once; repeats are
		// rate-limited warnings below.
		if h.lastGoodPolicy != nil {
			h.Logger.Errorf("policy reload failed, keeping the last good policy (version %q, %d rule(s)): %s", h.lastGoodPolicy.Version, len(h.lastGoodPolicy.Rules), err)
		} else {
			h.Logger.Errorf("the configured policy failed to load, enforcing the built-in default: %s", err)
		}
	}
	h.policyFailing = true
	if h.lastGoodPolicy != nil {
		h.Logger.WarnEvery("policy", "cannot load the configured policy, still enforcing the last good one (version %q): %s", h.lastGoodPolicy.Version, err)
	} else {
		h.Logger.WarnEvery("policy", "the configured policy has never loaded, enforcing the built-in default and reporting not ready: %s", err)
	}
	return h.current()
}

// Status is served at GET /status and reports what the running webhook
// is enforcing, as opposed to what its source requests. It contains
// nothing secret, but it does reveal whether enforcement is on, so it is
// served only to an authenticated caller (see Handler.StatusToken).
type Status struct {
	Mode          string `json:"mode"`
	PolicyVersion string `json:"policyVersion"`
	RuleCount     int    `json:"ruleCount"`
	// PolicyLoadFailing is true when the last load of the policy source
	// failed; PolicyVersion and RuleCount then describe the last good
	// policy, or DefaultPolicy if none ever loaded. Always false when no
	// source is configured.
	PolicyLoadFailing bool `json:"policyLoadFailing"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// /livez answers as long as the server can serve a request at all; it
	// does not depend on the policy, so a policy that fails to load makes
	// the Pod unready (/readyz) without restarting it, while a hung
	// process is restarted instead of failing open or closed for good.
	if r.URL.Path == "/livez" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"live":true}` + "\n"))
		return
	}
	if r.URL.Path == "/readyz" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !h.Ready(r.Context()) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"ready":false,"reason":"the configured policy has never loaded"}` + "\n"))
			return
		}
		_, _ = w.Write([]byte(`{"ready":true}` + "\n"))
		return
	}
	if r.URL.Path == "/status" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !h.statusAuthorized(r) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"/status requires the status token (serve --status-token-file) or a verified client certificate (serve --client-ca)"}` + "\n"))
			return
		}
		p := h.readPolicy(r.Context())
		h.mu.Lock()
		failing := h.policyFailing
		h.mu.Unlock()
		_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(Status{Mode: readMode(h.ModeFile), PolicyVersion: p.Version, RuleCount: len(p.Rules), PolicyLoadFailing: failing})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	authenticated := clientCertVerified(r)
	if h.RequireClientCert && !authenticated {
		h.Logger.WarnEvery("unauthenticated", "refused an AdmissionReview from %s without a verified client certificate (--client-ca is set)", r.RemoteAddr)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"a client certificate signed by the configured --client-ca is required"}` + "\n"))
		return
	}
	raw, status, releaseBody := h.readReview(w, r)
	defer releaseBody()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	release, ok := h.acquire(r.Context())
	if !ok {
		h.Logger.WarnEvery("concurrency", "all %d in-flight AdmissionReview slots stayed busy for %s; answering 429, so the webhook's failurePolicy decides (raise --max-in-flight, guardianWebhook.maxInFlight in the chart, together with the memory limit)", cap(h.slots), inFlightWait)
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"admission review concurrency limit reached"}` + "\n"))
		return
	}
	defer release()
	var review admissionv1.AdmissionReview
	if json.Unmarshal(raw, &review) != nil || review.Request == nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	mode := readMode(h.ModeFile)
	decision := EvaluatePolicy(review.Request, h.readPolicy(r.Context()))
	response := decision
	if mode != ModeEnforce {
		response = &admissionv1.AdmissionResponse{Allowed: true}
	}
	h.logDecision(mode, review.Request, decision, r.RemoteAddr, authenticated)
	response.UID = review.Request.UID
	out := admissionv1.AdmissionReview{TypeMeta: review.TypeMeta, Response: response}
	_ = json.NewEncoder(evidence.JSONWriter(w)).Encode(out)
}

// clientCertVerified reports whether r arrived over TLS with a client
// certificate that verified against the server's ClientCAs. With
// tls.VerifyClientCertIfGiven an unverifiable certificate already fails
// the handshake, so a non-empty VerifiedChains is the proof.
func clientCertVerified(r *http.Request) bool {
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0
}

// statusAuthorized reports whether r may read /status.
func (h *Handler) statusAuthorized(r *http.Request) bool {
	if h.RequireClientCert && clientCertVerified(r) {
		return true
	}
	if h.StatusToken == "" {
		return false
	}
	expected := "Bearer " + h.StatusToken
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) == 1
}

// sourceOf returns the remote IP that the per-source buffer cap is keyed
// on.
func sourceOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// readReview reads the AdmissionReview body under reviewReadTimeout and
// the maxReviewBytes cap, charging the bytes received to the small or
// large lane (see smallReviewBytes). It returns the body and 0, or a
// status code: 408 for a body that did not arrive in time, 413 for one
// over the cap, 429 when its lane is exhausted, 400 otherwise. The caller
// must call release when done with raw, including on error.
func (h *Handler) readReview(w http.ResponseWriter, r *http.Request) (raw []byte, status int, release func()) {
	src := sourceOf(r)
	var chargedSmall, chargedLarge int64
	release = func() {
		h.uncharge(&h.small, src, chargedSmall)
		h.uncharge(&h.large, src, chargedLarge)
	}
	if r.ContentLength > maxReviewBytes {
		return nil, http.StatusRequestEntityTooLarge, release
	}
	// Ignored error: a writer without deadline support (a test recorder)
	// still has the server's ReadTimeout.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(reviewReadTimeout))
	body := http.MaxBytesReader(w, r.Body, maxReviewBytes)
	large := r.ContentLength > smallReviewBytes
	// The buffer grows only as data arrives, so a client that declares a
	// large Content-Length and stalls costs no more than what it sent.
	buf := make([]byte, 0, 4096)
	for {
		if len(buf) == cap(buf) {
			next := make([]byte, len(buf), min(2*cap(buf), maxReviewBytes+512))
			copy(next, buf)
			buf = next
		}
		n, err := body.Read(buf[len(buf):cap(buf)])
		if n > 0 {
			buf = buf[:len(buf)+n]
			if !large && len(buf) > smallReviewBytes {
				large = true
				h.uncharge(&h.small, src, chargedSmall)
				chargedSmall = 0
			}
			lane, charged, total, perSource, name := &h.small, &chargedSmall, maxSmallBufferedBytes, maxSmallBufferedBytesPerSource, "small"
			if large {
				lane, charged, total, perSource, name = &h.large, &chargedLarge, maxBufferedBytes, maxBufferedBytesPerSource, "large"
			}
			need := int64(len(buf)) - *charged
			if !h.charge(lane, src, need, total, perSource) {
				h.Logger.WarnEvery("buffer-"+name, "AdmissionReview bodies being read already hold the %s-body budget (%d bytes total, %d per source); answering 429 to %s", name, total, perSource, r.RemoteAddr)
				return nil, http.StatusTooManyRequests, release
			}
			*charged += need
		}
		if errors.Is(err, io.EOF) {
			return buf, 0, release
		}
		if err != nil {
			var tooLarge *http.MaxBytesError
			var netErr net.Error
			switch {
			case errors.As(err, &tooLarge):
				return nil, http.StatusRequestEntityTooLarge, release
			case errors.As(err, &netErr) && netErr.Timeout():
				h.Logger.WarnEvery("slow-body", "an AdmissionReview body from %s did not arrive within %s; dropped without taking an in-flight slot", r.RemoteAddr, reviewReadTimeout)
				return nil, http.StatusRequestTimeout, release
			default:
				return nil, http.StatusBadRequest, release
			}
		}
	}
}

// charge adds n bytes for src to lane unless that would exceed total or
// perSource.
func (h *Handler) charge(lane *byteBudget, src string, n, total, perSource int64) bool {
	h.budgetMu.Lock()
	defer h.budgetMu.Unlock()
	if lane.used+n > total || lane.by[src]+n > perSource {
		return false
	}
	if lane.by == nil {
		lane.by = map[string]int64{}
	}
	lane.used += n
	lane.by[src] += n
	return true
}

// uncharge returns n bytes charged by charge.
func (h *Handler) uncharge(lane *byteBudget, src string, n int64) {
	if n == 0 {
		return
	}
	h.budgetMu.Lock()
	defer h.budgetMu.Unlock()
	lane.used -= n
	if left := lane.by[src] - n; left > 0 {
		lane.by[src] = left
	} else {
		delete(lane.by, src)
	}
}

// acquire takes an in-flight slot, waiting up to inFlightWait or until ctx
// ends. ok is false when no slot freed up in time.
func (h *Handler) acquire(ctx context.Context) (release func(), ok bool) {
	h.slotsOnce.Do(func() {
		n := h.MaxInFlight
		if n <= 0 {
			n = DefaultMaxInFlight
		}
		h.slots = make(chan struct{}, n)
	})
	select {
	case h.slots <- struct{}{}:
		return func() { <-h.slots }, true
	default:
	}
	timer := time.NewTimer(inFlightWait)
	defer timer.Stop()
	select {
	case h.slots <- struct{}{}:
		return func() { <-h.slots }, true
	case <-timer.C:
		return nil, false
	case <-ctx.Done():
		return nil, false
	}
}

// logLine is one decision-log entry. ClientAuthenticated is true only
// when the request's TLS client certificate verified against --client-ca;
// without that option every entry is false, and RemoteAddr is the only
// hint of who sent it.
type logLine struct {
	Time                time.Time `json:"time"`
	RemoteAddr          string    `json:"remoteAddr"`
	ClientAuthenticated bool      `json:"clientAuthenticated"`
	Mode                string    `json:"mode"`
	Operation           string    `json:"operation"`
	Group               string    `json:"group"`
	Resource            string    `json:"resource"`
	Namespace           string    `json:"namespace,omitempty"`
	Name                string    `json:"name,omitempty"`
	WouldDeny           bool      `json:"wouldDeny"`
	Allowed             bool      `json:"allowed"`
	Reason              string    `json:"reason,omitempty"`
}

// logDecision logs what the policy would have decided even in shadow or
// disabled mode, so operators can see what enforcement would do.
func (h *Handler) logDecision(mode string, req *admissionv1.AdmissionRequest, decision *admissionv1.AdmissionResponse, remoteAddr string, authenticated bool) {
	if h.Log == nil {
		return
	}
	allowed := mode != ModeEnforce || decision.Allowed
	line := logLine{Time: time.Now().UTC(), RemoteAddr: remoteAddr, ClientAuthenticated: authenticated, Mode: mode, Operation: string(req.Operation), Group: req.Resource.Group, Resource: req.Resource.Resource, Namespace: req.Namespace, Name: req.Name, WouldDeny: !decision.Allowed, Allowed: allowed}
	if decision.Result != nil {
		line.Reason = decision.Result.Message
	}
	raw, err := json.Marshal(line)
	if err != nil {
		return
	}
	_, _ = h.Log.Write(append(raw, '\n'))
}

func deny(reason string) *admissionv1.AdmissionResponse {
	return &admissionv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{Message: reason, Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden}}
}
