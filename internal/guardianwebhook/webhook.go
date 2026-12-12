// Package guardianwebhook implements the ENFORCEMENT half of the master
// spec's Runtime Guardian (section 10): a Kubernetes
// ValidatingAdmissionWebhook handler that denies requests matching a
// declarative Policy (see policy.go) -- a versioned, file-configurable rule
// set, re-read on every request, rather than code. A deployment that never
// configures a policy source (a file or a GuardianPolicy CRD, see
// policy_crd.go) falls back to DefaultPolicy(), which reproduces
// exactly the two hardcoded k8g-action-lab checks this package originally
// shipped with (deleting the disposable-lab Namespace or its scale-demo
// Deployment). Once a real custom policy HAS loaded successfully at least
// once, a later missing/invalid read of it keeps enforcing that last
// known-good policy rather than silently narrowing protection down to
// DefaultPolicy's two lab-only rules (see Handler.readPolicy) -- a broken
// policy mount can widen what is enforced neither to "nothing" nor,
// just as dangerously, to "only the lab-only default" when something much
// broader was actually configured and working a moment ago. It is still
// not a general admission controller or full Guardian policy engine --
// only what Policy.Rules actually expresses is denied; everything else is
// allowed unconditionally.
package guardianwebhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	admissionv1 "k8s.io/api/admission/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const protectedNamespace = "k8g-action-lab"
const protectedDeployment = "scale-demo"

const (
	ModeEnforce  = "enforce"
	ModeShadow   = "shadow"
	ModeDisabled = "disabled"
)

// readMode reads the current mode from path, re-evaluated on every single
// request so a change takes effect immediately without a redeploy or
// restart -- this is the kill switch and shadow/audit toggle,
// independent of any model. An empty, missing or unreadable
// path defaults to ModeEnforce, the only behavior this handler had before
// the mode file existed, so a deployment that never configures one keeps
// today's validated default rather than silently going inert.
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
	// PolicyFile, re-read on every request (same live-reload pattern as
	// ModeFile), holds the declarative rule set to enforce. Empty means no
	// custom policy was ever configured, which falls back to
	// DefaultPolicy() -- but once a real custom policy has been loaded
	// successfully at least once, a LATER read/parse/validation failure
	// (a mid-write ConfigMap, a typo'd edit, a transient read error) keeps
	// enforcing that last known-good policy instead of silently narrowing
	// protection down to DefaultPolicy's two lab-only rules; see
	// readPolicy and lastGoodPolicy.
	PolicyFile string
	// PolicyCRDClient, PolicyCRDNamespace and PolicyCRDName are the
	// alternative to PolicyFile: when PolicyCRDClient is set, the policy
	// actually enforced is read fresh from that one named GuardianPolicy
	// object on every request (via LoadPolicyFromCRD) instead of a file.
	// The CLI layer rejects configuring both at once. Takes the exact same
	// last-known-good fallback path as PolicyFile on a read/validation
	// failure.
	PolicyCRDClient    PolicyCRDReader
	PolicyCRDNamespace string
	PolicyCRDName      string
	Log                io.Writer

	mu             sync.Mutex
	lastGoodPolicy *Policy
	lastGoodAt     time.Time
	policyFailing  bool
}

// readPolicy re-reads and validates PolicyFile on every request, exactly
// like readMode, so an operator can roll out a new policy by updating a
// mounted ConfigMap with no restart.
//
// A read/parse/validation failure never falls back to "allow everything"
// (which would widen the hole exactly when a policy file breaks), but it
// also must never silently REPLACE an operator's already-working, likely
// much broader custom policy with DefaultPolicy's two lab-only rules --
// that would be a silent, severe narrowing of what this webhook actually
// protects, triggered by nothing more than a bad edit or an unlucky read
// during a ConfigMap rollout. So a failure instead keeps serving the most
// recently loaded GOOD policy (lastGoodPolicy) if one exists; only when
// PolicyFile has never once loaded successfully does it fall back to
// DefaultPolicy, since there is no better reference point to protect yet.
// Either way, policyFailing is recorded for Status to surface the
// condition -- a stale-but-correct policy still needs an operator's
// attention to find out why PolicyFile stopped loading.
func (h *Handler) readPolicy(ctx context.Context) Policy {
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
		h.lastGoodPolicy = &p
		h.lastGoodAt = time.Now().UTC()
		h.policyFailing = false
		h.mu.Unlock()
		return p
	}
	h.mu.Lock()
	cached := h.lastGoodPolicy
	h.policyFailing = true
	h.mu.Unlock()
	if cached != nil {
		return *cached
	}
	return DefaultPolicy()
}

// Status is the real-time introspection payload served at GET /status:
// enough for an operator or the "k8g guardian-webhook status" CLI command
// to confirm what a LIVE,
// deployed webhook is actually enforcing right now -- not what a
// ConfigMap/file is merely configured to request -- without needing direct
// cluster access to the Pod's mounted files. Nothing here is secret: mode,
// a policy's own declared Version label, and a rule count are the same
// information "policy show-default"/"policy validate" already print
// locally.
type Status struct {
	Mode          string `json:"mode"`
	PolicyVersion string `json:"policyVersion"`
	RuleCount     int    `json:"ruleCount"`
	// PolicyLoadFailing is true when the most recent read of PolicyFile
	// failed (missing, unreadable or invalid), meaning PolicyVersion/
	// RuleCount above reflect either a STALE last known-good policy (if
	// one was ever loaded) or DefaultPolicy (if not) -- never the
	// currently-mounted file's real contents. Always false when
	// PolicyFile is unset, since there is nothing to fail to load.
	PolicyLoadFailing bool `json:"policyLoadFailing"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/status" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		p := h.readPolicy(r.Context())
		h.mu.Lock()
		failing := h.policyFailing
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(Status{Mode: readMode(h.ModeFile), PolicyVersion: p.Version, RuleCount: len(p.Rules), PolicyLoadFailing: failing})
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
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
	h.logDecision(mode, review.Request, decision)
	response.UID = review.Request.UID
	out := admissionv1.AdmissionReview{TypeMeta: review.TypeMeta, Response: response}
	_ = json.NewEncoder(w).Encode(out)
}

type logLine struct {
	Time      time.Time `json:"time"`
	Mode      string    `json:"mode"`
	Operation string    `json:"operation"`
	Group     string    `json:"group"`
	Resource  string    `json:"resource"`
	Namespace string    `json:"namespace,omitempty"`
	Name      string    `json:"name,omitempty"`
	WouldDeny bool      `json:"wouldDeny"`
	Allowed   bool      `json:"allowed"`
	Reason    string    `json:"reason,omitempty"`
}

// logDecision always logs what the fixed protection logic WOULD have
// decided, even in shadow/disabled mode, so an operator can see the
// kill switch or shadow toggle is actually working rather than assuming it.
func (h *Handler) logDecision(mode string, req *admissionv1.AdmissionRequest, decision *admissionv1.AdmissionResponse) {
	if h.Log == nil {
		return
	}
	allowed := mode != ModeEnforce || decision.Allowed
	line := logLine{Time: time.Now().UTC(), Mode: mode, Operation: string(req.Operation), Group: req.Resource.Group, Resource: req.Resource.Resource, Namespace: req.Namespace, Name: req.Name, WouldDeny: !decision.Allowed, Allowed: allowed}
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
