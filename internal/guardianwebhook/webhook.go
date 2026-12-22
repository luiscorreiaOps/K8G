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
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/logx"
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
	// Logger reports policy loads that failed and policy changes; nil
	// discards them.
	Logger *logx.Logger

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
// nothing secret.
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

// logDecision logs what the policy would have decided even in shadow or
// disabled mode, so operators can see what enforcement would do.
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
