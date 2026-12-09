// Package guardianwebhook implements the ENFORCEMENT half of the master
// spec's Runtime Guardian (section 10): a Kubernetes
// ValidatingAdmissionWebhook handler that denies requests matching a
// declarative Policy (see policy.go) -- a versioned, file-configurable rule
// set, re-read on every request, rather than code. A missing or invalid
// policy file falls back to DefaultPolicy(), which reproduces exactly the
// two hardcoded k8g-action-lab checks this package originally shipped with
// (deleting the disposable-lab Namespace or its scale-demo Deployment), so
// a deployment that configures nothing keeps the same protection as before
// Policy existed, and a broken policy mount can never silently widen what
// is enforced to "nothing." It is still not a general admission controller
// or full Guardian policy engine -- only what Policy.Rules actually
// expresses is denied; everything else is allowed unconditionally.
package guardianwebhook

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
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
// restart -- this is the kill switch and shadow/audit toggle the master spec
// (10.3) asks for, independent of any model. An empty, missing or unreadable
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
	// ModeFile), holds the declarative rule set to enforce. Empty, missing,
	// or invalid falls back to DefaultPolicy() -- never to "allow
	// everything" -- so this remains fail-closed for its covered scope
	// regardless of a misconfigured mount.
	PolicyFile string
	Log        io.Writer
}

// readPolicy re-reads and validates PolicyFile on every request, exactly
// like readMode, so an operator can roll out a new policy by updating a
// mounted ConfigMap with no restart. Any read/parse/validation failure
// falls back to DefaultPolicy() rather than either rejecting the request
// outright (which could break unrelated cluster operations this webhook was
// never meant to cover) or silently allowing everything (which would widen
// the hole exactly when a policy file breaks).
func (h *Handler) readPolicy() Policy {
	if h.PolicyFile == "" {
		return DefaultPolicy()
	}
	p, err := LoadPolicy(h.PolicyFile)
	if err != nil {
		return DefaultPolicy()
	}
	return p
}

// Status is the real-time introspection payload served at GET /status (see
// FALTA.md section 14's "guard status"): enough for an operator or the
// "k8g guardian-webhook status" CLI command to confirm what a LIVE,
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
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/status" {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		p := h.readPolicy()
		_ = json.NewEncoder(w).Encode(Status{Mode: readMode(h.ModeFile), PolicyVersion: p.Version, RuleCount: len(p.Rules)})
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
	decision := EvaluatePolicy(review.Request, h.readPolicy())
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
