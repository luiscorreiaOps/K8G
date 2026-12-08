// Package guardianwebhook implements the ENFORCEMENT half of the master
// spec's Runtime Guardian (section 10), scoped to exactly one fixture: it is
// a Kubernetes ValidatingAdmissionWebhook handler that denies deleting the
// disposable-lab Namespace (k8g-action-lab) or its scale-demo Deployment.
// The protected scope is fixed in code, not configurable by flags or values,
// so a misconfigured deployment cannot widen what this enforces. It is not
// a general admission controller, Guardian, or policy engine; everything
// else is allowed unconditionally.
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
	Log      io.Writer
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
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
	decision := evaluate(review.Request)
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

func evaluate(req *admissionv1.AdmissionRequest) *admissionv1.AdmissionResponse {
	if req.Operation != admissionv1.Delete {
		return &admissionv1.AdmissionResponse{Allowed: true}
	}
	switch {
	case req.Resource.Group == "" && req.Resource.Resource == "namespaces" && req.Name == protectedNamespace:
		return deny("k8g guardian: deleting the disposable-lab namespace k8g-action-lab is denied by this scoped enforcement webhook")
	case req.Resource.Group == "apps" && req.Resource.Resource == "deployments" && req.Namespace == protectedNamespace && req.Name == protectedDeployment:
		return deny("k8g guardian: deleting k8g-action-lab/scale-demo is denied by this scoped enforcement webhook")
	default:
		return &admissionv1.AdmissionResponse{Allowed: true}
	}
}

func deny(reason string) *admissionv1.AdmissionResponse {
	return &admissionv1.AdmissionResponse{Allowed: false, Result: &metav1.Status{Message: reason, Reason: metav1.StatusReasonForbidden, Code: http.StatusForbidden}}
}
