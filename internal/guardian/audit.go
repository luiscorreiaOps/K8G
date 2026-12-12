package guardian

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// This file implements the one part of the Runtime Guardian design
// that genuinely cannot be built from Kubernetes API objects
// alone: RBAC rule changes, impersonation, and exec/attach/port-forward
// calls only ever appear in the API server's own audit log, never in any
// object this project's read-only collector lists or watches.
//
// This is a deliberate, narrow exception to this project's "API client
// only, no node or control-plane access" design (see README's top-level
// description): it reads a caller-supplied audit log FILE (the standard
// Kubernetes audit.k8s.io/v1 newline-delimited JSON "log" backend format),
// never a live tail, never anything requiring a node agent, hostPath mount
// or elevated Pod privilege inside this process itself -- getting that file
// onto disk where an operator can point `--audit-log` at it (a sidecar, a
// log-shipping pipeline, a manual copy) is explicitly left to the operator's
// own infrastructure, exactly like `--before`/`--after` already leave
// getting two evidence bundles onto disk to the caller.

const MaxAuditBytes = 64 << 20
const MaxAuditEvents = 100000

// AuditUser and AuditObjectRef are the minimal subset of audit.k8s.io/v1's
// Event this project reads. Fields are deliberately not hashed (unlike
// Observation.Labels): a username is exactly the actionable information an
// operator needs here, this is a targeted security-signal source rather
// than the bulk per-resource label collection the hashing exists to bound,
// and no audit event body/payload is ever read (Metadata audit level
// records no request/response object content to begin with).
type AuditUser struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups,omitempty"`
}
type AuditObjectRef struct {
	APIGroup    string `json:"apiGroup,omitempty"`
	Resource    string `json:"resource,omitempty"`
	Subresource string `json:"subresource,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Name        string `json:"name,omitempty"`
}
type AuditEvent struct {
	Stage                    string          `json:"stage,omitempty"`
	Verb                     string          `json:"verb"`
	User                     AuditUser       `json:"user"`
	ImpersonatedUser         *AuditUser      `json:"impersonatedUser,omitempty"`
	ObjectRef                *AuditObjectRef `json:"objectRef,omitempty"`
	RequestReceivedTimestamp string          `json:"requestReceivedTimestamp,omitempty"`
	ResponseStatus           *struct {
		Code int `json:"code"`
	} `json:"responseStatus,omitempty"`
}

// ParseAuditLog reads newline-delimited audit.k8s.io/v1 Event JSON, bounded
// to MaxAuditBytes read and MaxAuditEvents decoded events. truncated
// reports whether either bound was hit, so a caller does not mistake a
// partial read for a complete one. Decoding is deliberately lenient
// (unknown fields are ignored, not rejected): this project only ever reads
// a narrow, specific subset of an external, API-server-owned format it does
// not control the full shape of. A malformed line is a hard error UNLESS it
// is the very last line of input, which is tolerated as a live log still
// being written to, or this function's own byte budget cutting a line in
// half -- a genuinely corrupt EARLIER line still fails loudly.
func ParseAuditLog(r io.Reader) (events []AuditEvent, truncated bool, err error) {
	raw, err := io.ReadAll(io.LimitReader(r, MaxAuditBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > MaxAuditBytes {
		raw = raw[:MaxAuditBytes]
		truncated = true
	}
	lines := bytes.Split(bytes.TrimRight(raw, "\n"), []byte("\n"))
	for i, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e AuditEvent
		if decodeErr := json.Unmarshal(line, &e); decodeErr != nil {
			if i == len(lines)-1 {
				truncated = true
				break
			}
			return nil, false, fmt.Errorf("malformed audit log line %d: %w", i+1, decodeErr)
		}
		if e.Stage != "" && e.Stage != "ResponseComplete" {
			continue
		}
		events = append(events, e)
		if len(events) >= MaxAuditEvents {
			return events, true, nil
		}
	}
	return events, truncated, nil
}

const rbacAPIGroup = "rbac.authorization.k8s.io"

var mutatingVerbs = map[string]bool{"create": true, "update": true, "patch": true, "delete": true, "deletecollection": true}
var subresourceCategory = map[string]string{"exec": "exec-attach-portforward", "attach": "exec-attach-portforward", "portforward": "exec-attach-portforward"}
var sensitiveReadVerbs = map[string]bool{"get": true, "list": true, "watch": true}

// classifyPrivilegedAction reports which action category, if any, an audit
// event matches -- independent of whether the request ultimately succeeded.
// Called for both outcomes in DetectFromAudit below, so a denied attempt at
// one of these actions is still recognized as the same category of
// sensitive/privileged behavior, not silently dropped.
func classifyPrivilegedAction(e AuditEvent) (category string, matched bool) {
	if e.ObjectRef == nil {
		return "", false
	}
	switch {
	case e.ObjectRef.APIGroup == rbacAPIGroup && mutatingVerbs[e.Verb]:
		return "rbac-rule-change", true
	case subresourceCategory[e.ObjectRef.Subresource] != "":
		return subresourceCategory[e.ObjectRef.Subresource], true
	case e.ObjectRef.APIGroup == "" && e.ObjectRef.Resource == "secrets" && sensitiveReadVerbs[e.Verb]:
		return "sensitive-secret-access", true
	case e.ObjectRef.Resource == "serviceaccounts" && e.ObjectRef.Subresource == "token" && e.Verb == "create":
		return "serviceaccount-token-issued", true
	}
	return "", false
}

// DetectFromAudit reports OBSERVATION-only signals for audit-log-only
// categories that genuinely cannot be built from Kubernetes API objects
// alone: "rbac-rule-change", "impersonation-detected",
// "exec-attach-portforward", "sensitive-secret-access" and
// "serviceaccount-token-issued". Like Detect, it never blocks, denies or
// mutates anything -- it can only ever report "detected".
//
// A request that matched one of these categories but was denied by RBAC
// (status code >= 300) still produces a signal, in the same category name
// with a "-denied" suffix, rather than being dropped: the action never
// happened, so it is not evidence of a successful change, but a denied
// attempt at a privileged or sensitive action is itself worth surfacing --
// exactly the same reasoning this file already applies to impersonation
// (see below), extended to every category instead of just that one.
func DetectFromAudit(events []AuditEvent) []Signal {
	var signals []Signal
	seen := map[string]bool{}
	add := func(category, explanation string, parts ...string) {
		id := domain.Hash(append([]string{"guardian-audit", category}, parts...))
		if seen[id] {
			return
		}
		seen[id] = true
		signals = append(signals, Signal{ID: id, Category: category, Status: "detected", Explanation: explanation})
	}
	for _, e := range events {
		succeeded := e.ResponseStatus == nil || e.ResponseStatus.Code < 300
		// Impersonation is deliberately NOT gated on the overall response
		// status: the act of impersonating another identity already
		// happened (the audit event's ImpersonatedUser field is only ever
		// populated once impersonation itself was authorized) regardless of
		// whether the impersonated identity could then actually perform the
		// requested action -- a denied follow-up action is still evidence
		// someone used impersonation, arguably more suspicious (probing for
		// permissions), not less.
		if e.ImpersonatedUser != nil {
			add("impersonation-detected",
				fmt.Sprintf("%s impersonated %s (verb %s) at %s -- could be a legitimate break-glass or automation identity, or a credential compromise; inspect before treating as either", e.User.Username, e.ImpersonatedUser.Username, e.Verb, e.RequestReceivedTimestamp),
				e.User.Username, e.ImpersonatedUser.Username, e.Verb, e.RequestReceivedTimestamp)
		}
		category, matched := classifyPrivilegedAction(e)
		if !matched {
			continue
		}
		if succeeded {
			add(category,
				fmt.Sprintf("%s %s %s %s/%s at %s (%s) -- could be routine administration or an unauthorized action; inspect before treating as either", e.User.Username, e.Verb, e.ObjectRef.Resource, e.ObjectRef.Namespace, e.ObjectRef.Name, e.RequestReceivedTimestamp, category),
				e.User.Username, e.Verb, e.ObjectRef.Resource, e.ObjectRef.Namespace, e.ObjectRef.Name, e.RequestReceivedTimestamp, category)
			continue
		}
		add(category+"-denied",
			fmt.Sprintf("%s's %s %s %s/%s at %s (%s) was denied -- a denied attempt alone is not evidence the action happened, but a sustained pattern of denials in this category can indicate probing or credential misuse; inspect before dismissing", e.User.Username, e.Verb, e.ObjectRef.Resource, e.ObjectRef.Namespace, e.ObjectRef.Name, e.RequestReceivedTimestamp, category),
			e.User.Username, e.Verb, e.ObjectRef.Resource, e.ObjectRef.Namespace, e.ObjectRef.Name, e.RequestReceivedTimestamp, category)
	}
	sort.Slice(signals, func(i, j int) bool { return signals[i].ID < signals[j].ID })
	return signals
}
