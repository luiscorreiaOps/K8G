package guardian

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// Audit-log signals: RBAC changes, impersonation and exec/attach/
// port-forward appear only in the API server audit log, never in objects
// the collector can list.
//
// This is a narrow exception to the API-client-only design: it reads a
// caller-supplied audit.k8s.io/v1 JSON-lines file (once, or polled via
// continuous.go) and needs no node agent, hostPath or privilege. Getting
// the file onto disk (sidecar, log shipper, copy) is left to the operator.

const MaxAuditBytes = 64 << 20
const MaxAuditEvents = 100000

// AuditUser, AuditObjectRef and AuditEvent are the subset of the
// audit.k8s.io/v1 Event this project reads. Usernames are kept in clear
// (unlike Observation.Labels) because they are the actionable signal;
// request and response bodies are never read.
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

// ParseAuditLog reads newline-delimited audit.k8s.io/v1 Events, or the
// managed-cloud exports handled by cloudWatchMessages and gcpAuditEvent,
// bounded by MaxAuditBytes and MaxAuditEvents; truncated reports whether a
// bound was hit. Unknown fields are ignored. Only events at stage
// ResponseComplete (or with no stage) are kept. A malformed last line is
// treated as cut off (truncated); a malformed earlier line is an error.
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
	if exported, ok := cloudWatchMessages(raw); ok {
		lines = exported
	}
	for i, line := range lines {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var e AuditEvent
		if converted, ok := gcpAuditEvent(line); ok {
			e = converted
		} else if decodeErr := json.Unmarshal(line, &e); decodeErr != nil {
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

// classifyPrivilegedAction reports which category, if any, an audit event
// matches, regardless of whether the request succeeded.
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

// DetectFromAudit reports observation-only signals for categories visible
// only in the audit log: "rbac-rule-change", "impersonation-detected",
// "exec-attach-portforward", "sensitive-secret-access" and
// "serviceaccount-token-issued". Like Detect, it never blocks or mutates.
//
// A matching request that was denied (status >= 300) is reported under the
// category with a "-denied" suffix: not evidence of a change, but repeated
// denied attempts can indicate probing.
func DetectFromAudit(events []AuditEvent) []Signal {
	var signals []Signal
	seen := map[string]bool{}
	var current AuditEvent
	add := func(category, explanation string, parts ...string) {
		id := domain.Hash(append([]string{"guardian-audit", category}, parts...))
		if seen[id] {
			return
		}
		seen[id] = true
		signals = append(signals, Signal{ID: id, Category: category, Status: "detected", Resource: auditResource(current), Explanation: explanation, DetectedAt: auditTime(current)})
	}
	for _, e := range events {
		current = e
		succeeded := e.ResponseStatus == nil || e.ResponseStatus.Code < 300
		// Impersonation is reported regardless of the response status:
		// ImpersonatedUser is only set once impersonation was authorized,
		// so it happened even if the impersonated request was denied.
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

// auditKinds maps objectRef resources to Kinds so audit signals name
// resources like Falco and Tetragon signals do, letting Correlate tie a
// pods/exec request to runtime events in the same Pod.
var auditKinds = map[string]string{
	"pods": "Pod", "secrets": "Secret", "serviceaccounts": "ServiceAccount",
	"roles": "Role", "rolebindings": "RoleBinding",
	"clusterroles": "ClusterRole", "clusterrolebindings": "ClusterRoleBinding",
}

func auditResource(e AuditEvent) *domain.ResourceRef {
	if e.ObjectRef == nil || e.ObjectRef.Name == "" || auditKinds[e.ObjectRef.Resource] == "" {
		return nil
	}
	return &domain.ResourceRef{Kind: auditKinds[e.ObjectRef.Resource], Namespace: e.ObjectRef.Namespace, Name: e.ObjectRef.Name}
}

func auditTime(e AuditEvent) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, e.RequestReceivedTimestamp)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}

// cloudWatchMessages accepts audit events exported by managed control
// planes: the JSON output of "aws logs filter-log-events" (EKS,
// {"events":[{"message":"<event>"}...]}), a JSON array of those messages
// (--query 'events[].message'), Cloud Logging JSON exports of GKE audit
// entries (see gcpAuditEvent), and Azure diagnostic-log exports (AKS
// kube-audit, {"records":[{"properties":{"log":"<event>"}}...]}). Each
// message is one audit event; anything else is left to the newline-delimited
// parser.
func cloudWatchMessages(raw []byte) ([][]byte, bool) {
	trimmed := bytes.TrimSpace(raw)
	var messages []string
	switch {
	case bytes.HasPrefix(trimmed, []byte("[")):
		var items []json.RawMessage
		if json.Unmarshal(trimmed, &items) != nil {
			return nil, false
		}
		lines := make([][]byte, 0, len(items))
		for _, item := range items {
			var text string
			if json.Unmarshal(item, &text) == nil {
				messages = append(messages, text)
				continue
			}
			var wrapped struct {
				Message string `json:"message"`
			}
			if json.Unmarshal(item, &wrapped) == nil && wrapped.Message != "" {
				messages = append(messages, wrapped.Message)
				continue
			}
			// A full log entry, such as a Cloud Logging export of GKE audit
			// logs; the per-line parser converts it.
			lines = append(lines, item)
		}
		for _, m := range messages {
			if m = strings.TrimSpace(m); m != "" {
				lines = append(lines, []byte(m))
			}
		}
		return lines, true
	case bytes.HasPrefix(trimmed, []byte("{")):
		var export struct {
			Events *[]struct {
				Message string `json:"message"`
			} `json:"events"`
			Records *[]struct {
				Properties struct {
					Log string `json:"log"`
				} `json:"properties"`
			} `json:"records"`
		}
		if json.Unmarshal(trimmed, &export) != nil || (export.Events == nil && export.Records == nil) {
			return nil, false
		}
		if export.Events != nil {
			for _, e := range *export.Events {
				messages = append(messages, e.Message)
			}
		}
		if export.Records != nil {
			for _, rec := range *export.Records {
				messages = append(messages, rec.Properties.Log)
			}
		}
	default:
		return nil, false
	}
	lines := make([][]byte, 0, len(messages))
	for _, m := range messages {
		if m = strings.TrimSpace(m); m != "" {
			lines = append(lines, []byte(m))
		}
	}
	return lines, true
}

// gcpAuditEvent converts one Google Cloud Audit Logs entry for GKE (the
// output of "gcloud logging read --format=json", or one line of a Logging
// sink export) into an AuditEvent. GKE records the Kubernetes request in
// protoPayload: the verb is the last segment of methodName (for example
// io.k8s.core.v1.pods.exec.create) and the object path is resourceName
// (core/v1/namespaces/demo/pods/web/exec). A non-zero status.code is a gRPC
// error, reported here as HTTP 403.
func gcpAuditEvent(line []byte) (AuditEvent, bool) {
	if !bytes.Contains(line, []byte(`"protoPayload"`)) {
		return AuditEvent{}, false
	}
	var entry struct {
		Timestamp    string `json:"timestamp"`
		ProtoPayload struct {
			MethodName         string `json:"methodName"`
			ResourceName       string `json:"resourceName"`
			AuthenticationInfo struct {
				PrincipalEmail string `json:"principalEmail"`
			} `json:"authenticationInfo"`
			Status *struct {
				Code int `json:"code"`
			} `json:"status"`
		} `json:"protoPayload"`
	}
	if json.Unmarshal(line, &entry) != nil || !strings.HasPrefix(entry.ProtoPayload.MethodName, "io.k8s.") {
		return AuditEvent{}, false
	}
	p := entry.ProtoPayload
	verb := p.MethodName[strings.LastIndex(p.MethodName, ".")+1:]
	ref := &AuditObjectRef{}
	parts := strings.Split(strings.Trim(p.ResourceName, "/"), "/")
	if len(parts) >= 3 {
		if parts[0] != "core" {
			ref.APIGroup = parts[0]
		}
		rest := parts[2:]
		if rest[0] == "namespaces" && len(rest) >= 3 {
			ref.Namespace = rest[1]
			rest = rest[2:]
		}
		ref.Resource = rest[0]
		if len(rest) > 1 {
			ref.Name = rest[1]
		}
		if len(rest) > 2 {
			ref.Subresource = rest[2]
		}
	}
	code := 200
	if p.Status != nil && p.Status.Code != 0 {
		code = 403
	}
	e := AuditEvent{Stage: "ResponseComplete", Verb: verb, User: AuditUser{Username: p.AuthenticationInfo.PrincipalEmail}, ObjectRef: ref, RequestReceivedTimestamp: entry.Timestamp}
	e.ResponseStatus = &struct {
		Code int `json:"code"`
	}{Code: code}
	return e, true
}
