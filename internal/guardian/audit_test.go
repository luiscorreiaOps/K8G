package guardian

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

func TestParseAuditLogDecodesResponseCompleteOnly(t *testing.T) {
	log := strings.Join([]string{
		`{"stage":"RequestReceived","verb":"get","user":{"username":"alice"}}`,
		`{"stage":"ResponseComplete","verb":"get","user":{"username":"alice"},"responseStatus":{"code":200}}`,
	}, "\n") + "\n"
	events, truncated, err := ParseAuditLog(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Fatal("expected no truncation for a small, complete log")
	}
	if len(events) != 1 || events[0].Stage != "ResponseComplete" {
		t.Fatalf("expected exactly 1 ResponseComplete event, got %+v", events)
	}
}

func TestParseAuditLogTreatsAnEarlierMalformedLineAsHardError(t *testing.T) {
	log := "not json at all\n" + `{"stage":"ResponseComplete","verb":"get","user":{"username":"alice"}}` + "\n"
	if _, _, err := ParseAuditLog(strings.NewReader(log)); err == nil {
		t.Fatal("expected a malformed earlier line to be a hard error")
	}
}

func TestParseAuditLogTreatsTrailingMalformedLineAsTruncation(t *testing.T) {
	log := `{"stage":"ResponseComplete","verb":"get","user":{"username":"alice"}}` + "\ncut off mid-wri"
	events, truncated, err := ParseAuditLog(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Fatal("expected the trailing malformed line to be reported as truncation")
	}
	if len(events) != 1 {
		t.Fatalf("expected the earlier valid event to still be returned, got %+v", events)
	}
}

func TestParseAuditLogIgnoresUnknownFields(t *testing.T) {
	log := `{"stage":"ResponseComplete","verb":"get","user":{"username":"alice"},"requestURI":"/api/v1/pods","annotations":{"x":"y"},"sourceIPs":["10.0.0.1"]}` + "\n"
	events, _, err := ParseAuditLog(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("expected unknown fields to be ignored, not rejected, got %+v, err=%v", events, err)
	}
}

func rbacEvent(user, verb, resource, namespace, name string, code int) AuditEvent {
	return AuditEvent{Verb: verb, User: AuditUser{Username: user}, ObjectRef: &AuditObjectRef{APIGroup: rbacAPIGroup, Resource: resource, Namespace: namespace, Name: name}, RequestReceivedTimestamp: "2026-01-01T00:00:00Z", ResponseStatus: &struct {
		Code int `json:"code"`
	}{Code: code}}
}

func TestDetectFromAuditFlagsRBACRuleChange(t *testing.T) {
	signals := DetectFromAudit([]AuditEvent{rbacEvent("mallory", "create", "clusterrolebindings", "", "give-me-admin", 201)})
	if len(signals) != 1 || signals[0].Category != "rbac-rule-change" {
		t.Fatalf("expected exactly 1 rbac-rule-change signal, got %+v", signals)
	}
}

func TestDetectFromAuditFlagsDeniedRBACAttemptAsItsOwnCategory(t *testing.T) {
	// A denied attempt is reported as "-denied", not as a rule change.
	signals := DetectFromAudit([]AuditEvent{rbacEvent("mallory", "create", "clusterrolebindings", "", "give-me-admin", 403)})
	if len(signals) != 1 || signals[0].Category != "rbac-rule-change-denied" {
		t.Fatalf("expected exactly 1 rbac-rule-change-denied signal, got %+v", signals)
	}
}

func TestDetectFromAuditIgnoresReadOnlyRBACVerbs(t *testing.T) {
	signals := DetectFromAudit([]AuditEvent{rbacEvent("alice", "get", "clusterroles", "", "view", 200)})
	if len(signals) != 0 {
		t.Fatalf("a read-only get must not produce an rbac-rule-change signal, got %+v", signals)
	}
}

func TestDetectFromAuditFlagsImpersonation(t *testing.T) {
	e := AuditEvent{Verb: "get", User: AuditUser{Username: "ci-bot"}, ImpersonatedUser: &AuditUser{Username: "cluster-admin"}, RequestReceivedTimestamp: "2026-01-01T00:00:00Z"}
	signals := DetectFromAudit([]AuditEvent{e})
	if len(signals) != 1 || signals[0].Category != "impersonation-detected" {
		t.Fatalf("expected exactly 1 impersonation-detected signal, got %+v", signals)
	}
}

// Impersonation happened even though the impersonated request got a 403,
// so it is still flagged.
func TestDetectFromAuditFlagsImpersonationEvenWhenFollowupActionWasDenied(t *testing.T) {
	e := AuditEvent{
		Verb: "list", User: AuditUser{Username: "kubernetes-admin"},
		ImpersonatedUser:         &AuditUser{Username: "system:serviceaccount:demo:default"},
		ObjectRef:                &AuditObjectRef{Resource: "pods", Namespace: "demo"},
		RequestReceivedTimestamp: "2026-01-01T00:00:00Z",
		ResponseStatus: &struct {
			Code int `json:"code"`
		}{Code: 403},
	}
	signals := DetectFromAudit([]AuditEvent{e})
	if len(signals) != 1 || signals[0].Category != "impersonation-detected" {
		t.Fatalf("expected impersonation to be flagged regardless of the follow-up action's outcome, got %+v", signals)
	}
}

func TestDetectFromAuditFlagsExecAttachPortForward(t *testing.T) {
	for _, sub := range []string{"exec", "attach", "portforward"} {
		e := AuditEvent{Verb: "create", User: AuditUser{Username: "alice"}, ObjectRef: &AuditObjectRef{Resource: "pods", Subresource: sub, Namespace: "demo", Name: "checkout"}, RequestReceivedTimestamp: "2026-01-01T00:00:00Z"}
		signals := DetectFromAudit([]AuditEvent{e})
		if len(signals) != 1 || signals[0].Category != "exec-attach-portforward" {
			t.Fatalf("subresource %q: expected exactly 1 exec-attach-portforward signal, got %+v", sub, signals)
		}
	}
}

func secretEvent(user, verb, namespace, name string, code int) AuditEvent {
	return AuditEvent{Verb: verb, User: AuditUser{Username: user}, ObjectRef: &AuditObjectRef{Resource: "secrets", Namespace: namespace, Name: name}, RequestReceivedTimestamp: "2026-01-01T00:00:00Z", ResponseStatus: &struct {
		Code int `json:"code"`
	}{Code: code}}
}

func TestDetectFromAuditFlagsSensitiveSecretAccess(t *testing.T) {
	for _, verb := range []string{"get", "list", "watch"} {
		signals := DetectFromAudit([]AuditEvent{secretEvent("alice", verb, "demo", "db-password", 200)})
		if len(signals) != 1 || signals[0].Category != "sensitive-secret-access" {
			t.Fatalf("verb %q: expected exactly 1 sensitive-secret-access signal, got %+v", verb, signals)
		}
	}
}

func TestDetectFromAuditFlagsDeniedSecretAccessAsItsOwnCategory(t *testing.T) {
	signals := DetectFromAudit([]AuditEvent{secretEvent("mallory", "get", "demo", "db-password", 403)})
	if len(signals) != 1 || signals[0].Category != "sensitive-secret-access-denied" {
		t.Fatalf("expected exactly 1 sensitive-secret-access-denied signal, got %+v", signals)
	}
}

func TestDetectFromAuditFlagsServiceAccountTokenIssuance(t *testing.T) {
	e := AuditEvent{Verb: "create", User: AuditUser{Username: "ci-bot"}, ObjectRef: &AuditObjectRef{Resource: "serviceaccounts", Subresource: "token", Namespace: "demo", Name: "deployer"}, RequestReceivedTimestamp: "2026-01-01T00:00:00Z", ResponseStatus: &struct {
		Code int `json:"code"`
	}{Code: 201}}
	signals := DetectFromAudit([]AuditEvent{e})
	if len(signals) != 1 || signals[0].Category != "serviceaccount-token-issued" {
		t.Fatalf("expected exactly 1 serviceaccount-token-issued signal, got %+v", signals)
	}
}

func TestDetectFromAuditFlagsDeniedExecAttemptAsItsOwnCategory(t *testing.T) {
	e := AuditEvent{Verb: "create", User: AuditUser{Username: "mallory"}, ObjectRef: &AuditObjectRef{Resource: "pods", Subresource: "exec", Namespace: "demo", Name: "checkout"}, RequestReceivedTimestamp: "2026-01-01T00:00:00Z", ResponseStatus: &struct {
		Code int `json:"code"`
	}{Code: 403}}
	signals := DetectFromAudit([]AuditEvent{e})
	if len(signals) != 1 || signals[0].Category != "exec-attach-portforward-denied" {
		t.Fatalf("expected exactly 1 exec-attach-portforward-denied signal, got %+v", signals)
	}
}

func TestDetectFromAuditIgnoresReadOnlyAccessToNonSensitiveResources(t *testing.T) {
	e := AuditEvent{Verb: "get", User: AuditUser{Username: "alice"}, ObjectRef: &AuditObjectRef{Resource: "pods", Namespace: "demo", Name: "checkout"}, RequestReceivedTimestamp: "2026-01-01T00:00:00Z", ResponseStatus: &struct {
		Code int `json:"code"`
	}{Code: 200}}
	signals := DetectFromAudit([]AuditEvent{e})
	if len(signals) != 0 {
		t.Fatalf("a plain get on a non-sensitive resource must not produce any signal, got %+v", signals)
	}
}

func TestDetectFromAuditDedupesIdenticalEvents(t *testing.T) {
	e := rbacEvent("mallory", "create", "clusterrolebindings", "", "give-me-admin", 201)
	signals := DetectFromAudit([]AuditEvent{e, e, e})
	if len(signals) != 1 {
		t.Fatalf("expected identical repeated events to deduplicate to 1 signal, got %+v", signals)
	}
}

func TestDetectFromAuditHandlesNoEvents(t *testing.T) {
	if signals := DetectFromAudit(nil); len(signals) != 0 {
		t.Fatalf("expected no signals for no events, got %+v", signals)
	}
}

// TestAuditSignalsCarryResourceAndTimeForCorrelation: a pods/exec audit
// signal names the same Pod a runtime sensor reports, so the two correlate.
func TestAuditSignalsCarryResourceAndTimeForCorrelation(t *testing.T) {
	line := `{"stage":"ResponseComplete","verb":"create","user":{"username":"arn:aws:iam::111122223333:user/ops"},"objectRef":{"resource":"pods","subresource":"exec","namespace":"demo","name":"web-0"},"requestReceivedTimestamp":"2026-01-01T00:00:00.500000Z","responseStatus":{"code":101}}`
	events, _, err := ParseAuditLog(strings.NewReader(line + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	signals := DetectFromAudit(events)
	if len(signals) != 1 {
		t.Fatalf("want one exec signal, got %+v", signals)
	}
	s := signals[0]
	if s.Resource == nil || s.Resource.Kind != "Pod" || s.Resource.Namespace != "demo" || s.Resource.Name != "web-0" {
		t.Fatalf("resource = %+v", s.Resource)
	}
	if s.DetectedAt == nil || !s.DetectedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 500000000, time.UTC)) {
		t.Fatalf("detectedAt = %v", s.DetectedAt)
	}
	falcoAt := s.DetectedAt.Add(time.Second)
	runtime := Signal{ID: "falco-1", Category: "falco:read-sensitive-file-untrusted", Status: "detected", Resource: &domain.ResourceRef{Kind: "Pod", Namespace: "demo", Name: "web-0"}, DetectedAt: &falcoAt}
	if got := Correlate(append(signals, runtime), 10*time.Second); len(got) != 1 || len(got[0].EvidenceRefs) != 2 {
		t.Fatalf("audit exec and runtime signal must correlate, got %+v", got)
	}
}

// TestParseAuditLogAcceptsCloudWatchExports: EKS filter-log-events JSON and
// a --query 'events[].message' array parse like the JSON-lines form.
func TestParseAuditLogAcceptsCloudWatchExports(t *testing.T) {
	event := `{"stage":"ResponseComplete","verb":"create","user":{"username":"arn:aws:iam::111122223333:user/ops"},"objectRef":{"apiGroup":"rbac.authorization.k8s.io","resource":"roles","namespace":"demo","name":"r"},"requestReceivedTimestamp":"2026-01-01T00:00:00Z","responseStatus":{"code":201}}`
	quoted, _ := json.Marshal(event)
	inputs := map[string]string{
		"filter-log-events": `{"events":[{"logStreamName":"kube-apiserver-audit-1","timestamp":1,"message":` + string(quoted) + `}],"searchedLogStreams":[]}`,
		"messages-array":    `[` + string(quoted) + `]`,
		"ndjson":            event + "\n",
		"azure-diagnostics": `{"records":[{"category":"kube-audit","properties":{"log":` + string(quoted) + `}}]}`,
	}
	for name, in := range inputs {
		events, truncated, err := ParseAuditLog(strings.NewReader(in))
		if err != nil || truncated || len(events) != 1 {
			t.Fatalf("%s: events=%d truncated=%v err=%v", name, len(events), truncated, err)
		}
		if got := DetectFromAudit(events); len(got) != 1 || got[0].Category != "rbac-rule-change" {
			t.Fatalf("%s: signals=%+v", name, got)
		}
	}
}

// TestParseAuditLogAcceptsGKECloudAuditLogs: Cloud Logging array exports and
// one-entry-per-line sink exports map onto native audit events.
func TestParseAuditLogAcceptsGKECloudAuditLogs(t *testing.T) {
	execEntry := `{"protoPayload":{"@type":"type.googleapis.com/google.cloud.audit.AuditLog","authenticationInfo":{"principalEmail":"ops@example.com"},"methodName":"io.k8s.core.v1.pods.exec.create","resourceName":"core/v1/namespaces/demo/pods/web-0/exec"},"timestamp":"2026-01-01T00:00:00.5Z","resource":{"type":"k8s_cluster"}}`
	roleEntry := `{"protoPayload":{"authenticationInfo":{"principalEmail":"dev@example.com"},"methodName":"io.k8s.authorization.rbac.v1.roles.create","resourceName":"rbac.authorization.k8s.io/v1/namespaces/demo/roles/r","status":{"code":7,"message":"PERMISSION_DENIED"}},"timestamp":"2026-01-01T00:00:01Z"}`
	for name, in := range map[string]string{
		"gcloud-json-array": "[" + execEntry + "," + roleEntry + "]",
		"sink-ndjson":       execEntry + "\n" + roleEntry + "\n",
	} {
		events, _, err := ParseAuditLog(strings.NewReader(in))
		if err != nil || len(events) != 2 {
			t.Fatalf("%s: events=%+v err=%v", name, events, err)
		}
		ex := events[0]
		if ex.Verb != "create" || ex.ObjectRef.Resource != "pods" || ex.ObjectRef.Subresource != "exec" || ex.ObjectRef.Namespace != "demo" || ex.ObjectRef.Name != "web-0" || ex.User.Username != "ops@example.com" {
			t.Fatalf("%s: exec event %+v %+v", name, ex, ex.ObjectRef)
		}
		if role := events[1]; role.ObjectRef.APIGroup != "rbac.authorization.k8s.io" || role.ObjectRef.Resource != "roles" || role.ResponseStatus.Code != 403 {
			t.Fatalf("%s: role event %+v %+v", name, role, role.ObjectRef)
		}
		cats := map[string]bool{}
		for _, s := range DetectFromAudit(events) {
			cats[s.Category] = true
		}
		if !cats["exec-attach-portforward"] || !cats["rbac-rule-change-denied"] {
			t.Fatalf("%s: categories %v", name, cats)
		}
	}
}
