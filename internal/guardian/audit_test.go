package guardian

import (
	"strings"
	"testing"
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
	// A denied (403) attempt never performed the rule change itself, so it
	// must not be reported as "rbac-rule-change" -- but a denied attempt at
	// one is still a signal worth surfacing (probing/credential misuse), so
	// it gets its own "-denied" category instead of being dropped.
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

// Caught by validating against a real cluster: kubernetes-admin
// impersonating a ServiceAccount whose own RBAC then denied the actual
// list request (a real, reproducible 403). The impersonation itself still
// happened and must still be flagged -- unlike rbac-rule-change/
// exec-attach-portforward, a denied follow-up action does not erase it.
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
