// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package remediation

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestExecuteRecordsTheRequesterInEveryAuditRecord(t *testing.T) {
	p, key, state := authority(t)
	plan := draftProbeFix(t, p)
	approval, err := Sign(plan, p, key, plan.ID, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	// No deadline: Execute stops at the budget check, after the intent
	// record and with a result record, without touching any cluster.
	ctx := WithRequester(context.Background(), "local:alice@laptop uid=1000")
	result, err := Execute(ctx, plan, p, approval, Clients{}, state, func() (Policy, error) { return p, nil }, false)
	if err == nil || result.Stage != "budget" {
		t.Fatalf("expected a budget denial, got %+v %v", result, err)
	}
	if result.RequestedBy != "local:alice@laptop uid=1000" {
		t.Fatalf("result requester %q", result.RequestedBy)
	}
	names := auditRecordNames(t, state)
	if len(names) != 2 {
		t.Fatalf("expected intent and result records, got %v", names)
	}
	for _, name := range names {
		raw, err := state.readAuditRecord(name)
		if err != nil {
			t.Fatal(err)
		}
		var record Result
		if err := json.Unmarshal(raw, &record); err != nil {
			t.Fatal(err)
		}
		if record.RequestedBy != "local:alice@laptop uid=1000" {
			t.Fatalf("record %s requester %q", name, record.RequestedBy)
		}
	}
}

func TestRequesterCannotForgeLinesOrHideText(t *testing.T) {
	got := cleanRequester("gateway:agent\n{\"status\":\"verified\"}\u202e" + strings.Repeat("x", 600))
	if strings.ContainsAny(got, "\n\u202e") {
		t.Fatalf("control or bidirectional characters kept: %q", got)
	}
	if len(got) > maxRequesterLen {
		t.Fatalf("requester not bounded: %d bytes", len(got))
	}
}

func TestLocalRequesterNamesTheOperatingSystemUser(t *testing.T) {
	got := LocalRequester()
	if !strings.HasPrefix(got, "local:") || !strings.Contains(got, " uid=") {
		t.Fatalf("unexpected local requester %q", got)
	}
}

func TestAdministrationIsRecordedInTheHashChain(t *testing.T) {
	_, _, s := authority(t)
	ctx := WithRequester(context.Background(), "local:bob@laptop uid=1001")
	now := time.Now().UTC()
	for _, action := range []string{"suspend", "resume", "revoke"} {
		if err := s.AuditAdmin(ctx, action, "system:serviceaccount:ops:agent", "test reason", now); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := s.VerifyChain(); err != nil || n != 3 {
		t.Fatalf("admin records must extend the verified chain, got %d %v", n, err)
	}
	for i, name := range auditRecordNames(t, s) {
		raw, err := s.readAuditRecord(name)
		if err != nil {
			t.Fatal(err)
		}
		var record Result
		if err := json.Unmarshal(raw, &record); err != nil {
			t.Fatal(err)
		}
		want := []string{"suspend", "resume", "revoke"}[i]
		if record.Version != AdminAuditVersion || record.Status != want || record.RequestedBy != "local:bob@laptop uid=1001" || record.Detail != "system:serviceaccount:ops:agent" {
			t.Fatalf("record %s: %+v", name, record)
		}
	}
	// Status lists execution results only.
	status, err := s.Status(Policy{StateID: s.id})
	if err != nil || len(status.Results) != 0 {
		t.Fatalf("admin records must not appear as execution results: %+v %v", status, err)
	}
}

func TestAuditSinkRequirementFollowsTheDeclaration(t *testing.T) {
	cases := []struct {
		declaration string
		remote      bool
		want        bool
	}{
		{"", false, false},
		{"", true, true},
		{"on", false, true},
		{"on", true, true},
		{"off", true, false},
		{"off", false, false},
	}
	for _, c := range cases {
		got, err := AuditSinkRequired(c.declaration, c.remote)
		if err != nil || got != c.want {
			t.Fatalf("AuditSinkRequired(%q, %v) = %v %v, want %v", c.declaration, c.remote, got, err, c.want)
		}
	}
	if _, err := AuditSinkRequired("maybe", true); err == nil {
		t.Fatal("an unknown declaration must be an error")
	}
}
