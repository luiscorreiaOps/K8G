package remediation

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuditSinkReceivesEachRecordChainedToThePriorOne(t *testing.T) {
	_, _, s := authority(t)
	var shipped []AuditCopy
	s.SetAuditSink(func(_ context.Context, c AuditCopy) error {
		shipped = append(shipped, c)
		return nil
	})
	for i, stage := range []string{"intent", "result"} {
		r := Result{Version: "1", AttemptID: "attempt-1", PlanID: "plan-1", Status: "in-progress", Stage: stage, StartedAt: time.Now().UTC()}
		if err := s.Audit(r, stage); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if len(shipped) != 2 {
		t.Fatalf("expected two shipped records, got %d", len(shipped))
	}
	for i, c := range shipped {
		sum := sha256.Sum256([]byte(c.Record))
		if c.SHA256 != hex.EncodeToString(sum[:]) || c.Sequence != i || c.StateID == "" {
			t.Fatalf("record %d: hash, sequence or identity mismatch: %+v", i, c)
		}
		var record Result
		if err := json.Unmarshal([]byte(c.Record), &record); err != nil || record.PrevHash != c.PrevHash {
			t.Fatalf("record %d: shipped bytes must be the record itself: %v", i, err)
		}
	}
	if shipped[0].PrevHash != "" || shipped[1].PrevHash != shipped[0].SHA256 {
		t.Fatalf("a receiver must be able to verify the chain: %q -> %q", shipped[0].SHA256, shipped[1].PrevHash)
	}
	if n, err := s.VerifyChain(); err != nil || n != 2 {
		t.Fatalf("local chain must stay intact: %d %v", n, err)
	}
}

func TestAuditFailsWhenTheSinkRefusesTheRecord(t *testing.T) {
	_, _, s := authority(t)
	s.SetAuditSink(func(context.Context, AuditCopy) error { return errors.New("receiver down") })
	err := s.Audit(Result{Version: "1", AttemptID: "attempt-1", PlanID: "plan-1", Stage: "intent", StartedAt: time.Now().UTC()}, "intent")
	if err == nil || !strings.Contains(err.Error(), "not shipped") || !strings.Contains(err.Error(), "receiver down") {
		t.Fatalf("an unshipped record must fail the audit step, got %v", err)
	}
	if n, verr := s.VerifyChain(); verr != nil || n != 1 {
		t.Fatalf("the local record is still written and chained: %d %v", n, verr)
	}
}

func TestAuditWebhookSignsEveryRecord(t *testing.T) {
	secret := []byte("0123456789abcdef-audit")
	var got struct {
		Event string    `json:"event"`
		Data  AuditCopy `json:"data"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, secret)
		mac.Write(body)
		if r.Header.Get("X-K8G-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		_ = json.Unmarshal(body, &got)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	sink, err := NewAuditWebhook(srv.URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink(context.Background(), AuditCopy{Name: "audit-000000000000-a-intent.json", SHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	if got.Event != "remediation-audit" || got.Data.Name != "audit-000000000000-a-intent.json" {
		t.Fatalf("unexpected delivery: %+v", got)
	}
}

func TestNewAuditWebhookRejectsUnsafeConfiguration(t *testing.T) {
	secret := []byte("0123456789abcdef")
	for _, raw := range []string{"http://audit.example.com/in", "https://user:pw@audit.example.com/in", "ftp://audit.example.com", "/relative"} {
		if _, err := NewAuditWebhook(raw, secret); err == nil {
			t.Fatalf("%s must be rejected", raw)
		}
	}
	if _, err := NewAuditWebhook("https://audit.example.com/in", []byte("short")); err == nil {
		t.Fatal("a short secret must be rejected")
	}
	for _, raw := range []string{"https://audit.example.com/in", "http://127.0.0.1:9000/in", "http://localhost/in"} {
		if _, err := NewAuditWebhook(raw, secret); err != nil {
			t.Fatalf("%s must be accepted: %v", raw, err)
		}
	}
}
