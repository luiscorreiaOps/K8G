package cli

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
)

// trainedRankingDB returns a database with the replay fixture's incidents
// and a promoted model trained on synthetic labels.
func trainedRankingDB(t *testing.T) string {
	t.Helper()
	db := filepath.Join(t.TempDir(), "rank.db")
	if _, stderr, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "--ranking", "-o", "json"); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	store, err := incidentstore.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	seedSyntheticLabels(t, store, 60, time.Now().UTC().Add(time.Hour))
	store.Close()
	if out, stderr, code := runCLI(t, "ranking", "train", "--db", db); code != 0 || !strings.Contains(out, "promoted") {
		t.Fatalf("train exit %d: %s %s", code, out, stderr)
	}
	return db
}

func execSQL(t *testing.T, db, stmt string, args ...any) {
	t.Helper()
	conn, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec(stmt, args...); err != nil {
		t.Fatal(err)
	}
}

// Weights written into the active row by someone who can write the
// database: ranking keeps working with the prior and warns, status says
// what failed, training refuses, and recover is the way out.
func TestTamperedRankingStateFallsBackToThePrior(t *testing.T) {
	db := trainedRankingDB(t)
	inverted := ranking.Prior()
	inverted.Weights[ranking.FBias], inverted.Weights[ranking.FSeverityCritical], inverted.Weights[ranking.FSeverityWarning] = 2, -4, -2
	evil, _ := inverted.MarshalWeights()
	execSQL(t, db, `UPDATE ranking_models SET weights = ? WHERE status = 'active'`, string(evil))

	out, stderr, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "--ranking", "-o", "json")
	var r rankedReportJSON
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil {
		t.Fatalf("a tampered model must not break ranking: exit %d %s", code, stderr)
	}
	for _, f := range r.Findings {
		if f.Rank == nil || f.Rank.ModelVersion != ranking.PriorVersion {
			t.Fatalf("finding %s must be scored by the prior, got %+v", f.ID, f.Rank)
		}
	}
	if !strings.Contains(stderr, "failed verification") || !strings.Contains(stderr, "prior") {
		t.Fatalf("a warning must say why the prior is used:\n%s", stderr)
	}

	out, _, code = runCLI(t, "ranking", "status", "--db", db)
	if code != 0 || !strings.Contains(out, "Integrity: FAILED") || !strings.Contains(out, "differs from what was recorded") || !strings.Contains(out, "Active model: prior") {
		t.Fatalf("status must report the failure:\n%s", out)
	}
	if _, stderr, code = runCLI(t, "ranking", "train", "--db", db); code != 1 || !strings.Contains(stderr, "failed verification") {
		t.Fatalf("train on a tampered state: exit %d %s", code, stderr)
	}
	if _, _, code = runCLI(t, "ranking", "rollback", "--db", db); code != 1 {
		t.Fatalf("rollback on a tampered state must fail, got %d", code)
	}
	if _, _, code = runCLI(t, "ranking", "recover", "--db", db); code != 2 {
		t.Fatalf("recover without --yes must exit 2, got %d", code)
	}
	if out, _, code = runCLI(t, "ranking", "recover", "--db", db, "--yes", "--reason", "weights edited"); code != 0 || !strings.Contains(out, "1 model version(s) rejected") {
		t.Fatalf("recover: %d %s", code, out)
	}
	out, _, code = runCLI(t, "ranking", "status", "--db", db)
	if code != 0 || !strings.Contains(out, "Integrity: verified") || !strings.Contains(out, "recover") || !strings.Contains(out, "weights edited") {
		t.Fatalf("status after recovery:\n%s", out)
	}
}

func TestRankingStatusShowsPromotionHistory(t *testing.T) {
	db := trainedRankingDB(t)
	if _, stderr, code := runCLI(t, "ranking", "rollback", "--db", db, "--reason", "noisy at night"); code != 0 {
		t.Fatalf("rollback: %s", stderr)
	}
	if _, stderr, code := runCLI(t, "ranking", "promote", "--db", db, "--version", "1", "--force", "--reason", "reviewed again"); code != 0 {
		t.Fatalf("promote: %s", stderr)
	}
	out, _, code := runCLI(t, "ranking", "status", "--db", db, "-o", "json")
	var status struct {
		ActiveVersion int                               `json:"activeVersion"`
		Integrity     incidentstore.RankingLedgerReport `json:"integrity"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &status) != nil || !status.Integrity.Verified || status.ActiveVersion != 1 {
		t.Fatalf("status %d %s", code, out)
	}
	var kinds []string
	for _, e := range status.Integrity.History {
		kinds = append(kinds, e.Kind+":"+e.Reason)
	}
	got := strings.Join(kinds, "|")
	for _, want := range []string{"genesis:", "candidate:", "promote:promoted by gates", "rollback:noisy at night", "force-promote:reviewed again"} {
		if !strings.Contains(got, want) {
			t.Fatalf("history %q lacks %q", got, want)
		}
	}
}

func writeRankingKey(t *testing.T, dir string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, "ranking.key")
	if err := os.WriteFile(path, []byte("c2VjcmV0LWtleS1vZi1hdC1sZWFzdC0zMi1ieXRlcy1sb25n\n"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeRankingConfig(t *testing.T, dir string, section map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"apiVersion": domain.Version, "ranking": section})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "k8g.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRankingEventKeyAuthenticatesEveryWrite(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "rank.db")
	key := writeRankingKey(t, dir, 0o600)
	out, stderr, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "--ranking", "--ranking-event-key", key, "-o", "json")
	var r rankedReportJSON
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil || len(r.Incidents) == 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	id := r.Incidents[0].ID
	if _, stderr, code = runCLI(t, "incidents", "feedback", "--db", db, "--id", id, "--label", "noise", "--actor", "alice", "--ranking-event-key", key); code != 0 {
		t.Fatalf("feedback with the key: %s", stderr)
	}
	if _, stderr, code = runCLI(t, "incidents", "feedback", "--db", db, "--id", id, "--label", "actionable", "--actor", "mallory"); code != 1 || !strings.Contains(stderr, "authenticated with a key") {
		t.Fatalf("feedback without the key must be refused: exit %d %s", code, stderr)
	}
	out, _, code = runCLI(t, "ranking", "status", "--db", db, "--ranking-event-key", key)
	if code != 0 || !strings.Contains(out, "Integrity: verified") || !strings.Contains(out, "every event since the seal is authenticated") {
		t.Fatalf("status with the key:\n%s", out)
	}
	out, _, code = runCLI(t, "ranking", "status", "--db", db)
	if code != 0 || !strings.Contains(out, "MACs that were not checked") {
		t.Fatalf("status without the key:\n%s", out)
	}
	cfg := writeRankingConfig(t, dir, map[string]any{"eventKey": key})
	if out, _, code = runCLI(t, "ranking", "status", "--db", db, "--config", cfg); code != 0 || !strings.Contains(out, "authenticated") {
		t.Fatalf("key from the config file:\n%s", out)
	}
}

func TestRankingEventKeyDeclarationsAreChecked(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "rank.db")
	key := writeRankingKey(t, dir, 0o600)
	other := filepath.Join(dir, "other.key")
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"readable by others":    {[]string{"ranking", "status", "--db", db, "--ranking-event-key", writeRankingKey(t, t.TempDir(), 0o644)}, "group or others"},
		"inside the database":   {[]string{"ranking", "status", "--db", db, "--ranking-event-key", db}, "outside the database"},
		"conflict with config":  {[]string{"ranking", "status", "--db", db, "--ranking-event-key", key, "--config", writeRankingConfig(t, t.TempDir(), map[string]any{"eventKey": other})}, "conflicts with ranking.eventKey"},
		"seal without a key":    {[]string{"ranking", "seal", "--db", db}, "needs --ranking-event-key"},
		"seal with off":         {[]string{"ranking", "seal", "--db", db, "--ranking-event-key", "off"}, "needs --ranking-event-key"},
		"relative config key":   {[]string{"ranking", "status", "--db", db, "--config", writeRankingConfig(t, t.TempDir(), map[string]any{"eventKey": "ranking.key"})}, "absolute path"},
		"look-alike actor":      {[]string{"incidents", "feedback", "--db", db, "--id", "x", "--label", "noise", "--actor", "\u0430lice"}, "ASCII"},
		"actor share conflict":  {[]string{"ranking", "train", "--db", db, "--actor-share", "0.5", "--config", writeRankingConfig(t, t.TempDir(), map[string]any{"actorShare": 0.4})}, "neither overrides the other"},
		"burst window conflict": {[]string{"ranking", "train", "--db", db, "--burst-window", "off", "--config", writeRankingConfig(t, t.TempDir(), map[string]any{"burstWindow": "12h"})}, "neither overrides the other"},
		"min actors conflict":   {[]string{"ranking", "train", "--db", db, "--min-actors", "2", "--config", writeRankingConfig(t, t.TempDir(), map[string]any{"minActors": 3})}, "neither overrides the other"},
		"actor share bounds":    {[]string{"ranking", "train", "--db", db, "--actor-share", "1"}, "actor share must be off or within"},
		"watch guard needs it":  {[]string{"watch", "--db", db, "--ranking-burst-window", "off"}, "requires --ranking"},
	} {
		_, stderr, code := runCLI(t, tc.args...)
		if code != 2 || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: exit %d, stderr %q, want %q", name, code, stderr, tc.want)
		}
	}
	// The same declaration twice, or off in both places, is not a conflict.
	for _, args := range [][]string{
		{"ranking", "train", "--db", db, "--actor-share", "off", "--burst-window", "off", "--config", writeRankingConfig(t, t.TempDir(), map[string]any{"actorShare": "off", "burstWindow": "off"})},
		{"ranking", "train", "--db", db, "--actor-share", "0.4", "--config", writeRankingConfig(t, t.TempDir(), map[string]any{"actorShare": 0.40})},
		{"ranking", "status", "--db", db, "--ranking-event-key", key, "--config", writeRankingConfig(t, t.TempDir(), map[string]any{"eventKey": key})},
	} {
		if _, stderr, code := runCLI(t, args...); code != 0 {
			t.Errorf("%v: exit %d %s", args, code, stderr)
		}
	}
}

// Scoring a sealed log without a declared key checks only the hash chain;
// that is said on stderr, never done silently. An explicit off is a
// declaration and is not warned about.
func TestScoringWarnsWhenTheLogsMACsAreNotChecked(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "rank.db")
	key := writeRankingKey(t, dir, 0o600)
	out, stderr, code := runCLI(t, "incidents", "--file", replayFixture, "--db", db, "--ranking", "--ranking-event-key", key, "-o", "json")
	var r rankedReportJSON
	if code != 0 || json.Unmarshal([]byte(out), &r) != nil || len(r.Incidents) == 0 {
		t.Fatalf("exit %d %s", code, stderr)
	}
	if _, stderr, code = runCLI(t, "incidents", "feedback", "--db", db, "--id", r.Incidents[0].ID, "--label", "noise", "--actor", "alice", "--ranking-event-key", key); code != 0 {
		t.Fatalf("feedback with the key: %s", stderr)
	}
	const warning = "its MACs were not checked"
	for _, tc := range []struct {
		name string
		args []string
		warn bool
	}{
		{"no key declared", nil, true},
		{"explicit off", []string{"--ranking-event-key", "off"}, false},
		{"off in the config", []string{"--config", writeRankingConfig(t, t.TempDir(), map[string]any{"eventKey": "off"})}, false},
		{"key declared", []string{"--ranking-event-key", key}, false},
	} {
		args := append([]string{"incidents", "--file", replayFixture, "--db", db, "--ranking", "-o", "json"}, tc.args...)
		_, stderr, code := runCLI(t, args...)
		if code != 0 || strings.Contains(stderr, warning) != tc.warn {
			t.Errorf("%s: exit %d, warned %v, want %v: %s", tc.name, code, strings.Contains(stderr, warning), tc.warn, stderr)
		}
		if tc.warn && !strings.Contains(stderr, "--ranking-event-key off") {
			t.Errorf("%s: the warning must say how to declare off: %s", tc.name, stderr)
		}
	}
}

// A recovery without --reason records who ran it, as promote and rollback
// do.
func TestRankingRecoverDefaultReasonNamesTheRequester(t *testing.T) {
	db := trainedRankingDB(t)
	if _, stderr, code := runCLI(t, "ranking", "recover", "--db", db, "--yes"); code != 0 {
		t.Fatalf("recover: %s", stderr)
	}
	out, _, code := runCLI(t, "ranking", "status", "--db", db, "-o", "json")
	var status struct {
		Integrity incidentstore.RankingLedgerReport `json:"integrity"`
	}
	if code != 0 || json.Unmarshal([]byte(out), &status) != nil || len(status.Integrity.History) == 0 {
		t.Fatalf("status %d %s", code, out)
	}
	last := status.Integrity.History[len(status.Integrity.History)-1]
	if want := "recovered by " + remediation.LocalRequester(); last.Kind != incidentstore.EventRecover || last.Reason != want {
		t.Fatalf("last event %s %q, want recover %q", last.Kind, last.Reason, want)
	}
}
