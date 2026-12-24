// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// hostileCaseTexts are notes a person (or a script) could pass.
var hostileCaseTexts = map[string]string{
	"ansi":       "fixed \x1b[2J\x1b[31mERASED\x1b]8;;http://evil.example\x07link\x1b]8;;\x07 done",
	"bidi":       "rollback \u202eexe.tnemyap\u202c ok \u2066hidden\u2069",
	"nul":        "before\x00after\x00",
	"newlines":   "line one\r\n[K8G] cases show  forged header\nline three",
	"secret":     "rotated key AKIA" + "IOSFODNN7EXAMPLE and Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlc2lnbmF0dXJl",
	"zero-width": "token ghp_" + "abcdefghij\u200bklmnopqrstuvwxyz0123456789",
	"long":       strings.Repeat("A", 50000),
	"c1":         "next\u0085line \u009b31mred",
}

// forbidden are byte sequences no rendered case may contain.
var forbidden = []string{"\x1b", "\x00", "\u202e", "\u202c", "\u2066", "\u2069", "\u200b", "\u0085", "\u009b", "\r",
	"IOSFODNN7EXAMPLE", "c2lnbmF0dXJlc2lnbmF0dXJl", "klmnopqrstuvwxyz0123456789"}

func checkRendered(t *testing.T, what, out string) {
	t.Helper()
	for _, f := range forbidden {
		if strings.Contains(out, f) {
			t.Errorf("%s contains %q:\n%q", what, f, out)
		}
	}
}

func TestCasesHostileNotesAreCleanedInShow(t *testing.T) {
	db, id := casesDB(t)
	for name, text := range hostileCaseTexts {
		if _, stderr, code := runCLI(t, "cases", "note", "--db", db, "--id", id, "--actor", "alice", "--text", text); code != 0 {
			t.Fatalf("%s: exit %d %s", name, code, stderr)
		}
	}
	text, _, code := runCLI(t, "cases", "show", "--db", db, "--id", id)
	if code != 0 {
		t.Fatal(text)
	}
	checkRendered(t, "cases show", text)
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "[K8G]") {
			t.Fatalf("a note forged a header line: %q", line)
		}
	}
	raw, _, code := runCLI(t, "cases", "show", "--db", db, "--id", id, "-o", "json")
	if code != 0 {
		t.Fatal(raw)
	}
	checkRendered(t, "cases show -o json", raw)
	var c sre.Case
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	notes := 0
	for _, e := range c.Timeline {
		if e.Kind != sre.KindNoted {
			continue
		}
		notes++
		checkRendered(t, "decoded note", e.Note)
		if utf8.RuneCountInString(e.Note) > sre.MaxNoteRunes || strings.ContainsAny(e.Note, "\n\t") {
			t.Errorf("note not bounded to one line: %d runes", utf8.RuneCountInString(e.Note))
		}
	}
	if notes != len(hostileCaseTexts) {
		t.Fatalf("expected %d notes, got %d", len(hostileCaseTexts), notes)
	}
	report, _, _ := runCLI(t, "incidents", "report", "--db", db, "--id", id)
	checkRendered(t, "incidents report", report)
}

func TestCasesHostileOwnersAndActorsAreRefused(t *testing.T) {
	db, id := casesDB(t)
	for _, who := range []string{
		"alice\x1b[31m", "al\u202eice", "bob\x00", "team payments", "аlice", // Cyrillic a
		strings.Repeat("o", 500), "k8g", "System:lifecycle", "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789", "",
	} {
		_, stderr, code := runCLI(t, "cases", "assign", "--db", db, "--id", id, "--actor", "alice", "--owner", who)
		if code != 2 {
			t.Errorf("owner %q: exit %d", who, code)
		}
		checkRendered(t, "error", stderr)
		if who == "" {
			continue
		}
		// An actor is cleaned the way 'incidents feedback' cleans it
		// (control and format characters dropped, length capped), then
		// must pass the same character rule; either way nothing hostile is
		// recorded or printed.
		out, stderr, code := runCLI(t, "cases", "note", "--db", db, "--id", id, "--actor", who, "--text", "x")
		if code != 0 && code != 2 {
			t.Errorf("actor %q: exit %d", who, code)
		}
		checkRendered(t, "note output", out+stderr)
	}
	raw, _, _ := runCLI(t, "cases", "show", "--db", db, "--id", id, "-o", "json")
	var c sre.Case
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	for _, e := range c.Timeline {
		if !e.Observed() && sre.ValidateIdentity("actor", e.Actor) != nil {
			t.Errorf("recorded actor %q does not pass the rule", e.Actor)
		}
	}
	t.Setenv("K8G_ACTOR", "eve\x1b]0;title\x07")
	if _, stderr, code := runCLI(t, "cases", "note", "--db", db, "--id", id, "--text", "x"); code != 2 {
		t.Errorf("hostile K8G_ACTOR accepted: %s", stderr)
	}
}

// Rows written behind K8G's back (no write-side cleaning) are cleaned
// again when read.
func TestCasesRowsWrittenOutsideK8GAreCleanedOnRead(t *testing.T) {
	db, id := casesDB(t)
	for name, text := range hostileCaseTexts {
		execSQL(t, db, `INSERT INTO incident_case_events (incident_id, at, kind, origin, actor, recorded_by, owner, note, still_observed, onset, cluster, namespace, resource, prev_hash, hash)
			VALUES (?, '2026-12-24T10:00:00.000000000Z', 'assigned', 'human', ?, ?, ?, ?, 0, '', '', '', '', X'', X'')`, id, text, text, text, name+" "+text)
	}
	for _, args := range [][]string{
		{"cases", "show", "--db", db, "--id", id},
		{"cases", "show", "--db", db, "--id", id, "-o", "json"},
		{"cases", "list", "--db", db},
		{"cases", "list", "--db", db, "-o", "yaml"},
		{"incidents", "report", "--db", db, "--id", id},
		{"incidents", "report", "--db", db, "--id", id, "-o", "json"},
	} {
		out, stderr, code := runCLI(t, args...)
		if code != 0 {
			t.Fatalf("%v: exit %d %s", args, code, stderr)
		}
		checkRendered(t, strings.Join(args[:2], " "), out)
	}
	// The forged rows break the chain, and verify says where.
	out, _, code := runCLI(t, "cases", "verify", "--db", db, "-o", "json")
	if code != 1 || !strings.Contains(out, `"verified": false`) {
		t.Fatalf("verify: %d %s", code, out)
	}
}
