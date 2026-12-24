package evidence

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEscapeUnsafeMakesControlsVisible(t *testing.T) {
	for in, want := range map[string]string{
		"plain text é":        "plain text é",
		"\x1b]0;owned\x07":    `\x1b]0;owned\x07`,
		"a\u009b31mb":         `a\x9b31mb`,
		"user\u202etxt.exe":   `user\u202etxt.exe`,
		"zero\u200bwidth":     `zero\u200bwidth`,
		"tag\U000E0041":       `tag\U000e0041`,
		"bad\xffbyte":         `bad\xffbyte`,
		"line\u2028separator": `line\u2028separator`,
	} {
		if got := EscapeUnsafe(in); got != want {
			t.Errorf("EscapeUnsafe(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEscapeJSONKeepsDataAndHidesControls(t *testing.T) {
	v := map[string]any{"line": "x\x1b[2J\u0085\u009b\u009d\u202e\u200b\U000E0041\x7f y", "n": 1}
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got := EscapeJSON(raw)
	for _, r := range string(got) {
		if r != '\n' && unsafeRune(r) {
			t.Fatalf("unsafe rune %U left in %s", r, got)
		}
	}
	var back map[string]any
	if err := json.Unmarshal(got, &back); err != nil {
		t.Fatalf("escaped JSON does not parse: %v\n%s", err, got)
	}
	if back["line"] != v["line"] || !strings.Contains(string(got), `\u202e`) || !strings.Contains(string(got), "\n  ") {
		t.Fatalf("data or layout changed: %s", got)
	}
}
