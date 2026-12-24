// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/monitor"
)

// hostileText holds C1 controls (CSI, NEL, OSC), DEL and every bidi or
// direction mark a terminal or a viewer would act on.
const hostileText = "payload\u009b31m\u0085\u009d0;title\u007f \u202a\u202b\u202c\u202d\u202e \u2066\u2067\u2068\u2069 \u200e\u200f\u061c end"

var hostileRunes = []rune{0x9b, 0x85, 0x9d, 0x7f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x200e, 0x200f, 0x061c}

func assertNoHostileRunes(t *testing.T, what, out string) {
	t.Helper()
	for _, r := range hostileRunes {
		if strings.ContainsRune(out, r) {
			t.Fatalf("%s writes U+%04X raw: %q", what, r, out)
		}
	}
}

func hostileReport() domain.Report {
	return domain.Report{SchemaVersion: domain.Version, Cluster: "c", Namespace: "shop", Status: "complete",
		Findings: []domain.Finding{{ID: "f1", Analyzer: "pod.crash-loop", Severity: "warning", Resource: domain.ResourceRef{Kind: "Pod", Namespace: "shop", Name: "web"}, Explanation: hostileText}}}
}

func TestReportJSONEscapesC1AndBidiCharacters(t *testing.T) {
	var out bytes.Buffer
	if err := render(&out, hostileReport(), "json", "scan", false); err != nil {
		t.Fatal(err)
	}
	assertNoHostileRunes(t, "-o json", out.String())
	if !strings.Contains(out.String(), `\u202e`) || !strings.Contains(out.String(), `\u009b`) {
		t.Fatalf("expected \\uXXXX escapes, got %s", out.String())
	}
	var back domain.Report
	if err := json.Unmarshal(out.Bytes(), &back); err != nil || back.Findings[0].Explanation != hostileText {
		t.Fatalf("escaping must not change the decoded data: %v %q", err, back.Findings[0].Explanation)
	}
}

func TestReportYAMLEncodesC1AndBidiCharacters(t *testing.T) {
	var out bytes.Buffer
	if err := render(&out, hostileReport(), "yaml", "scan", false); err != nil {
		t.Fatalf("-o yaml must not fail on control characters: %v", err)
	}
	assertNoHostileRunes(t, "-o yaml", out.String())
	if !strings.Contains(out.String(), `\u202e`) {
		t.Fatalf("expected a visible escape, got %s", out.String())
	}
}

func TestWatchNDJSONEscapesC1AndBidiCharacters(t *testing.T) {
	for _, format := range []string{"json", "yaml"} {
		var out bytes.Buffer
		if err := renderSample(&out, monitor.Sample{SchemaVersion: domain.Version, Sequence: 1, Report: hostileReport()}, format); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		assertNoHostileRunes(t, "watch -o "+format, out.String())
	}
}
