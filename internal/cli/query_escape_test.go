package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode"
)

// A log line or label value from a backend must not reach the terminal as
// control or format characters, in either output format.
func TestRenderQueryResultEscapesControlAndFormatCharacters(t *testing.T) {
	line := "GET /\x1b]0;owned\x07 \u009b31m \u202etxt.exe\u200b"
	result := map[string]any{"streams": []any{map[string]any{"labels": map[string]string{"app\u202e": "x\u0085y"}, "line": line, "n": 1.5}}}
	for _, format := range []string{"json", "yaml"} {
		var out bytes.Buffer
		f := format
		if err := renderQueryResult(&out, &f, result); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		for _, r := range out.String() {
			if r != '\n' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf)) {
				t.Fatalf("%s: unsafe rune %U in %q", format, r, out.String())
			}
		}
		if format == "json" {
			var back map[string]any
			if err := json.Unmarshal(out.Bytes(), &back); err != nil {
				t.Fatal(err)
			}
			s := back["streams"].([]any)[0].(map[string]any)
			if s["line"] != line || s["labels"].(map[string]any)["app\u202e"] != "x\u0085y" {
				t.Fatalf("JSON data changed: %v", back)
			}
		} else if !strings.Contains(out.String(), `\u202etxt.exe`) || !strings.Contains(out.String(), `\x1b]0;owned\x07`) || !strings.Contains(out.String(), ": 1.5") {
			t.Fatalf("YAML does not show the escapes or lost data: %s", out.String())
		}
	}
}
