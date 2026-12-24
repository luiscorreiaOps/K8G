// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package evidence

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONWriterEscapesC1AndBidiWithoutChangingTheData(t *testing.T) {
	in := map[string]string{"k\u202e": "a\u0085b\u009bc\u200fd\u2066e\u061cf\u007f"}
	var buf bytes.Buffer
	if err := json.NewEncoder(JSONWriter(&buf)).Encode(in); err != nil {
		t.Fatal(err)
	}
	for _, r := range "\u202e\u0085\u009b\u200f\u2066\u061c\u007f" {
		if strings.ContainsRune(buf.String(), r) {
			t.Fatalf("U+%04X written raw: %q", r, buf.String())
		}
	}
	var back map[string]string
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil || back["k\u202e"] != in["k\u202e"] {
		t.Fatalf("decoded data changed: %v %q", err, back)
	}
}
