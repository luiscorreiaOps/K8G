// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package localapi

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRespondEscapesC1AndBidiCharacters(t *testing.T) {
	rec := httptest.NewRecorder()
	respond(rec, 200, map[string]string{"explanation": "web\u202egnp.exe\u009b2J"})
	body := rec.Body.String()
	if strings.ContainsRune(body, '\u202e') || strings.ContainsRune(body, '\u009b') {
		t.Fatalf("API response carries raw control or bidi characters: %q", body)
	}
	if !strings.Contains(body, `\u202e`) {
		t.Fatalf("expected a \\u escape: %q", body)
	}
}
