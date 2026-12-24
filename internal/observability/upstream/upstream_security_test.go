// Adversarial test fixtures used to validate LLM response safety.
// Payloads are synthetic and must never be executed.

package upstream

import (
	"strings"
	"testing"
)

func TestReasonNeverEchoesSecretsControlsOrWholeBodies(t *testing.T) {
	token := "glsa_0123456789abcdef"
	body := []byte(`{"message":"bad token Bearer ` + token + `\u001b[2J\u202e","stack":"` + strings.Repeat("y", 500) + `"}`)
	got := Reason(body, Secrets(map[string]string{"Authorization": "Bearer " + token})...)
	if strings.Contains(got, token) || strings.ContainsAny(got, "\u001b\u202e") || len(got) > 120 || strings.Contains(got, "yyyy") {
		t.Fatalf("unsafe reason %q", got)
	}
	if !strings.Contains(got, "bad token") {
		t.Fatalf("the reason should keep the message, got %q", got)
	}
	// A body that is not JSON is cut to its first line and 120 bytes.
	if got := Reason([]byte("<html>" + strings.Repeat("z", 400) + token)); len(got) > 120 || strings.Contains(got, "0123456789abcdef") {
		t.Fatalf("non-JSON body not cut: %q", got)
	}
	plain := Reason([]byte("\n\nparse error at line 1\nsecond line "+token+"\n"), token)
	if plain != "parse error at line 1" {
		t.Fatalf("plain-text body: %q", plain)
	}
	if err := Error("grafana", 401, body, token); !strings.Contains(err.Error(), "HTTP 401") || strings.Contains(err.Error(), token) {
		t.Fatalf("Error = %v", err)
	}
}
