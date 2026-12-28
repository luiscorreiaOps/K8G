package evidence

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRedactLineReplacesKnownSecretShapesNotTheWholeLine(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"checkout: aws key AKIA" + "ABCDEFGHIJKLMNOP leaked in log", "[redacted:aws-access-key]"},
		{"-----BEGIN" + " RSA PRIVATE KEY-----\nMIIB...", "[redacted:private-key-block]"},
		{"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U used", "[redacted:jwt]"},
		{"request had Authorization: Bearer abcdef1234567890ABCDEF failed", "[redacted:bearer-token]"},
		{"notify ops@example.com about this", "[redacted:email]"},
	}
	for _, c := range cases {
		got := RedactLine(c.in)
		if !strings.Contains(got, c.want) {
			t.Fatalf("input %q: expected redaction tag %q, got %q", c.in, c.want, got)
		}
		if strings.Contains(got, "AKIA"+"ABCDEFGHIJKLMNOP") || strings.Contains(got, "ops@example.com") {
			t.Fatalf("expected the secret itself to be gone, got %q", got)
		}
	}
}

func TestRedactLinePreservesOrdinaryText(t *testing.T) {
	line := "checkout: panic: nil pointer dereference at handler.go:42"
	if got := RedactLine(line); got != line {
		t.Fatalf("expected an ordinary line untouched, got %q", got)
	}
}

func TestRedactLinesHandlesNilAndPreservesOrder(t *testing.T) {
	if RedactLines(nil) != nil {
		t.Fatal("expected nil in, nil out")
	}
	out := RedactLines([]string{"first ok@example.com", "second fine"})
	if len(out) != 2 || !strings.Contains(out[0], "[redacted:email]") || out[1] != "second fine" {
		t.Fatalf("unexpected result: %+v", out)
	}
}

func TestRedactLineRemovesGrafanaServiceAccountTokenAndKeepsTheRest(t *testing.T) {
	token := "glsa_" + "Xy12AbCdEfGhIjKlMnOpQrStUvWx_0a1b2c3d"
	line := "grafana datasource call with " + token + " returned 401"
	got, counts := RedactLineCounts(line)
	if strings.Contains(got, token) || strings.Contains(got, "Xy12AbCd") {
		t.Fatalf("token survived redaction: %q", got)
	}
	if want := "grafana datasource call with [redacted:grafana-service-account-token] returned 401"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if counts["grafana-service-account-token"] != 1 {
		t.Fatalf("unexpected counts: %v", counts)
	}
	if short := "the glsa_short prefix alone"; RedactLine(short) != short {
		t.Fatalf("a short glsa_ word should stay: %q", RedactLine(short))
	}
}

// Notes, logs and reports go through RedactLine, not only model egress, so
// it must catch the provider keys and credential shapes egress DLP knows.
func TestRedactLineCoversProviderKeysAndCredentialShapes(t *testing.T) {
	for _, tc := range []struct{ in, kind, secret string }{
		{"raised the limit; token=ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789 used", "provider-api-key", "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"},
		{"key sk-proj-abcdefghijklmnopqrstuvwx leaked", "provider-api-key", "sk-proj-abcdefghijklmnopqrstuvwx"},
		{"pushed with glpat-" + "abcdefghijklmnopqrst12", "provider-api-key", "glpat-" + "abcdefghijklmnopqrst12"},
		{"db at postgres://app:hunter2secret@db.internal:5432", "url-credentials", "hunter2secret"},
		{"set password=Sup3rS3cretValue on the pool", "secret-assignment", "Sup3rS3cretValue"},
		{"Authorization: Bearer abcdefghijklmnopqrstuvwxyz", "bearer-token", "abcdefghijklmnopqrstuvwxyz"},
	} {
		got := RedactLine(tc.in)
		if strings.Contains(got, tc.secret) || !strings.Contains(got, "[redacted:"+tc.kind+"]") {
			t.Errorf("RedactLine(%q) = %q, want the secret replaced by [redacted:%s]", tc.in, got, tc.kind)
		}
	}
	if got := RedactLine("the token expired after rotation"); got != "the token expired after rotation" {
		t.Fatalf("ordinary prose changed: %q", got)
	}
}

func TestSafeTextCapsBytes(t *testing.T) {
	for _, s := range []string{strings.Repeat("\xea", 600), strings.Repeat("é", 600), strings.Repeat("x", 600)} {
		if got := SafeText(s, 512); len(got) > 512 || !utf8.ValidString(got) {
			t.Fatalf("len %d valid %v", len(got), utf8.ValidString(got))
		}
	}
}
