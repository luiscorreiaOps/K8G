package evidence

import (
	"strings"
	"testing"
)

func TestRedactLineReplacesKnownSecretShapesNotTheWholeLine(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"checkout: aws key AKIAABCDEFGHIJKLMNOP leaked in log", "[redacted:aws-access-key]"},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIB...", "[redacted:private-key-block]"},
		{"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U used", "[redacted:jwt]"},
		{"request had Authorization: Bearer abcdef1234567890ABCDEF failed", "[redacted:bearer-token]"},
		{"notify ops@example.com about this", "[redacted:email]"},
	}
	for _, c := range cases {
		got := RedactLine(c.in)
		if !strings.Contains(got, c.want) {
			t.Fatalf("input %q: expected redaction tag %q, got %q", c.in, c.want, got)
		}
		if strings.Contains(got, "AKIAABCDEFGHIJKLMNOP") || strings.Contains(got, "ops@example.com") {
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
