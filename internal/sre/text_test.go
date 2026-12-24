package sre

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCleanNote(t *testing.T) {
	cases := map[string]string{
		"rolled back\n\tthe   deploy":   "rolled back the deploy",
		"red \x1b[31mALERT\x1b[0m":      "red [31mALERT[0m",
		"abc\u202edcba":                 "abcdcba",
		"nul\x00byte":                   "nulbyte",
		"bad \xff utf8":                 "bad utf8",
		"  ":                            "",
		"line\u2028separator\u2029para": "line separator para",
	}
	for in, want := range cases {
		if got := CleanNote(in); got != want {
			t.Errorf("CleanNote(%q) = %q, want %q", in, got, want)
		}
	}
	long := CleanNote(strings.Repeat("é", MaxNoteRunes+50))
	if utf8.RuneCountInString(long) != MaxNoteRunes {
		t.Fatalf("not capped: %d", utf8.RuneCountInString(long))
	}
}

func TestCleanNoteRedactsHiddenSecrets(t *testing.T) {
	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	for _, in := range []string{
		"key " + secret,
		"key AKIA\u200bIOSFODNN7\u200dEXAMPLE", // zero-width characters inside the secret
		"Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
	} {
		got := CleanNote(in)
		if strings.Contains(got, secret) || strings.Contains(got, "abcdefghijklmnopqrstuvwxyz0123456789") || !strings.Contains(got, "[redacted") {
			t.Errorf("CleanNote(%q) = %q", in, got)
		}
	}
}

func TestValidIncidentID(t *testing.T) {
	for _, ok := range []string{strings.Repeat("a1", 32), "inc-1", "sentry:123", "A.b_c"} {
		if err := ValidIncidentID(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-x", "a b", "a;DROP TABLE", "a'", "a/../b", "a\x00", "é", strings.Repeat("a", MaxIncidentID+1)} {
		if ValidIncidentID(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidateIdentity(t *testing.T) {
	for _, ok := range []string{"alice", "os:alice", "team:payments", "alice@example.com", "a.b_c+d-e/f=g",
		"inboxapp-oncall-team", "fluxapp-platform", "alice@example.com:oncall", "task_test_owners"} {
		if err := ValidateIdentity("owner", ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "k8g", "K8G:watch", "system:x", "a b", "alice\u202e", "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789",
		"xoxb-" + "1234567890abcdef", "sk_live_" + "abcdefghij0123", strings.Repeat("a", MaxIdentityRunes+1)} {
		if ValidateIdentity("owner", bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
