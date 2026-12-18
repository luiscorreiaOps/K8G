package connectivity

import "testing"

func TestParseResultLineReachable(t *testing.T) {
	status, detail := ParseResultLine("k8g-probe-result:reachable:bash-devtcp\n")
	if status != StatusReachable || detail != "bash-devtcp" {
		t.Fatalf("got status=%q detail=%q", status, detail)
	}
}

func TestParseResultLineTakesLastMatchingLine(t *testing.T) {
	output := "bash: warning: something\nk8g-probe-result:timeout:bash-devtcp\nk8g-probe-result:refused:nc\n"
	status, detail := ParseResultLine(output)
	if status != StatusRefused || detail != "nc" {
		t.Fatalf("got status=%q detail=%q, want refused/nc", status, detail)
	}
}

func TestParseResultLineUnrecognizedStatusIsInconclusive(t *testing.T) {
	status, _ := ParseResultLine("k8g-probe-result:not-a-real-status:oops\n")
	if status != StatusInconclusive {
		t.Fatalf("got status=%q, want inconclusive", status)
	}
}

func TestParseResultLineNoMatchIsInconclusive(t *testing.T) {
	status, _ := ParseResultLine("sh: nc: command not found\n")
	if status != StatusInconclusive {
		t.Fatalf("got status=%q, want inconclusive", status)
	}
}

func TestParseResultLineEmptyOutputIsInconclusive(t *testing.T) {
	status, _ := ParseResultLine("")
	if status != StatusInconclusive {
		t.Fatalf("got status=%q, want inconclusive", status)
	}
}

func TestFormatResultLineRoundTrips(t *testing.T) {
	line := FormatResultLine(StatusReachable, "python3")
	status, detail := ParseResultLine(line)
	if status != StatusReachable || detail != "python3" {
		t.Fatalf("round-trip failed: line=%q status=%q detail=%q", line, status, detail)
	}
}

func TestFormatResultLineStripsEmbeddedNewlines(t *testing.T) {
	line := FormatResultLine(StatusError, "line one\nline two")
	if strContains(line, "\n") {
		t.Fatalf("expected no embedded newline in %q", line)
	}
}

func TestSplitHostPortValid(t *testing.T) {
	host, port, err := SplitHostPort("10.0.0.5:5432")
	if err != nil || host != "10.0.0.5" || port != "5432" {
		t.Fatalf("got host=%q port=%q err=%v", host, port, err)
	}
}

func TestSplitHostPortValidDNSName(t *testing.T) {
	host, port, err := SplitHostPort("my-svc.my-ns.svc.cluster.local:443")
	if err != nil || host != "my-svc.my-ns.svc.cluster.local" || port != "443" {
		t.Fatalf("got host=%q port=%q err=%v", host, port, err)
	}
}

func TestSplitHostPortRejectsMissingPort(t *testing.T) {
	if _, _, err := SplitHostPort("10.0.0.5"); err == nil {
		t.Fatal("expected error for missing port")
	}
}

func TestSplitHostPortRejectsNonNumericPort(t *testing.T) {
	if _, _, err := SplitHostPort("10.0.0.5:http"); err == nil {
		t.Fatal("expected error for non-numeric port")
	}
}

func TestSplitHostPortRejectsOutOfRangePort(t *testing.T) {
	if _, _, err := SplitHostPort("10.0.0.5:99999"); err == nil {
		t.Fatal("expected error for out-of-range port")
	}
}

func TestSplitHostPortRejectsInjectionAttempt(t *testing.T) {
	cases := []string{
		"10.0.0.5 ; rm -rf /:80",
		"10.0.0.5\n/bin/sh:80",
		"/etc/passwd:80",
	}
	for _, c := range cases {
		if _, _, err := SplitHostPort(c); err == nil {
			t.Fatalf("expected error for suspicious host %q", c)
		}
	}
}

func strContains(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
