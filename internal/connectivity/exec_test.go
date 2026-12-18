package connectivity

import (
	"context"
	"testing"
)

func TestFormatExecQueryRoundTrips(t *testing.T) {
	query := FormatExecQuery("default", "my-pod", "app", "10.0.0.5:5432")
	ns, pod, container, hostPort, err := parseExecQuery(query)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ns != "default" || pod != "my-pod" || container != "app" || hostPort != "10.0.0.5:5432" {
		t.Fatalf("got ns=%q pod=%q container=%q hostPort=%q", ns, pod, container, hostPort)
	}
}

func TestParseExecQueryRejectsMissingArrow(t *testing.T) {
	if _, _, _, _, err := parseExecQuery("default/my-pod/app"); err == nil {
		t.Fatal("expected error for missing ->")
	}
}

func TestParseExecQueryRejectsMissingParts(t *testing.T) {
	cases := []string{
		"default/my-pod->10.0.0.5:5432",
		"default->10.0.0.5:5432",
		"//->10.0.0.5:5432",
	}
	for _, c := range cases {
		if _, _, _, _, err := parseExecQuery(c); err == nil {
			t.Fatalf("expected error for query %q", c)
		}
	}
}

func TestExecProbeQueryRejectsMalformedQueryBeforeAnyNetworkCall(t *testing.T) {
	p := ExecProbe{} // no Config/Clientset: must error before using either
	if _, err := p.Query(context.Background(), "not-a-valid-query", 1); err == nil {
		t.Fatal("expected error for malformed query")
	}
}

func TestExecProbeQueryRejectsMalformedHostPortBeforeAnyNetworkCall(t *testing.T) {
	p := ExecProbe{} // no Config/Clientset: must error before using either
	query := FormatExecQuery("default", "my-pod", "app", "not-a-host-port")
	if _, err := p.Query(context.Background(), query, 1); err == nil {
		t.Fatal("expected error for malformed host:port")
	}
}
