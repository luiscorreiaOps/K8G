package prometheus

import (
	"strings"
	"testing"
)

func TestTargetQueryCoversEveryMetricConvention(t *testing.T) {
	q := TargetQuery("Deployment", "dev", "broker-dev")
	for _, want := range []string{
		`container_memory_working_set_bytes{namespace="dev",pod=~"broker-dev-[a-z0-9]+-[a-z0-9]{5}"}`,
		`container_memory_working_set_bytes{namespace="dev",pod_name=~"broker-dev-[a-z0-9]+-[a-z0-9]{5}"}`,
		`container_memory_working_set_bytes{k8s_namespace_name="dev",k8s_pod_name=~"broker-dev-[a-z0-9]+-[a-z0-9]{5}"}`,
		`k8s_pod_memory_working_set_bytes{k8s_namespace_name="dev",k8s_pod_name=~"broker-dev-[a-z0-9]+-[a-z0-9]{5}"}`,
	} {
		if !strings.Contains(q, want) {
			t.Errorf("query missing branch %s\nquery: %s", want, q)
		}
	}
	for _, label := range []string{"exported_job", "job", "service_name"} {
		if !strings.Contains(q, label+`="broker-dev"}[5m]`) {
			t.Errorf("query lacks the OpenTelemetry %s branch: %s", label, q)
		}
	}
	if strings.Count(q, " or ") != 6 {
		t.Fatalf("expected seven branches joined by or: %s", q)
	}
	if pod := TargetQuery("Pod", "dev", "broker-dev-1"); strings.Contains(pod, "http_server") {
		t.Fatalf("a Pod is never an OpenTelemetry service name: %s", pod)
	}
}

// A Pod name containing regex metacharacters must be escaped for PromQL's
// double-quoted string (a backslash written as \\).
func TestTargetQueryEscapesPodName(t *testing.T) {
	q := TargetQuery("Pod", "ns", "a.b")
	if !strings.Contains(q, `pod=~"a\\.b"`) {
		t.Fatalf("pod name not regex-escaped: %s", q)
	}
}
