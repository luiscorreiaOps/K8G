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
	if strings.Count(q, " or ") != 3 {
		t.Fatalf("expected four branches joined by or: %s", q)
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
