package jaeger

import "testing"

func TestTargetTags(t *testing.T) {
	if got := TargetTags("Deployment", "api"); len(got) != 1 || got["k8s.deployment.name"] != "api" {
		t.Fatalf("Deployment tags = %v", got)
	}
	if got := TargetTags("Pod", "api-x"); got["k8s.pod.name"] != "api-x" {
		t.Fatalf("Pod tags = %v", got)
	}
	if got := TargetTags("Service", "api"); got != nil {
		t.Fatalf("Service has no semantic-convention attribute; tags must be nil, got %v", got)
	}
}
