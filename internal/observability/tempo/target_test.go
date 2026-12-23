package tempo

import "testing"

func TestTargetQuery(t *testing.T) {
	cases := map[string][2]string{
		"pod":        {"Pod", `{resource.k8s.pod.name="api-7d9c8b6f5-x2k4p"}`},
		"deployment": {"Deployment", `{resource.k8s.deployment.name="api" || resource.k8s.pod.name=~"api-[a-z0-9]+-[a-z0-9]{5}" || resource.service.name="api"}`},
		"service":    {"Service", `{resource.service.name="api"}`},
	}
	names := map[string]string{"pod": "api-7d9c8b6f5-x2k4p", "deployment": "api", "service": "api"}
	for name, c := range cases {
		if got := TargetQuery(c[0], names[name]); got != c[1] {
			t.Errorf("%s: got %s, want %s", name, got, c[1])
		}
	}
}
