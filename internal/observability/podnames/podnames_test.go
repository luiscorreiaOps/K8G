package podnames

import (
	"regexp"
	"testing"
)

func TestPatternMatchesOwnedPodsOnly(t *testing.T) {
	cases := []struct {
		kind, name string
		match      []string
		noMatch    []string
	}{
		{"Deployment", "broker-dev", []string{"broker-dev-6754cb9cd8-m8l8j", "broker-dev-5d4f8b9c7-abcde"}, []string{"broker-dev", "broker-dev-worker-6754cb9cd8-m8l8j", "other-broker-dev-6754cb9cd8-m8l8j"}},
		{"Deployment", "broker", []string{"broker-6754cb9cd8-m8l8j"}, []string{"broker-dev-6754cb9cd8-m8l8j"}},
		{"StatefulSet", "vault", []string{"vault-0", "vault-12"}, []string{"vault", "vault-agent-0", "vault-0x"}},
		{"DaemonSet", "node-exporter", []string{"node-exporter-x7k2p"}, []string{"node-exporter-x7k2p-extra"}},
		{"Job", "vault-snapshot-29963700", []string{"vault-snapshot-29963700-588pn"}, []string{"vault-snapshot-29963700"}},
		{"CronJob", "vault-snapshot", []string{"vault-snapshot-29963700-588pn"}, []string{"vault-snapshot-588pn", "vault-snapshot-abc-588pn"}},
		{"ReplicaSet", "broker-dev-6754cb9cd8", []string{"broker-dev-6754cb9cd8-m8l8j"}, []string{"broker-dev-6754cb9cd8"}},
		{"Pod", "broker-dev-6754cb9cd8-m8l8j", []string{"broker-dev-6754cb9cd8-m8l8j"}, []string{"broker-dev-6754cb9cd8-m8l8jx"}},
		{"Service", "a.b", []string{"a.b"}, []string{"aXb"}},
	}
	for _, c := range cases {
		re := regexp.MustCompile("^(?:" + Pattern(c.kind, c.name) + ")$")
		for _, n := range c.match {
			if !re.MatchString(n) {
				t.Errorf("%s/%s: pattern %q should match %q", c.kind, c.name, re, n)
			}
		}
		for _, n := range c.noMatch {
			if re.MatchString(n) {
				t.Errorf("%s/%s: pattern %q must not match %q", c.kind, c.name, re, n)
			}
		}
	}
}

func TestOTelAttribute(t *testing.T) {
	for kind, want := range map[string]string{"Pod": "k8s.pod.name", "Deployment": "k8s.deployment.name", "StatefulSet": "k8s.statefulset.name", "CronJob": "k8s.cronjob.name", "Service": ""} {
		if got := OTelAttribute(kind); got != want {
			t.Errorf("OTelAttribute(%s) = %q, want %q", kind, got, want)
		}
	}
}
