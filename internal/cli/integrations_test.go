package cli

import (
	"strings"
	"testing"
)

// 'integrations list' shows the configured destinations first, then the
// others, each group by name.
func TestIntegrationsListConfiguredFirst(t *testing.T) {
	out, stderr, code := runCLI(t, "integrations", "list", "--notify-teams-webhook", "https://example.invalid/t", "--notify-jira-url", "https://example.invalid/j")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n")[1:] {
		got = append(got, strings.Fields(line)[0])
	}
	wantOrder(t, "destinations", got, []string{"jira", "teams", "pagerduty", "servicenow", "slack", "webhook"})
}
