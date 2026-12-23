package notify

import "unicode/utf8"

// Per-destination text budgets, in bytes (so also in characters). Chat
// services reject an oversized message outright, and a 4xx is never
// retried, so text is cut to fit instead.
const (
	// slackTextBudget is Slack's limit for a section block's text.
	slackTextBudget = 3000
	// teamsTextBudget leaves room for the rest of the MessageCard under the
	// roughly 28 KB Teams accepts for a whole incoming webhook request.
	teamsTextBudget = 20000
	// pagerDutySummaryBudget is the Events API v2 limit for payload.summary.
	pagerDutySummaryBudget = 1024
)

// truncateText returns s unchanged when it fits in max bytes. Otherwise it
// cuts s on a rune boundary and appends a marker saying where the full
// text is, so the result is at most max bytes and the same input always
// gives the same output.
func truncateText(s string, max int, fullTextAt string) string {
	if len(s) <= max {
		return s
	}
	marker := " [truncated; full text: " + fullTextAt + "]"
	if len(marker) >= max {
		marker = " [truncated]"
	}
	cut := max - len(marker)
	if cut < 0 {
		cut = 0
	}
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}

// signalPointer is where the full text of a truncated Guardian signal is:
// the signal K8G wrote to its own output, found by its ID.
func signalPointer(id string) string {
	return "guardian signal " + id + " in the K8G output"
}

// incidentPointer is where the full record of an incident is.
func incidentPointer(id string) string {
	return "k8g incidents show --id " + id
}
