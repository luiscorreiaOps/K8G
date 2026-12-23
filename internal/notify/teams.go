package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
)

// Teams delivers one MessageCard per call to a Microsoft Teams incoming
// webhook. Office 365 Connectors are deprecated in favor of Workflows, but
// existing Connector URLs still accept this format. The URL is the
// credential, so no X-K8G-Signature header is sent.
type Teams struct {
	WebhookURL  string
	Client      *http.Client
	MaxAttempts int
}

// send posts one MessageCard, its text cut to teamsTextBudget with a
// pointer to fullTextAt when it is longer.
func (t Teams) send(ctx context.Context, title, text, themeColor, fullTextAt string) error {
	targetURL, err := validWebhookURL(t.WebhookURL)
	if err != nil {
		return err
	}
	// The URL itself is the credential.
	if !credentialSafeURL(targetURL) {
		return errors.New("teams webhook URL must use https (plain http is accepted only for loopback hosts)")
	}
	title = truncateText(title, 256, fullTextAt)
	text = truncateText(text, teamsTextBudget, fullTextAt)
	body, err := json.Marshal(map[string]any{
		"@type":      "MessageCard",
		"@context":   "http://schema.org/extensions",
		"summary":    title,
		"themeColor": themeColor,
		"title":      title,
		"text":       text,
	})
	if err != nil {
		return err
	}
	return deliver(ctx, "teams", targetURL, t.Client, t.MaxAttempts, body, nil)
}

func (t Teams) SendIncident(ctx context.Context, incident domain.Incident) error {
	title := fmt.Sprintf("K8G incident: %s", incident.Severity)
	text := fmt.Sprintf("**%s/%s/%s** -- status: %s, %d finding(s)",
		incident.Resource.Kind, incident.Resource.Namespace, incident.Resource.Name, incident.Status, len(incident.FindingRefs))
	text += prioritySuffix(incident.Rank)
	color := "FFA500"
	if incident.Severity == "critical" {
		color = "FF0000"
	}
	return t.send(ctx, title, text, color, incidentPointer(incident.ID))
}

func (t Teams) SendGuardianSignal(ctx context.Context, signal guardian.Signal) error {
	resource := "(no single resource)"
	if signal.Resource != nil {
		resource = fmt.Sprintf("%s/%s/%s", signal.Resource.Kind, signal.Resource.Namespace, signal.Resource.Name)
	}
	title := fmt.Sprintf("K8G Guardian signal: %s", signal.Category)
	text := fmt.Sprintf("**%s**: %s", resource, signal.Explanation)
	return t.send(ctx, title, text, "FFA500", signalPointer(signal.ID))
}

// SendTest delivers a labeled test message for "k8g integrations test".
func (t Teams) SendTest(ctx context.Context) error {
	return t.send(ctx, "k8g integrations test", "This is a connectivity check, not a real incident or signal.", "36A64F", "")
}
