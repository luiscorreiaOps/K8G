package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
)

// Teams delivers one formatted message per call to a Microsoft Teams
// incoming webhook (the classic "Connector"/"MessageCard" format), the same
// bounded delivery logic Webhook and Slack use. Microsoft has deprecated
// Office 365 Connectors in favor of Workflows-based webhooks, but existing
// Connector webhook URLs (the ones users already have configured) still
// accept this payload shape, and this project has no Teams workspace to
// validate against a newer format. Like Slack, the webhook URL carries its
// own secret, so no X-K8G-Signature header is sent.
type Teams struct {
	WebhookURL  string
	Client      *http.Client
	MaxAttempts int
}

func (t Teams) send(ctx context.Context, title, text, themeColor string) error {
	targetURL, err := validWebhookURL(t.WebhookURL)
	if err != nil {
		return err
	}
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
	color := "FFA500"
	if incident.Severity == "critical" {
		color = "FF0000"
	}
	return t.send(ctx, title, text, color)
}

func (t Teams) SendGuardianSignal(ctx context.Context, signal guardian.Signal) error {
	resource := "(no single resource)"
	if signal.Resource != nil {
		resource = fmt.Sprintf("%s/%s/%s", signal.Resource.Kind, signal.Resource.Namespace, signal.Resource.Name)
	}
	title := fmt.Sprintf("K8G Guardian signal: %s", signal.Category)
	text := fmt.Sprintf("**%s**: %s", resource, signal.Explanation)
	return t.send(ctx, title, text, "FFA500")
}

// SendTest delivers one real, clearly labeled message -- used by
// "k8g integrations test" to verify connectivity end-to-end without a real
// incident or Guardian signal existing first.
func (t Teams) SendTest(ctx context.Context) error {
	return t.send(ctx, "k8g integrations test", "This is a connectivity check, not a real incident or signal.", "36A64F")
}
