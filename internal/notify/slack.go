package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
)

// Slack delivers one formatted message per call to a Slack incoming
// webhook URL -- the second concrete example built on the same bounded
// delivery logic Webhook uses, matching the master spec's "no need to
// promise all providers on day one" (section 6.3): this is a thin,
// provider-specific formatter, not a new delivery mechanism. The webhook
// URL itself carries Slack's own secret; unlike Webhook, no
// X-K8G-Signature header is sent (Slack's incoming webhooks neither expect
// nor verify one).
type Slack struct {
	WebhookURL  string
	Client      *http.Client
	MaxAttempts int
}

func (s Slack) send(ctx context.Context, text string) error {
	targetURL, err := validWebhookURL(s.WebhookURL)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{
		"text": text,
		"blocks": []map[string]any{
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": text}},
		},
	})
	if err != nil {
		return err
	}
	return deliver(ctx, targetURL, s.Client, s.MaxAttempts, body, nil)
}

func (s Slack) SendIncident(ctx context.Context, incident domain.Incident) error {
	text := fmt.Sprintf(":rotating_light: *%s* incident on `%s/%s/%s` (status: %s, %d finding(s))",
		incident.Severity, incident.Resource.Kind, incident.Resource.Namespace, incident.Resource.Name, incident.Status, len(incident.FindingRefs))
	return s.send(ctx, text)
}

func (s Slack) SendGuardianSignal(ctx context.Context, signal guardian.Signal) error {
	resource := "(no single resource)"
	if signal.Resource != nil {
		resource = fmt.Sprintf("%s/%s/%s", signal.Resource.Kind, signal.Resource.Namespace, signal.Resource.Name)
	}
	text := fmt.Sprintf(":shield: Guardian *%s* signal on `%s`: %s", signal.Category, resource, signal.Explanation)
	return s.send(ctx, text)
}

// SendTest delivers one real, clearly labeled message -- used by
// "k8g integrations test" to verify connectivity end-to-end without a real
// incident or Guardian signal existing first.
func (s Slack) SendTest(ctx context.Context) error {
	return s.send(ctx, ":white_check_mark: k8g integrations test: connectivity check, not a real incident or signal")
}
