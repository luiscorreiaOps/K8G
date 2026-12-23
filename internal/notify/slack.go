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

// Slack delivers one formatted message per call to a Slack incoming
// webhook, using the same delivery logic as Webhook. The URL is the
// credential, so no X-K8G-Signature header is sent.
type Slack struct {
	WebhookURL  string
	Client      *http.Client
	MaxAttempts int
}

// send posts text, cut to slackTextBudget with a pointer to fullTextAt
// when it is longer.
func (s Slack) send(ctx context.Context, text, fullTextAt string) error {
	targetURL, err := validWebhookURL(s.WebhookURL)
	if err != nil {
		return err
	}
	// The URL itself is the credential.
	if !credentialSafeURL(targetURL) {
		return errors.New("slack webhook URL must use https (plain http is accepted only for loopback hosts)")
	}
	text = truncateText(text, slackTextBudget, fullTextAt)
	body, err := json.Marshal(map[string]any{
		"text": text,
		"blocks": []map[string]any{
			{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": text}},
		},
	})
	if err != nil {
		return err
	}
	return deliver(ctx, "slack", targetURL, s.Client, s.MaxAttempts, body, nil)
}

// prioritySuffix describes a learned ranking priority for chat messages; it
// is empty unless ranking attached one, so default messages are unchanged.
func prioritySuffix(rank *domain.Rank) string {
	if rank == nil {
		return ""
	}
	return fmt.Sprintf(", priority %.2f (ranking model v%d, advisory)", rank.Score, rank.ModelVersion)
}

func (s Slack) SendIncident(ctx context.Context, incident domain.Incident) error {
	text := fmt.Sprintf(":rotating_light: *%s* incident on `%s/%s/%s` (status: %s, %d finding(s))",
		incident.Severity, incident.Resource.Kind, incident.Resource.Namespace, incident.Resource.Name, incident.Status, len(incident.FindingRefs))
	text += prioritySuffix(incident.Rank)
	return s.send(ctx, text, incidentPointer(incident.ID))
}

func (s Slack) SendGuardianSignal(ctx context.Context, signal guardian.Signal) error {
	resource := "(no single resource)"
	if signal.Resource != nil {
		resource = fmt.Sprintf("%s/%s/%s", signal.Resource.Kind, signal.Resource.Namespace, signal.Resource.Name)
	}
	text := fmt.Sprintf(":shield: Guardian *%s* signal on `%s`: %s", signal.Category, resource, signal.Explanation)
	return s.send(ctx, text, signalPointer(signal.ID))
}

// SendTest delivers a labeled test message for "k8g integrations test".
func (s Slack) SendTest(ctx context.Context) error {
	return s.send(ctx, ":white_check_mark: k8g integrations test: connectivity check, not a real incident or signal", "")
}
