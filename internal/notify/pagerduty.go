package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
)

// PagerDutyEventsURL is the PagerDuty Events API v2 endpoint.
const PagerDutyEventsURL = "https://events.pagerduty.com/v2/enqueue"

// PagerDuty triggers PagerDuty alerts through the Events API v2. Each K8G
// incident or Guardian signal uses its own ID as the dedup key, so repeated
// deliveries of the same incident update one PagerDuty alert instead of
// opening new ones. The routing key is the integration's secret.
type PagerDuty struct {
	RoutingKey string
	// EventsURL overrides PagerDutyEventsURL (for example a regional or test
	// endpoint); empty uses the default.
	EventsURL   string
	Client      *http.Client
	MaxAttempts int
}

type pagerDutyPayload struct {
	Summary       string            `json:"summary"`
	Source        string            `json:"source"`
	Severity      string            `json:"severity"`
	Component     string            `json:"component,omitempty"`
	Group         string            `json:"group,omitempty"`
	Class         string            `json:"class,omitempty"`
	CustomDetails map[string]string `json:"custom_details,omitempty"`
}

type pagerDutyEvent struct {
	RoutingKey  string            `json:"routing_key"`
	EventAction string            `json:"event_action"`
	DedupKey    string            `json:"dedup_key"`
	Payload     *pagerDutyPayload `json:"payload,omitempty"`
}

func (p PagerDuty) send(ctx context.Context, dedupKey string, payload pagerDutyPayload, fullTextAt string) error {
	payload.Summary = truncateText(payload.Summary, pagerDutySummaryBudget, fullTextAt)
	return p.post(ctx, pagerDutyEvent{EventAction: "trigger", DedupKey: dedupKey, Payload: &payload})
}

func (p PagerDuty) post(ctx context.Context, event pagerDutyEvent) error {
	if strings.TrimSpace(p.RoutingKey) == "" {
		return errors.New("pagerduty routing key is empty")
	}
	targetURL, err := CheckPagerDutyEventsURL(p.EventsURL)
	if err != nil {
		return err
	}
	event.RoutingKey = strings.TrimSpace(p.RoutingKey)
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	client := p.Client
	if client == nil {
		// The routing key is in the body, which 307/308 redirects resend.
		client = &http.Client{Timeout: 10 * time.Second, CheckRedirect: refuseRedirect}
	}
	return deliver(ctx, "pagerduty", targetURL, client, p.MaxAttempts, body, nil)
}

// CheckPagerDutyEventsURL validates an Events API endpoint override and
// returns the URL to use: empty means PagerDutyEventsURL. The routing key
// travels in the body, so the URL must be https, or http to a loopback
// host (a local receiver).
func CheckPagerDutyEventsURL(raw string) (string, error) {
	if raw == "" {
		raw = PagerDutyEventsURL
	}
	targetURL, err := validWebhookURL(raw)
	if err != nil {
		return "", errors.New("invalid pagerduty events URL")
	}
	if !credentialSafeURL(targetURL) {
		return "", errors.New("pagerduty events URL must use https (plain http is accepted only for loopback hosts)")
	}
	return targetURL, nil
}

// pagerDutySeverity maps K8G severities to the Events API's fixed set.
func pagerDutySeverity(s string) string {
	switch s {
	case "critical":
		return "critical"
	case "warning":
		return "warning"
	case "error":
		return "error"
	default:
		return "info"
	}
}

func (p PagerDuty) SendIncident(ctx context.Context, incident domain.Incident) error {
	r := incident.Resource
	return p.send(ctx, "k8g-incident-"+incident.ID, pagerDutyPayload{
		Summary:   fmt.Sprintf("%s incident on %s %s/%s (%s, %d finding(s))", incident.Severity, r.Kind, r.Namespace, r.Name, incident.Status, len(incident.FindingRefs)),
		Source:    fmt.Sprintf("k8g/%s", r.Namespace),
		Severity:  pagerDutySeverity(incident.Severity),
		Component: fmt.Sprintf("%s/%s", r.Kind, r.Name),
		Group:     r.Namespace,
		Class:     "k8g-incident",
		CustomDetails: map[string]string{
			"incidentID": incident.ID, "status": incident.Status, "cluster": r.Cluster,
		},
	}, incidentPointer(incident.ID))
}

// ResolveIncident resolves the alert SendIncident opened for incidentID.
func (p PagerDuty) ResolveIncident(ctx context.Context, incidentID string) error {
	return p.post(ctx, pagerDutyEvent{EventAction: "resolve", DedupKey: "k8g-incident-" + incidentID})
}

func (p PagerDuty) SendGuardianSignal(ctx context.Context, signal guardian.Signal) error {
	component, group := "", ""
	if signal.Resource != nil {
		component = fmt.Sprintf("%s/%s", signal.Resource.Kind, signal.Resource.Name)
		group = signal.Resource.Namespace
	}
	return p.send(ctx, "k8g-guardian-"+signal.ID, pagerDutyPayload{
		Summary:   fmt.Sprintf("Guardian %s: %s", signal.Category, signal.Explanation),
		Source:    "k8g/guardian",
		Severity:  "warning",
		Component: component,
		Group:     group,
		Class:     signal.Category,
	}, signalPointer(signal.ID))
}

// SendTest triggers one clearly labeled info alert for "k8g integrations
// test".
func (p PagerDuty) SendTest(ctx context.Context) error {
	// The Events API has no dry run: a trigger opens a real alert. Resolve
	// it at once under the same dedup key, so a connectivity check never
	// leaves an alert open or keeps paging whoever is on call. The resolve
	// is sent even when the trigger reports an error, since a trigger that
	// timed out may still have been accepted, and on a context of its own,
	// so an interrupt between the two does not leave the alert open.
	triggerErr := p.send(ctx, pagerDutyTestDedupKey, pagerDutyPayload{
		Summary:  "k8g integrations test: connectivity check, not a real incident; resolved at once",
		Source:   "k8g",
		Severity: "info",
		Class:    "k8g-test",
	}, "")
	resolveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pagerDutyResolveTimeout)
	defer cancel()
	resolveErr := p.post(resolveCtx, pagerDutyEvent{EventAction: "resolve", DedupKey: pagerDutyTestDedupKey})
	if triggerErr != nil {
		return triggerErr
	}
	if resolveErr != nil {
		return fmt.Errorf("test alert sent but not resolved; resolve %q in PagerDuty: %w", pagerDutyTestDedupKey, resolveErr)
	}
	return nil
}

// pagerDutyResolveTimeout bounds the resolve of the test alert, which
// does not end with the caller's context.
const pagerDutyResolveTimeout = 15 * time.Second

// pagerDutyTestDedupKey is the dedup key of the integrations test alert.
const pagerDutyTestDedupKey = "k8g-integrations-test"
