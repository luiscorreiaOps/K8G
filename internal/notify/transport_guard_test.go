package notify

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

type dialRecorder struct{ used bool }

func (d *dialRecorder) RoundTrip(*http.Request) (*http.Response, error) {
	d.used = true
	return nil, errors.New("no connection may be opened")
}

// TestEveryDestinationRefusesPlainHTTPOffLoopback pins the transport rule
// of every outbound notification: what they send is cluster data, signed
// or carrying credentials, so a plain http URL to a host other than
// loopback is refused before any connection is opened. A new destination
// belongs in this list.
func TestEveryDestinationRefusesPlainHTTPOffLoopback(t *testing.T) {
	const plain = "http://192.0.2.10"
	senders := map[string]func(*http.Client) error{
		"webhook": func(c *http.Client) error {
			return Webhook{URL: plain + "/hook", Secret: []byte("0123456789abcdef"), Client: c}.SendTest(context.Background())
		},
		"slack": func(c *http.Client) error {
			return Slack{WebhookURL: plain + "/slack", Client: c}.SendTest(context.Background())
		},
		"teams": func(c *http.Client) error {
			return Teams{WebhookURL: plain + "/teams", Client: c}.SendTest(context.Background())
		},
		"jira": func(c *http.Client) error {
			return Jira{BaseURL: plain, Project: "T", Credentials: "a@b.c:token", Client: c}.SendTest(context.Background())
		},
		"servicenow": func(c *http.Client) error {
			s := &ServiceNow{InstanceURL: plain, Credentials: "user:password", Client: c}
			return s.SendTest(context.Background())
		},
		"pagerduty": func(c *http.Client) error {
			return PagerDuty{RoutingKey: "0123456789abcdef0123456789abcdef", EventsURL: plain + "/v2/enqueue", Client: c}.SendTest(context.Background())
		},
	}
	for name, send := range senders {
		rec := &dialRecorder{}
		err := send(&http.Client{Transport: rec})
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Errorf("%s: plain http off loopback must be refused naming https, got %v", name, err)
		}
		if rec.used {
			t.Errorf("%s: a connection was attempted before the URL was refused", name)
		}
	}
	if _, err := CheckWebhookURL("http://127.0.0.1:9/hook"); err != nil {
		t.Errorf("plain http to loopback must stay accepted: %v", err)
	}
}
