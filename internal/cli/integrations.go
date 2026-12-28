package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/spf13/cobra"
)

// integrationsCommand lists and tests notification destinations: list shows
// what the flags configure without network calls; test sends one labeled
// test message to each destination and reports the result per destination.
func integrationsCommand(out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "integrations", Short: "List and test configured notification destinations (webhook, Slack, Teams, PagerDuty, Jira, ServiceNow)",
		Long: `Check notification destinations before you rely on them. Give these
commands the same --notify-* flags you give 'k8g watch': 'integrations
list' shows which destinations the flags configure without contacting
anything, and 'integrations test' sends a test to each one.

Destinations: a generic webhook (optionally HMAC-signed), Slack, Microsoft
Teams, PagerDuty, Jira and ServiceNow. PagerDuty, Jira and ServiceNow
credentials are read from private files, never from the command line.`,
		Example: `# See which destinations a set of flags configures
k8g integrations list --notify-slack-webhook "$SLACK_WEBHOOK_URL"

# Send a test message to Slack and PagerDuty
k8g integrations test --notify-slack-webhook "$SLACK_WEBHOOK_URL" \
  --notify-pagerduty-routing-key-file ~/.config/k8g-tokens/pagerduty.key`}
	var webhookURL, webhookSecretFile, slackURL, teamsURL, pagerDutyKeyFile, pagerDutyEventsURL string
	var jiraURL, jiraProject, jiraIssueType, jiraCredentialsFile string
	var serviceNowOpts serviceNowOptions
	addFlags := func(cmd *cobra.Command) {
		cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "URL that receives JSON notifications by POST (https; plain http only to a loopback host)")
		cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "File whose trimmed contents HMAC-sign webhook deliveries (X-K8G-Signature)")
		cmd.Flags().StringVar(&slackURL, "notify-slack-webhook", "", "Slack incoming webhook URL")
		cmd.Flags().StringVar(&teamsURL, "notify-teams-webhook", "", "Microsoft Teams incoming webhook URL")
		addJiraFlags(cmd, &jiraURL, &jiraProject, &jiraIssueType, &jiraCredentialsFile)
		addServiceNowFlags(cmd, &serviceNowOpts)
		cmd.Flags().StringVar(&pagerDutyKeyFile, "notify-pagerduty-routing-key-file", "", "Private file (0600) holding a PagerDuty Events API v2 routing key")
		cmd.Flags().StringVar(&pagerDutyEventsURL, "notify-pagerduty-events-url", "", "PagerDuty Events API v2 URL; empty is "+notify.PagerDutyEventsURL+" (EU accounts: https://events.eu.pagerduty.com/v2/enqueue). https, or http only to a loopback host")
	}
	list := &cobra.Command{Use: "list", Short: "Show which destinations the flags configure",
		Long: `Print a table of every destination type, whether the given --notify-*
flags configure it, and whether webhook deliveries are signed. Configured
destinations come first. Nothing is contacted and no file is read, so use
'integrations test' to check that a destination actually works.`,
		Example: `# Which destinations does this watch setup notify?
k8g integrations list --notify-slack-webhook "$SLACK_WEBHOOK_URL" \
  --notify-webhook https://hooks.example.com/k8g \
  --notify-webhook-secret-file ~/.config/k8g-tokens/webhook.secret

# With no flags, every destination shows as not configured
k8g integrations list`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			rows := integrationRows([]integrationRow{
				{"webhook", webhookURL != "", webhookURL != "" && webhookSecretFile != ""},
				{"slack", slackURL != "", false},
				{"teams", teamsURL != "", false},
				{"pagerduty", pagerDutyKeyFile != "", false},
				{"jira", jiraURL != "", false},
				{"servicenow", serviceNowOpts.url != "", false},
			})
			w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "DESTINATION\tCONFIGURED\tSIGNED")
			for _, r := range rows {
				fmt.Fprintf(w, "%s\t%v\t%v\n", r.name, r.configured, r.signed)
			}
			return w.Flush()
		}}
	addFlags(list)
	test := &cobra.Command{Use: "test", Short: "Send a test to every configured destination",
		Long: `Check every destination the --notify-* flags configure and print one JSON
result per destination, with the error when it failed.

Webhook, Slack and Teams receive one message marked as a test (the webhook
one signed when a secret file is given), and PagerDuty receives one info
alert marked as a test. Jira and ServiceNow only check the credentials and
access to the project or incident table; nothing is created there.

Exit code 1 means at least one destination failed; 2 means no destination
was configured or a credentials file could not be read.`,
		Example: `# Test Slack and Teams
k8g integrations test --notify-slack-webhook "$SLACK_WEBHOOK_URL" \
  --notify-teams-webhook "$TEAMS_WEBHOOK_URL"

# Test a signed webhook
k8g integrations test --notify-webhook https://hooks.example.com/k8g \
  --notify-webhook-secret-file ~/.config/k8g-tokens/webhook.secret

# Check Jira credentials and project access without creating an issue
k8g integrations test --notify-jira-url https://example.atlassian.net \
  --notify-jira-project OPS \
  --notify-jira-credentials-file ~/.config/k8g-tokens/jira.credentials`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if webhookURL == "" && slackURL == "" && teamsURL == "" && pagerDutyKeyFile == "" && jiraURL == "" && serviceNowOpts.url == "" {
				return fail(2, "integrations test requires at least one of --notify-webhook, --notify-slack-webhook, --notify-teams-webhook, --notify-pagerduty-routing-key-file, --notify-jira-url or --notify-servicenow-url")
			}
			// Every flag is checked before any destination is contacted, so
			// a refused command sends nothing.
			if pagerDutyEventsURL != "" && pagerDutyKeyFile == "" {
				return fail(2, "--notify-pagerduty-events-url requires --notify-pagerduty-routing-key-file")
			}
			if _, err := notify.CheckPagerDutyEventsURL(pagerDutyEventsURL); err != nil {
				return fail(2, "--notify-pagerduty-events-url: "+err.Error())
			}
			type result struct {
				Destination string `json:"destination"`
				Configured  bool   `json:"configured"`
				OK          bool   `json:"ok"`
				Error       string `json:"error,omitempty"`
			}
			var results []result
			anyFailed := false
			run := func(name string, configured bool, send func() error) {
				if !configured {
					return
				}
				r := result{Destination: name, Configured: true}
				if err := send(); err != nil {
					r.Error = err.Error()
					anyFailed = true
				} else {
					r.OK = true
				}
				results = append(results, r)
			}
			if webhookURL != "" {
				var secret []byte
				if webhookSecretFile != "" {
					raw, err := os.ReadFile(webhookSecretFile)
					if err != nil {
						return fail(2, "cannot read webhook secret file: "+err.Error())
					}
					secret = bytes.TrimSpace(raw)
				}
				webhook := notify.Webhook{URL: webhookURL, Secret: secret}
				run("webhook", true, func() error { return webhook.SendTest(cmd.Context()) })
			}
			if slackURL != "" {
				slack := notify.Slack{WebhookURL: slackURL}
				run("slack", true, func() error { return slack.SendTest(cmd.Context()) })
			}
			if teamsURL != "" {
				teams := notify.Teams{WebhookURL: teamsURL}
				run("teams", true, func() error { return teams.SendTest(cmd.Context()) })
			}
			if pagerDutyKeyFile != "" {
				key, err := readPrivateSecret(pagerDutyKeyFile)
				if err != nil {
					return fail(2, "cannot read PagerDuty routing key file: "+err.Error())
				}
				pagerDuty := notify.PagerDuty{RoutingKey: key, EventsURL: pagerDutyEventsURL}
				run("pagerduty", true, func() error { return pagerDuty.SendTest(cmd.Context()) })
			}
			jira, err := jiraFromFlags(jiraURL, jiraProject, jiraIssueType, jiraCredentialsFile)
			if err != nil {
				return err
			}
			if jira != nil {
				run("jira", true, func() error { return jira.SendTest(cmd.Context()) })
			}
			serviceNow, err := serviceNowFromFlags(serviceNowOpts)
			if err != nil {
				return err
			}
			if serviceNow != nil {
				run("servicenow", true, func() error { return serviceNow.SendTest(cmd.Context()) })
			}
			enc := json.NewEncoder(evidence.JSONWriter(out))
			enc.SetIndent("", "  ")
			if err := enc.Encode(results); err != nil {
				return fail(1, "cannot write results")
			}
			if anyFailed {
				return fail(1, "one or more integration tests failed")
			}
			return nil
		}}
	addFlags(test)
	root.AddCommand(list, test)
	return root
}

// integrationRow is one destination of 'integrations list'.
type integrationRow struct {
	name               string
	configured, signed bool
}

// integrationRows lists configured destinations first, then by name.
func integrationRows(rows []integrationRow) []integrationRow {
	rank := func(r integrationRow) int {
		if r.configured {
			return 0
		}
		return 1
	}
	return sortedRows(rows, func(a, b integrationRow) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(a.name, b.name))
	})
}
