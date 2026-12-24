package cli

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/spf13/cobra"
)

// integrationsCommand lists and tests notification destinations: list shows
// what the flags configure without network calls; test sends one labeled
// test message to each destination and reports the result per destination.
func integrationsCommand(out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "integrations", Short: "List and test configured notification destinations (webhook, Slack, Teams, PagerDuty, Jira, ServiceNow)"}
	var webhookURL, webhookSecretFile, slackURL, teamsURL, pagerDutyKeyFile string
	var jiraURL, jiraProject, jiraIssueType, jiraCredentialsFile string
	var serviceNowOpts serviceNowOptions
	addFlags := func(cmd *cobra.Command) {
		cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "HTTPS/HTTP webhook URL (same flag as 'k8g watch')")
		cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "Optional file whose trimmed contents HMAC-sign webhook test deliveries")
		cmd.Flags().StringVar(&slackURL, "notify-slack-webhook", "", "Slack incoming webhook URL (same flag as 'k8g watch')")
		cmd.Flags().StringVar(&teamsURL, "notify-teams-webhook", "", "Microsoft Teams incoming webhook URL (same flag as 'k8g watch')")
		addJiraFlags(cmd, &jiraURL, &jiraProject, &jiraIssueType, &jiraCredentialsFile)
		addServiceNowFlags(cmd, &serviceNowOpts)
		cmd.Flags().StringVar(&pagerDutyKeyFile, "notify-pagerduty-routing-key-file", "", "Private file holding a PagerDuty Events API v2 routing key (same flag as 'k8g watch')")
	}
	list := &cobra.Command{Use: "list", Short: "Show which destinations these flags configure, without contacting any of them", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	test := &cobra.Command{Use: "test", Short: "Send one real test message to every configured destination and report success/failure", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if webhookURL == "" && slackURL == "" && teamsURL == "" && pagerDutyKeyFile == "" && jiraURL == "" && serviceNowOpts.url == "" {
			return fail(2, "integrations test requires at least one of --notify-webhook, --notify-slack-webhook, --notify-teams-webhook, --notify-pagerduty-routing-key-file, --notify-jira-url or --notify-servicenow-url")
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
			pagerDuty := notify.PagerDuty{RoutingKey: key}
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
		enc := json.NewEncoder(out)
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
