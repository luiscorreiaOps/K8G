package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/spf13/cobra"
)

// integrationsCommand lists and tests configured notification destinations:
// list echoes which notification destinations these flags would configure
// (no network calls, safe to run with no credentials reachable), and test
// actually sends one real, clearly-labeled test message to each configured
// destination and reports per-destination success/failure.
func integrationsCommand(out, errOut io.Writer) *cobra.Command {
	root := &cobra.Command{Use: "integrations", Short: "List and test configured notification destinations (webhook, Slack, Teams)"}
	var webhookURL, webhookSecretFile, slackURL, teamsURL string
	addFlags := func(cmd *cobra.Command) {
		cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "HTTPS/HTTP webhook URL (same flag as 'k8g watch')")
		cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "Optional file whose trimmed contents HMAC-sign webhook test deliveries")
		cmd.Flags().StringVar(&slackURL, "notify-slack-webhook", "", "Slack incoming webhook URL (same flag as 'k8g watch')")
		cmd.Flags().StringVar(&teamsURL, "notify-teams-webhook", "", "Microsoft Teams incoming webhook URL (same flag as 'k8g watch')")
	}
	list := &cobra.Command{Use: "list", Short: "Show which destinations these flags configure, without contacting any of them", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "DESTINATION\tCONFIGURED\tSIGNED")
		fmt.Fprintf(w, "webhook\t%v\t%v\n", webhookURL != "", webhookURL != "" && webhookSecretFile != "")
		fmt.Fprintf(w, "slack\t%v\t%v\n", slackURL != "", false)
		fmt.Fprintf(w, "teams\t%v\t%v\n", teamsURL != "", false)
		return w.Flush()
	}}
	addFlags(list)
	test := &cobra.Command{Use: "test", Short: "Send one real test message to every configured destination and report success/failure", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if webhookURL == "" && slackURL == "" && teamsURL == "" {
			return fail(2, "integrations test requires at least one of --notify-webhook, --notify-slack-webhook or --notify-teams-webhook")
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
