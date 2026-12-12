package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/monitor"
	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/spf13/cobra"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/yaml"
)

// outboxMaxAttempts bounds how many DrainOutbox attempts a pending
// notification gets (across however many watch samples/process restarts
// it takes) before it is dead-lettered -- deliberately larger than
// notify.deliver's own in-process retry budget (5), since the whole
// point of the durable outbox is surviving failures longer than one
// process's own in-memory retries can.
const outboxMaxAttempts = 10

// outboxSender dispatches one durably-enqueued notification to the
// concrete destination it was enqueued for, decoding payload back into
// the typed domain.Incident/guardian.Signal Slack/Teams need to format a
// human-readable message (the webhook destination forwards the same
// bytes as opaque JSON, exactly as it always sent incident/signal data).
func outboxSender(ctx context.Context, webhook *notify.Webhook, slack *notify.Slack, teams *notify.Teams) func(destination, event string, payload []byte) error {
	// Each destination's own MaxAttempts is forced to 1 for every call
	// made through the durable outbox: notify.deliver already retries
	// in-process with backoff on its own, which is redundant work (and,
	// at the default of 3, up to 3x slower per drain) once the OUTBOX
	// itself is providing retry-with-backoff ACROSS samples/restarts --
	// the two retry layers would otherwise compound instead of adding
	// anything. One real HTTP attempt per DrainOutbox call is all this
	// path needs; outboxMaxAttempts bounds the outer retry count.
	if webhook != nil {
		single := *webhook
		single.MaxAttempts = 1
		webhook = &single
	}
	if slack != nil {
		single := *slack
		single.MaxAttempts = 1
		slack = &single
	}
	if teams != nil {
		single := *teams
		single.MaxAttempts = 1
		teams = &single
	}
	return func(destination, event string, payload []byte) error {
		switch destination {
		case "webhook":
			if webhook == nil {
				return errors.New("webhook destination no longer configured")
			}
			return webhook.Send(ctx, event, json.RawMessage(payload))
		case "slack":
			if slack == nil {
				return errors.New("slack destination no longer configured")
			}
			switch event {
			case "incident":
				var incident domain.Incident
				if err := json.Unmarshal(payload, &incident); err != nil {
					return err
				}
				return slack.SendIncident(ctx, incident)
			case "guardian-signal":
				var signal guardian.Signal
				if err := json.Unmarshal(payload, &signal); err != nil {
					return err
				}
				return slack.SendGuardianSignal(ctx, signal)
			}
		case "teams":
			if teams == nil {
				return errors.New("teams destination no longer configured")
			}
			switch event {
			case "incident":
				var incident domain.Incident
				if err := json.Unmarshal(payload, &incident); err != nil {
					return err
				}
				return teams.SendIncident(ctx, incident)
			case "guardian-signal":
				var signal guardian.Signal
				if err := json.Unmarshal(payload, &signal); err != nil {
					return err
				}
				return teams.SendGuardianSignal(ctx, signal)
			}
		}
		return fmt.Errorf("unknown outbox destination/event %q/%q", destination, event)
	}
}

func watchCommand(out io.Writer, cfg *config.Config, output *string, requireComplete *bool, failOn *string, allNamespaces *bool, collect func(context.Context) (domain.Bundle, error), connect func() (dynamic.Interface, error)) *cobra.Command {
	var count int
	var interval time.Duration
	var storeDir, storeKeyFile string
	var storeBytes int64
	var webhookURL, webhookSecretFile, slackWebhookURL, teamsWebhookURL string
	var anomalyExcludeFlags []string
	var triggerOnChange bool
	var baselineFile string
	var outboxDB string
	var investigate bool
	cmd := &cobra.Command{Use: "watch", Short: "Sample read-only snapshots within count and total time limits", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if count < 1 || count > 60 || interval < time.Second || interval > 5*time.Minute {
			return fail(2, "samples must be 1..60 and interval must be 1s..5m")
		}
		if investigate && outboxDB == "" {
			return fail(2, "--investigate requires --db (its own hypotheses/plans are persisted there, by incident ID)")
		}
		anomalyExceptions := map[string]string{}
		for _, entry := range anomalyExcludeFlags {
			key, reason, ok := strings.Cut(entry, "=")
			if !ok || key == "" || reason == "" || strings.Count(key, "/") != 2 {
				return fail(2, `--anomaly-exclude must be "Kind/namespace/name=reason"`)
			}
			anomalyExceptions[key] = reason
		}
		var webhook *notify.Webhook
		if webhookURL != "" {
			var secret []byte
			if webhookSecretFile != "" {
				raw, err := os.ReadFile(webhookSecretFile)
				if err != nil {
					return fail(2, "cannot read webhook secret file: "+err.Error())
				}
				secret = bytes.TrimSpace(raw)
			}
			webhook = &notify.Webhook{URL: webhookURL, Secret: secret}
		} else if webhookSecretFile != "" {
			return fail(2, "notify-webhook-secret-file requires notify-webhook")
		}
		var slack *notify.Slack
		if slackWebhookURL != "" {
			slack = &notify.Slack{WebhookURL: slackWebhookURL}
		}
		var teams *notify.Teams
		if teamsWebhookURL != "" {
			teams = &notify.Teams{WebhookURL: teamsWebhookURL}
		}
		// One Dedup per destination, not one shared across all of them: a
		// fingerprint is only ever marked "sent" for the specific
		// destination that actually accepted it. Previously a single
		// shared Dedup marked a fingerprint as handled the moment ANY
		// delivery attempt was made, regardless of whether it actually
		// succeeded anywhere -- a transient failure on every configured
		// destination in the same tick would silently discard that
		// notification for the rest of the run's TTL window, and a
		// destination that failed while another succeeded would never get
		// its own retry. Per-destination Dedups fix both: each
		// destination only ever marks success, so a genuinely undelivered
		// notification is retried on the next sample regardless of what
		// happened to any other destination.
		webhookDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		slackDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		teamsDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		timeout, _ := time.ParseDuration(cfg.Timeout)
		ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
		defer cancel()
		var archive *store.Store
		if storeDir != "" {
			var err error
			if storeKeyFile != "" {
				archive, err = store.NewEncrypted(storeDir, storeBytes, storeKeyFile)
			} else {
				archive, err = store.New(storeDir, storeBytes)
			}
			if err != nil {
				return fail(1, "cannot create private run directory: "+err.Error())
			}
			defer archive.Close()
		} else if cmd.Flags().Changed("store-max-bytes") || storeKeyFile != "" {
			return fail(2, "store-max-bytes/store-key-file require store-dir")
		}
		var outbox *incidentstore.Store
		if outboxDB != "" {
			var err error
			outbox, err = incidentstore.Open(outboxDB)
			if err != nil {
				return fail(1, "cannot open outbox database: "+err.Error())
			}
			defer outbox.Close()
		}
		saved := ""
		var lastBundle domain.Bundle
		collectAndSave := func(ctx context.Context) (domain.Bundle, error) {
			b, err := collect(ctx)
			if err != nil {
				return b, err
			}
			lastBundle = b
			if archive != nil {
				saved, err = archive.Save(b)
				if err != nil {
					return b, fail(1, "cannot save watch bundle: "+err.Error())
				}
			}
			return b, nil
		}
		// investigatedIncidents bounds automatic --investigate runs to once
		// per incident ID per watch PROCESS invocation, not once per
		// sample: without it, a long-lived incident still present on every
		// 5s-interval sample across a 60-sample run would be
		// re-investigated 60 times for no new information, swamping
		// investigation_history with duplicate rows. A genuinely new
		// occurrence of the same fingerprint (after a process restart, or
		// after it recurs following a resolved gap) is still investigated
		// again, since this set is never persisted across restarts --
		// exactly mirroring how the (unrelated) notify Dedup instances
		// above are also scoped to this one process run.
		investigatedIncidents := map[string]bool{}
		var trigger chan struct{}
		if triggerOnChange {
			client, err := connect()
			if err != nil {
				return fail(1, "cannot establish watch connection: "+err.Error())
			}
			trigger = make(chan struct{}, 1)
			collector.WatchTrigger(ctx, client, cfg.Namespace, *allNamespaces, trigger)
		}
		err := monitor.Run(ctx, count, interval, anomalyExceptions, trigger, baselineFile, collectAndSave, func(s monitor.Sample) error {
			s.SavedBundle = saved
			if err := renderSample(out, s, *output); err != nil {
				return fail(1, "cannot write watch sample")
			}
			if outbox != nil {
				// Durable path: every incident/signal is enqueued for
				// each configured destination (EnqueueNotification skips
				// a destination/fingerprint pair that is already
				// Pending, and always starts a fresh row once a prior
				// one reached a terminal state -- see outbox.go), then
				// DrainOutbox attempts delivery of everything pending,
				// including anything left over from an EARLIER sample or
				// process run that failed to send. Unlike the in-memory
				// Dedup path below, this survives a crash or restart:
				// nothing enqueued here is ever silently lost, only
				// eventually dead-lettered after outboxMaxAttempts.
				now := time.Now().UTC()
				if err := outbox.Upsert(cmd.Context(), s.Report.Cluster, s.Report.Namespace, s.Report.Incidents, now, s.Report.Status != "partial", s.SavedBundle); err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "Warning: cannot persist incidents:", err)
				}
				enqueue := func(destination string, configured bool, fingerprint, event string, data any) {
					if !configured {
						return
					}
					raw, err := json.Marshal(data)
					if err != nil {
						return
					}
					if err := outbox.EnqueueNotification(cmd.Context(), destination, fingerprint, event, raw, now); err != nil {
						fmt.Fprintln(cmd.ErrOrStderr(), "Warning: cannot enqueue outbox notification:", err)
					}
				}
				for _, incident := range s.Report.Incidents {
					enqueue("webhook", webhook != nil, incident.ID, "incident", incident)
					enqueue("slack", slack != nil, incident.ID, "incident", incident)
					enqueue("teams", teams != nil, incident.ID, "incident", incident)
				}
				for _, signal := range s.Guardian {
					enqueue("webhook", webhook != nil, signal.ID, "guardian-signal", signal)
					enqueue("slack", slack != nil, signal.ID, "guardian-signal", signal)
					enqueue("teams", teams != nil, signal.ID, "guardian-signal", signal)
				}
				_, dead, err := outbox.DrainOutbox(cmd.Context(), outboxMaxAttempts, now, outboxSender(cmd.Context(), webhook, slack, teams))
				if err != nil {
					fmt.Fprintln(cmd.ErrOrStderr(), "Warning: outbox drain failed:", err)
				} else if dead > 0 {
					fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %d notification(s) dead-lettered after %d attempts; see 'k8g outbox list --db %s --status dead'\n", dead, outboxMaxAttempts, outboxDB)
				}
			} else if webhook != nil || slack != nil || teams != nil {
				now := time.Now().UTC()
				for _, incident := range s.Report.Incidents {
					if webhook != nil && webhookDedup.ShouldSend(incident.ID, now) {
						if err := webhook.Send(cmd.Context(), "incident", incident); err != nil {
							fmt.Fprintln(cmd.ErrOrStderr(), "Warning: incident notification delivery failed:", err)
							webhookDedup.MarkFailed(incident.ID)
						}
					}
					if slack != nil && slackDedup.ShouldSend(incident.ID, now) {
						if err := slack.SendIncident(cmd.Context(), incident); err != nil {
							fmt.Fprintln(cmd.ErrOrStderr(), "Warning: Slack incident notification delivery failed:", err)
							slackDedup.MarkFailed(incident.ID)
						}
					}
					if teams != nil && teamsDedup.ShouldSend(incident.ID, now) {
						if err := teams.SendIncident(cmd.Context(), incident); err != nil {
							fmt.Fprintln(cmd.ErrOrStderr(), "Warning: Teams incident notification delivery failed:", err)
							teamsDedup.MarkFailed(incident.ID)
						}
					}
				}
				for _, signal := range s.Guardian {
					if webhook != nil && webhookDedup.ShouldSend(signal.ID, now) {
						if err := webhook.Send(cmd.Context(), "guardian-signal", signal); err != nil {
							fmt.Fprintln(cmd.ErrOrStderr(), "Warning: guardian signal notification delivery failed:", err)
							webhookDedup.MarkFailed(signal.ID)
						}
					}
					if slack != nil && slackDedup.ShouldSend(signal.ID, now) {
						if err := slack.SendGuardianSignal(cmd.Context(), signal); err != nil {
							fmt.Fprintln(cmd.ErrOrStderr(), "Warning: Slack guardian signal notification delivery failed:", err)
							slackDedup.MarkFailed(signal.ID)
						}
					}
					if teams != nil && teamsDedup.ShouldSend(signal.ID, now) {
						if err := teams.SendGuardianSignal(cmd.Context(), signal); err != nil {
							fmt.Fprintln(cmd.ErrOrStderr(), "Warning: Teams guardian signal notification delivery failed:", err)
							teamsDedup.MarkFailed(signal.ID)
						}
					}
				}
			}
			if outbox != nil && investigate {
				for _, incident := range s.Report.Incidents {
					if investigatedIncidents[incident.ID] {
						continue
					}
					investigatedIncidents[incident.ID] = true
					target := incident.Resource.Key()
					related := graph.Related(s.Report.Topology, target)
					scoped := s.Report
					scoped.Findings = nil
					for _, finding := range s.Report.Findings {
						if related[finding.Resource.Key()] {
							scoped.Findings = append(scoped.Findings, finding)
						}
					}
					if len(scoped.Findings) == 0 {
						continue
					}
					// RunBounded with maxSteps=1 and no advisor: this
					// automatic per-incident pass stays a single
					// deterministic, rule-based snapshot query, exactly as
					// cheap as the watch loop's own sampling cadence
					// demands -- never a model call, and never the
					// --adaptive family's extra Topology probe.
					result, err := planner.RunBounded(cmd.Context(), lastBundle, scoped, nil, 1)
					if err != nil {
						fmt.Fprintln(cmd.ErrOrStderr(), "Warning: automatic investigation failed:", err)
						continue
					}
					if err := outbox.SaveInvestigation(cmd.Context(), incident.ID, s.Report.Cluster, s.Report.Namespace, incident.Resource.Kind, incident.Resource.Name, time.Now().UTC(), result); err != nil {
						fmt.Fprintln(cmd.ErrOrStderr(), "Warning: cannot persist investigation history:", err)
					}
				}
			}
			if *requireComplete && s.Report.Status != "complete" {
				return fail(3, "watch sample has partial coverage")
			}
			for _, f := range s.Report.Findings {
				if *failOn == "warning" || *failOn == "critical" && f.Severity == "critical" {
					return fail(6, "finding threshold triggered")
				}
			}
			return nil
		})
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return fail(3, "watch stopped at deadline or cancellation; requested samples may be incomplete")
		}
		return err
	}}
	cmd.Flags().IntVar(&count, "samples", 2, "Maximum snapshots (1..60)")
	cmd.Flags().DurationVar(&interval, "interval", 5*time.Second, "Delay between snapshots (1s..5m); timeout bounds the entire run")
	cmd.Flags().StringVar(&storeDir, "store-dir", "", "Create a NEW private directory for replay bundles (optional)")
	cmd.Flags().Int64Var(&storeBytes, "store-max-bytes", 64<<20, "Run storage byte budget (1 MiB..1 GiB); never deletes old data")
	cmd.Flags().StringVar(&storeKeyFile, "store-key-file", "", "Evidence Vault: an existing AES-256 key file (see 'k8g store new-key') -- every saved bundle is AES-GCM-sealed and requires this same key to read back ('k8g replay --decrypt-key-file')")
	cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "Optional HTTPS/HTTP URL to POST one signed JSON notification per new incident")
	cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "Optional file whose trimmed contents HMAC-sign notification bodies (X-K8G-Signature)")
	cmd.Flags().StringVar(&slackWebhookURL, "notify-slack-webhook", "", "Optional Slack incoming webhook URL; delivers one formatted message per new incident/guardian signal (no X-K8G-Signature -- Slack's webhook URL carries its own secret)")
	cmd.Flags().StringVar(&teamsWebhookURL, "notify-teams-webhook", "", "Optional Microsoft Teams incoming webhook URL (classic Connector/MessageCard format); delivers one formatted message per new incident/guardian signal (no X-K8G-Signature -- the webhook URL carries its own secret)")
	cmd.Flags().StringArrayVar(&anomalyExcludeFlags, "anomaly-exclude", nil, `Repeatable "Kind/namespace/name=reason": skip this Pod's restart-count anomaly tracking entirely, recording the reason in each sample`)
	cmd.Flags().BoolVar(&triggerOnChange, "trigger-on-change", false, "Open a Kubernetes Watch per collected resource type and sample sooner than --interval when real cluster activity is observed (never sooner than --interval since the last sample); requires the watch RBAC verb in addition to get/list -- best-effort, falls back to plain interval polling if watch access is unavailable")
	cmd.Flags().StringVar(&baselineFile, "baseline-file", "", "Optional path to load/persist anomaly baselines across process restarts (loaded before sample 1, rewritten after every sample); empty always starts cold, same as before this flag existed")
	cmd.Flags().StringVar(&outboxDB, "db", "", "Optional SQLite file: route notifications through a durable outbox (persists pending/dead-lettered deliveries across restarts, resends a recurring incident once its prior delivery is terminal) instead of the in-memory, per-run dedup; see 'k8g outbox list/retry'")
	cmd.Flags().BoolVar(&investigate, "investigate", false, "Automatically run one bounded, deterministic investigation (max-steps=1, no model call) per newly observed incident ID and persist its hypotheses to --db, preserving every past run's history; requires --db")
	return cmd
}

func renderSample(out io.Writer, s monitor.Sample, format string) error {
	if format == "json" {
		return json.NewEncoder(out).Encode(s)
	}
	if format == "yaml" {
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		raw, err = yaml.JSONToYAML(raw)
		if err != nil {
			return err
		}
		if _, err = io.WriteString(out, "---\n"); err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	if _, err := fmt.Fprintf(out, "\nSample %d\n", s.Sequence); err != nil {
		return err
	}
	if s.SavedBundle != "" {
		if _, err := fmt.Fprintf(out, "Saved replay bundle: %q\n", s.SavedBundle); err != nil {
			return err
		}
	}
	if err := render(out, s.Report, format, false); err != nil {
		return err
	}
	if s.Comparison != nil {
		if err := renderComparison(out, *s.Comparison, format); err != nil {
			return err
		}
	}
	if len(s.Guardian) > 0 {
		return renderGuardian(out, s.Guardian, format)
	}
	return nil
}
