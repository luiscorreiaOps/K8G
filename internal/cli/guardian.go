package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
)

// loadAuditLog mirrors evidence.Load's symlink-rejection pattern: this
// project never follows a symlink supplied via a CLI flag for any file
// input.
func loadAuditLog(path string) ([]guardian.AuditEvent, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("audit log must be a regular file, not a symlink")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	events, truncated, err := guardian.ParseAuditLog(f)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("audit log exceeds the %d MiB / %d event bound; split or pre-filter it", guardian.MaxAuditBytes>>20, guardian.MaxAuditEvents)
	}
	return events, nil
}

func guardianCommand(out io.Writer, output *string) *cobra.Command {
	var before, after, auditLog string
	cmd := &cobra.Command{Use: "guardian", Short: "Compare two local evidence snapshots and/or analyze a local Kubernetes audit log for OBSERVATION-only risky-change signals; never blocks or mutates anything", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if before == "" && after == "" && auditLog == "" {
			return fail(2, "guardian requires --before and --after, --audit-log, or both")
		}
		if (before == "") != (after == "") {
			return fail(2, "--before and --after must be given together")
		}
		var signals []guardian.Signal
		if before != "" {
			b, err := evidence.Load(before)
			if err != nil {
				return fail(1, "cannot read before snapshot: "+err.Error())
			}
			a, err := evidence.Load(after)
			if err != nil {
				return fail(1, "cannot read after snapshot: "+err.Error())
			}
			snapshotSignals, err := guardian.Detect(b, a)
			if err != nil {
				return fail(2, err.Error())
			}
			signals = append(signals, snapshotSignals...)
		}
		if auditLog != "" {
			events, err := loadAuditLog(auditLog)
			if err != nil {
				return fail(1, "cannot read audit log: "+err.Error())
			}
			signals = append(signals, guardian.DetectFromAudit(events)...)
		}
		return renderGuardian(out, signals, *output)
	}}
	cmd.Flags().StringVar(&before, "before", "", "Earlier evidence bundle")
	cmd.Flags().StringVar(&after, "after", "", "Later evidence bundle (same cluster and namespace scope)")
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Local Kubernetes audit.k8s.io/v1 newline-delimited JSON log file; detects RBAC rule changes, impersonation and exec/attach/port-forward")
	cmd.AddCommand(guardianWatchAuditLogCommand(out))
	return cmd
}

// guardianWatchAuditLogCommand CONTINUOUSLY ingests the same audit log
// --audit-log already reads once, statically: it re-Ticks on an
// interval for as long as this process runs (or until --samples is
// reached), persisting a durable Checkpoint between ticks (see
// internal/guardian/continuous.go) so a restarted process resumes
// exactly where it left off, and delivers each newly detected Signal to
// whichever notification destinations are configured -- the same
// Webhook/Slack/Teams types and per-destination Dedup discipline 'k8g
// watch' already uses for incidents/guardian signals.
func guardianWatchAuditLogCommand(out io.Writer) *cobra.Command {
	var auditLog, checkpointPath, webhookURL, webhookSecretFile, slackWebhookURL, teamsWebhookURL string
	var interval time.Duration
	var samples int
	cmd := &cobra.Command{Use: "watch-audit-log", Short: "Continuously tail a local Kubernetes audit log (checkpointed, resumable, deduplicated) and notify on each new OBSERVATION-only signal; never blocks or mutates anything", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if auditLog == "" {
			return fail(2, "watch-audit-log requires --audit-log")
		}
		if interval < time.Second || interval > 5*time.Minute {
			return fail(2, "interval must be 1s..5m")
		}
		if samples < 0 {
			return fail(2, "samples must be 0 (unbounded) or positive")
		}
		if checkpointPath == "" {
			checkpointPath = guardian.CheckpointPathFor(auditLog)
		}
		st, err := os.Lstat(auditLog)
		if err != nil {
			return fail(1, "cannot read audit log: "+err.Error())
		}
		if !st.Mode().IsRegular() {
			return fail(2, "audit log must be a regular file, not a symlink")
		}
		checkpoint, err := guardian.LoadCheckpoint(checkpointPath)
		if err != nil {
			return fail(1, "cannot read checkpoint: "+err.Error())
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
		// Same "one Dedup per destination, never shared" reasoning
		// internal/cli/watch.go's own comment already explains: a
		// destination's own transient failure must never silently
		// discard a signal's notification to every OTHER destination
		// too, and each destination needs its own independent retry.
		dedupWindow := interval * 1000 // generous: a long-running watch should rarely re-notify the same signal
		webhookDedup := notify.NewDedup(dedupWindow, 4096)
		slackDedup := notify.NewDedup(dedupWindow, 4096)
		teamsDedup := notify.NewDedup(dedupWindow, 4096)
		errOut := cmd.ErrOrStderr()
		ctx := cmd.Context()
		enc := json.NewEncoder(out)
		for tick := 0; samples == 0 || tick < samples; tick++ {
			signals, next, err := guardian.Tick(auditLog, checkpoint)
			if err != nil {
				return fail(1, "cannot tick audit log: "+err.Error())
			}
			// The checkpoint is only persisted AFTER every signal from this
			// tick has at least been attempted for delivery below, never
			// before: Tick's own semantics mean a checkpoint saved first
			// and then a crash (before the signals it covers are even
			// written out) permanently loses those signals -- the next
			// restart's Tick call starts strictly after the already-
			// advanced offset and never re-reads the bytes that produced
			// them. Saving last instead makes a crash mid-tick re-emit
			// (safe: deterministic signal IDs, and dedup below is a
			// courtesy, not a correctness requirement) rather than lose.
			now := time.Now().UTC()
			for _, s := range signals {
				if err := enc.Encode(s); err != nil {
					return fail(1, "cannot write signal")
				}
				if webhook != nil && webhookDedup.ShouldSend(s.ID, now) {
					if err := webhook.Send(ctx, "guardian-signal", s); err != nil {
						fmt.Fprintln(errOut, "Warning: guardian signal notification delivery failed:", err)
						webhookDedup.MarkFailed(s.ID)
					}
				}
				if slack != nil && slackDedup.ShouldSend(s.ID, now) {
					if err := slack.SendGuardianSignal(ctx, s); err != nil {
						fmt.Fprintln(errOut, "Warning: Slack guardian signal notification delivery failed:", err)
						slackDedup.MarkFailed(s.ID)
					}
				}
				if teams != nil && teamsDedup.ShouldSend(s.ID, now) {
					if err := teams.SendGuardianSignal(ctx, s); err != nil {
						fmt.Fprintln(errOut, "Warning: Teams guardian signal notification delivery failed:", err)
						teamsDedup.MarkFailed(s.ID)
					}
				}
			}
			if next != checkpoint {
				if err := guardian.SaveCheckpoint(checkpointPath, next); err != nil {
					return fail(1, "cannot persist checkpoint: "+err.Error())
				}
				checkpoint = next
			}
			if samples != 0 && tick == samples-1 {
				break
			}
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
		return nil
	}}
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Local Kubernetes audit.k8s.io/v1 newline-delimited JSON log file (expected to keep growing -- this is the continuous, checkpointed counterpart to 'k8g guardian --audit-log')")
	cmd.Flags().StringVar(&checkpointPath, "checkpoint-file", "", "Durable read-position file (default: a hidden file alongside --audit-log) -- a restarted process resumes from here instead of re-reading the whole log")
	cmd.Flags().DurationVar(&interval, "interval", 10*time.Second, "Delay between ticks (1s..5m)")
	cmd.Flags().IntVar(&samples, "samples", 0, "Stop after this many ticks; 0 runs until cancelled (Ctrl+C)")
	cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "Optional HTTPS/HTTP URL to POST one signed JSON notification per new signal")
	cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "Optional file whose trimmed contents HMAC-sign notification bodies (X-K8G-Signature)")
	cmd.Flags().StringVar(&slackWebhookURL, "notify-slack-webhook", "", "Optional Slack incoming webhook URL")
	cmd.Flags().StringVar(&teamsWebhookURL, "notify-teams-webhook", "", "Optional Microsoft Teams incoming webhook URL")
	return cmd
}

func renderGuardian(out io.Writer, signals []guardian.Signal, format string) error {
	if format == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"signals": signals})
	}
	if format == "yaml" {
		raw, err := json.Marshal(map[string]any{"signals": signals})
		if err != nil {
			return err
		}
		raw, err = yaml.JSONToYAML(raw)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CATEGORY\tSTATUS\tRESOURCE\tEXPLANATION")
	for _, s := range signals {
		resource := "-/-/-"
		if s.Resource != nil {
			resource = fmt.Sprintf("%s/%s/%s", evidence.Safe(s.Resource.Kind), evidence.Safe(s.Resource.Namespace), evidence.Safe(s.Resource.Name))
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Category, s.Status, resource, evidence.Safe(s.Explanation))
	}
	fmt.Fprintln(w, "Observation only: nothing here was blocked, denied or mutated.")
	return w.Flush()
}
