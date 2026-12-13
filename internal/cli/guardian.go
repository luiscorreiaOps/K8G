package cli

import (
	"bytes"
	"context"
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
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"sigs.k8s.io/yaml"
)

// tickTraced wraps one guardian continuous-ingestion tick (Tick/TickFalco/
// TickTetragon) with a span and a signal-count counter, shared by every
// watch-*-log/watch-runtime command below -- the single chokepoint for
// "instrument the Guardian continuous flow" regardless of which log source
// produced the tick.
func tickTraced(ctx context.Context, source string, tick func(string, guardian.Checkpoint) ([]guardian.Signal, guardian.Checkpoint, error), path string, checkpoint guardian.Checkpoint) ([]guardian.Signal, guardian.Checkpoint, error) {
	_, span := telemetry.Tracer().Start(ctx, "k8g.guardian.tick", trace.WithAttributes(telemetry.String("source", source)))
	signals, next, err := tick(path, checkpoint)
	span.SetAttributes(telemetry.Int("signalCount", len(signals)), telemetry.Bool("failed", err != nil))
	span.End()
	counter, _ := telemetry.Meter().Int64Counter("k8g.guardian.signals", metric.WithDescription("Guardian signals produced per continuous-ingestion tick, by source"))
	counter.Add(ctx, int64(len(signals)), metric.WithAttributes(telemetry.String("source", source)))
	return signals, next, err
}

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

// loadFalcoLog mirrors loadAuditLog's symlink-rejection pattern for a
// local Falco JSON alert log file.
func loadFalcoLog(path string) ([]guardian.FalcoEvent, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("falco log must be a regular file, not a symlink")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	events, truncated, err := guardian.ParseFalcoLog(f)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("falco log exceeds the %d MiB / %d event bound; split or pre-filter it", guardian.MaxFalcoBytes>>20, guardian.MaxFalcoEvents)
	}
	return events, nil
}

// loadTetragonLog mirrors loadAuditLog's symlink-rejection pattern for a
// local Tetragon JSON process-visibility export file.
func loadTetragonLog(path string) ([]guardian.TetragonEvent, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("tetragon log must be a regular file, not a symlink")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	events, truncated, err := guardian.ParseTetragonLog(f)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("tetragon log exceeds the %d MiB / %d event bound; split or pre-filter it", guardian.MaxTetragonBytes>>20, guardian.MaxTetragonEvents)
	}
	return events, nil
}

func guardianCommand(out io.Writer, output *string) *cobra.Command {
	var before, after, auditLog, falcoLog, tetragonLog string
	var correlationWindow time.Duration
	cmd := &cobra.Command{Use: "guardian", Short: "Compare two local evidence snapshots and/or analyze local Kubernetes audit, Falco and Tetragon logs for OBSERVATION-only risky-change signals; never blocks or mutates anything", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if before == "" && after == "" && auditLog == "" && falcoLog == "" && tetragonLog == "" {
			return fail(2, "guardian requires --before and --after, --audit-log, --falco-log, --tetragon-log, or any combination of those")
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
		if falcoLog != "" {
			events, err := loadFalcoLog(falcoLog)
			if err != nil {
				return fail(1, "cannot read falco log: "+err.Error())
			}
			signals = append(signals, guardian.DetectFromFalco(events)...)
		}
		if tetragonLog != "" {
			events, err := loadTetragonLog(tetragonLog)
			if err != nil {
				return fail(1, "cannot read tetragon log: "+err.Error())
			}
			signals = append(signals, guardian.DetectFromTetragon(events)...)
		}
		if correlationWindow > 0 {
			signals = append(signals, guardian.Correlate(signals, correlationWindow)...)
		}
		return renderGuardian(out, signals, *output)
	}}
	cmd.Flags().StringVar(&before, "before", "", "Earlier evidence bundle")
	cmd.Flags().StringVar(&after, "after", "", "Later evidence bundle (same cluster and namespace scope)")
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Local Kubernetes audit.k8s.io/v1 newline-delimited JSON log file; detects RBAC rule changes, impersonation and exec/attach/port-forward")
	cmd.Flags().StringVar(&falcoLog, "falco-log", "", "Local Falco JSON alert log file (falco.json_output=true); detects Warning-and-above severity rule matches")
	cmd.Flags().StringVar(&tetragonLog, "tetragon-log", "", "Local Tetragon JSON process-visibility export file (tetragon.exportFilename); detects sensitive-file-read, terminal-shell, package-manager and network-tool process execs")
	cmd.Flags().DurationVar(&correlationWindow, "correlation-window", 0, "When > 0, additionally emit correlated-runtime-signal entries for signals sharing resource identity and a DetectedAt within this duration of each other (only Falco/Tetragon signals carry DetectedAt today)")
	cmd.AddCommand(guardianWatchAuditLogCommand(out))
	cmd.AddCommand(guardianWatchFalcoLogCommand(out))
	cmd.AddCommand(guardianWatchTetragonLogCommand(out))
	cmd.AddCommand(guardianWatchRuntimeCommand(out))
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
// guardianWatchCommand is the shared implementation behind watch-audit-log,
// watch-falco-log and watch-tetragon-log: only the flag name/description
// advertised for the log file and the Tick function used to advance its
// checkpoint differ between the three.
func guardianWatchCommand(out io.Writer, use, short, logFlagName, logFlagDesc string, tick func(string, guardian.Checkpoint) ([]guardian.Signal, guardian.Checkpoint, error)) *cobra.Command {
	var logPath, checkpointPath, webhookURL, webhookSecretFile, slackWebhookURL, teamsWebhookURL string
	var interval time.Duration
	var samples int
	cmd := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if logPath == "" {
			return fail(2, use+" requires --"+logFlagName)
		}
		if interval < time.Second || interval > 5*time.Minute {
			return fail(2, "interval must be 1s..5m")
		}
		if samples < 0 {
			return fail(2, "samples must be 0 (unbounded) or positive")
		}
		if checkpointPath == "" {
			checkpointPath = guardian.CheckpointPathFor(logPath)
		}
		st, err := os.Lstat(logPath)
		if err != nil {
			return fail(1, "cannot read --"+logFlagName+": "+err.Error())
		}
		if !st.Mode().IsRegular() {
			return fail(2, "--"+logFlagName+" must be a regular file, not a symlink")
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
		for n := 0; samples == 0 || n < samples; n++ {
			signals, next, err := tickTraced(ctx, logFlagName, tick, logPath, checkpoint)
			if err != nil {
				return fail(1, "cannot tick --"+logFlagName+": "+err.Error())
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
			if samples != 0 && n == samples-1 {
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
	cmd.Flags().StringVar(&logPath, logFlagName, "", logFlagDesc)
	cmd.Flags().StringVar(&checkpointPath, "checkpoint-file", "", "Durable read-position file (default: a hidden file alongside --"+logFlagName+") -- a restarted process resumes from here instead of re-reading the whole log")
	cmd.Flags().DurationVar(&interval, "interval", 10*time.Second, "Delay between ticks (1s..5m)")
	cmd.Flags().IntVar(&samples, "samples", 0, "Stop after this many ticks; 0 runs until cancelled (Ctrl+C)")
	cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "Optional HTTPS/HTTP URL to POST one signed JSON notification per new signal")
	cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "Optional file whose trimmed contents HMAC-sign notification bodies (X-K8G-Signature)")
	cmd.Flags().StringVar(&slackWebhookURL, "notify-slack-webhook", "", "Optional Slack incoming webhook URL")
	cmd.Flags().StringVar(&teamsWebhookURL, "notify-teams-webhook", "", "Optional Microsoft Teams incoming webhook URL")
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
	return guardianWatchCommand(out, "watch-audit-log",
		"Continuously tail a local Kubernetes audit log (checkpointed, resumable, deduplicated) and notify on each new OBSERVATION-only signal; never blocks or mutates anything",
		"audit-log", "Local Kubernetes audit.k8s.io/v1 newline-delimited JSON log file (expected to keep growing -- this is the continuous, checkpointed counterpart to 'k8g guardian --audit-log')",
		guardian.Tick)
}

// guardianWatchFalcoLogCommand is guardianWatchAuditLogCommand's Falco
// counterpart: see its own doc comment for the continuous-ingestion
// mechanics this shares via guardianWatchCommand.
func guardianWatchFalcoLogCommand(out io.Writer) *cobra.Command {
	return guardianWatchCommand(out, "watch-falco-log",
		"Continuously tail a local Falco JSON alert log (checkpointed, resumable, deduplicated) and notify on each new OBSERVATION-only signal; never blocks or mutates anything",
		"falco-log", "Local Falco JSON alert log file (falco.json_output=true, expected to keep growing -- this is the continuous, checkpointed counterpart to 'k8g guardian --falco-log')",
		guardian.TickFalco)
}

// guardianWatchTetragonLogCommand is guardianWatchAuditLogCommand's
// Tetragon counterpart: see its own doc comment for the continuous-
// ingestion mechanics this shares via guardianWatchCommand.
func guardianWatchTetragonLogCommand(out io.Writer) *cobra.Command {
	return guardianWatchCommand(out, "watch-tetragon-log",
		"Continuously tail a local Tetragon JSON process-visibility export (checkpointed, resumable, deduplicated) and notify on each new OBSERVATION-only signal; never blocks or mutates anything",
		"tetragon-log", "Local Tetragon JSON process-visibility export file (tetragon.exportFilename, expected to keep growing -- this is the continuous, checkpointed counterpart to 'k8g guardian --tetragon-log')",
		guardian.TickTetragon)
}

// guardianWatchRuntimeCommand ticks whichever of --audit-log, --falco-log
// and --tetragon-log are configured TOGETHER on one shared interval (each
// keeping its own independent Checkpoint, so any subset of the three can
// be configured and each still resumes correctly after a restart), merges
// every signal all configured sources produced in that one tick, and --
// when --correlation-window > 0 -- runs guardian.Correlate over exactly
// that merged batch before delivering everything to the same
// Webhook/Slack/Teams notification destinations the single-source watch-
// *-log commands already use.
//
// Correlation here is deliberately scoped to one tick's own batch, not a
// cross-tick rolling window: a real Falco alert and a real Tetragon
// process_exec for the very same action land within milliseconds of each
// other in practice, so they are overwhelmingly likely to fall in the
// same tick already (the default --interval is 10s); extending the
// window across ticks would mean re-emitting the same correlated-
// runtime-signal on every subsequent tick for as long as it stays in a
// rolling buffer, which is the kind of unbounded, stateful complexity
// this package's existing Tick/Correlate functions deliberately avoid
// taking on elsewhere.
func guardianWatchRuntimeCommand(out io.Writer) *cobra.Command {
	var auditLog, falcoLog, tetragonLog string
	var auditCheckpointPath, falcoCheckpointPath, tetragonCheckpointPath string
	var correlationWindow time.Duration
	var webhookURL, webhookSecretFile, slackWebhookURL, teamsWebhookURL string
	var interval time.Duration
	var samples int
	cmd := &cobra.Command{Use: "watch-runtime", Short: "Continuously tail any combination of a local audit log, Falco log and Tetragon export together, correlating signals that share resource identity within a time window, and notify on each new OBSERVATION-only signal; never blocks or mutates anything", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if auditLog == "" && falcoLog == "" && tetragonLog == "" {
			return fail(2, "watch-runtime requires at least one of --audit-log, --falco-log, --tetragon-log")
		}
		if interval < time.Second || interval > 5*time.Minute {
			return fail(2, "interval must be 1s..5m")
		}
		if samples < 0 {
			return fail(2, "samples must be 0 (unbounded) or positive")
		}
		type source struct {
			name       string
			path       string
			checkpoint guardian.Checkpoint
			ckptPath   string
			tick       func(string, guardian.Checkpoint) ([]guardian.Signal, guardian.Checkpoint, error)
		}
		var sources []*source
		addSource := func(name, path, ckptFlag string, tick func(string, guardian.Checkpoint) ([]guardian.Signal, guardian.Checkpoint, error)) error {
			if path == "" {
				return nil
			}
			st, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if !st.Mode().IsRegular() {
				return fmt.Errorf("--%s-log must be a regular file, not a symlink", name)
			}
			ckptPath := ckptFlag
			if ckptPath == "" {
				ckptPath = guardian.CheckpointPathFor(path)
			}
			checkpoint, err := guardian.LoadCheckpoint(ckptPath)
			if err != nil {
				return err
			}
			sources = append(sources, &source{name: name, path: path, checkpoint: checkpoint, ckptPath: ckptPath, tick: tick})
			return nil
		}
		if err := addSource("audit", auditLog, auditCheckpointPath, guardian.Tick); err != nil {
			return fail(1, "cannot read --audit-log: "+err.Error())
		}
		if err := addSource("falco", falcoLog, falcoCheckpointPath, guardian.TickFalco); err != nil {
			return fail(1, "cannot read --falco-log: "+err.Error())
		}
		if err := addSource("tetragon", tetragonLog, tetragonCheckpointPath, guardian.TickTetragon); err != nil {
			return fail(1, "cannot read --tetragon-log: "+err.Error())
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
		dedupWindow := interval * 1000
		webhookDedup := notify.NewDedup(dedupWindow, 4096)
		slackDedup := notify.NewDedup(dedupWindow, 4096)
		teamsDedup := notify.NewDedup(dedupWindow, 4096)
		errOut := cmd.ErrOrStderr()
		ctx := cmd.Context()
		enc := json.NewEncoder(out)
		for n := 0; samples == 0 || n < samples; n++ {
			var all []guardian.Signal
			for _, s := range sources {
				signals, next, err := tickTraced(ctx, s.name, s.tick, s.path, s.checkpoint)
				if err != nil {
					return fail(1, "cannot tick --"+s.name+"-log: "+err.Error())
				}
				all = append(all, signals...)
				if next != s.checkpoint {
					if err := guardian.SaveCheckpoint(s.ckptPath, next); err != nil {
						return fail(1, "cannot persist "+s.name+" checkpoint: "+err.Error())
					}
					s.checkpoint = next
				}
			}
			if correlationWindow > 0 {
				all = append(all, guardian.Correlate(all, correlationWindow)...)
			}
			now := time.Now().UTC()
			for _, sig := range all {
				if err := enc.Encode(sig); err != nil {
					return fail(1, "cannot write signal")
				}
				if webhook != nil && webhookDedup.ShouldSend(sig.ID, now) {
					if err := webhook.Send(ctx, "guardian-signal", sig); err != nil {
						fmt.Fprintln(errOut, "Warning: guardian signal notification delivery failed:", err)
						webhookDedup.MarkFailed(sig.ID)
					}
				}
				if slack != nil && slackDedup.ShouldSend(sig.ID, now) {
					if err := slack.SendGuardianSignal(ctx, sig); err != nil {
						fmt.Fprintln(errOut, "Warning: Slack guardian signal notification delivery failed:", err)
						slackDedup.MarkFailed(sig.ID)
					}
				}
				if teams != nil && teamsDedup.ShouldSend(sig.ID, now) {
					if err := teams.SendGuardianSignal(ctx, sig); err != nil {
						fmt.Fprintln(errOut, "Warning: Teams guardian signal notification delivery failed:", err)
						teamsDedup.MarkFailed(sig.ID)
					}
				}
			}
			if samples != 0 && n == samples-1 {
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
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Local Kubernetes audit.k8s.io/v1 newline-delimited JSON log file (optional; combine with --falco-log/--tetragon-log)")
	cmd.Flags().StringVar(&falcoLog, "falco-log", "", "Local Falco JSON alert log file (optional; combine with --audit-log/--tetragon-log)")
	cmd.Flags().StringVar(&tetragonLog, "tetragon-log", "", "Local Tetragon JSON process-visibility export file (optional; combine with --audit-log/--falco-log)")
	cmd.Flags().StringVar(&auditCheckpointPath, "audit-checkpoint-file", "", "Durable read-position file for --audit-log (default: a hidden file alongside it)")
	cmd.Flags().StringVar(&falcoCheckpointPath, "falco-checkpoint-file", "", "Durable read-position file for --falco-log (default: a hidden file alongside it)")
	cmd.Flags().StringVar(&tetragonCheckpointPath, "tetragon-checkpoint-file", "", "Durable read-position file for --tetragon-log (default: a hidden file alongside it)")
	cmd.Flags().DurationVar(&correlationWindow, "correlation-window", 30*time.Second, "When > 0, additionally emit correlated-runtime-signal entries for signals sharing resource identity within this duration of each other in the same tick")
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
