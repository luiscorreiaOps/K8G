package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/luiscorreiaOps/K8G/internal/telemetry"
	"github.com/spf13/cobra"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

// tickTraced wraps one continuous-ingestion tick with a span and a
// per-source signal counter.
func tickTraced(ctx context.Context, source string, tick func(string, guardian.Checkpoint) ([]guardian.Signal, guardian.Checkpoint, error), path string, checkpoint guardian.Checkpoint) ([]guardian.Signal, guardian.Checkpoint, error) {
	_, span := telemetry.Tracer().Start(ctx, "k8g.guardian.tick", trace.WithAttributes(telemetry.String("source", source)))
	signals, next, err := tick(path, checkpoint)
	span.SetAttributes(telemetry.Int("signalCount", len(signals)), telemetry.Bool("failed", err != nil))
	span.End()
	counter, _ := telemetry.Meter().Int64Counter("k8g.guardian.signals", metric.WithDescription("Guardian signals produced per continuous-ingestion tick, by source"))
	counter.Add(ctx, int64(len(signals)), metric.WithAttributes(telemetry.String("source", source)))
	return signals, next, err
}

// loadAuditLog reads an audit log file, or standard input when path is "-"
// so a cloud provider's CLI can be piped in (for example
// "aws logs filter-log-events ... | k8g guardian --audit-log -").
// Symlinks are rejected, as for every file supplied via a CLI flag.
func loadAuditLog(path string, stdin io.Reader) ([]guardian.AuditEvent, error) {
	var r io.Reader = stdin
	if path != "-" {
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
		r = f
	}
	events, truncated, err := guardian.ParseAuditLog(r)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("audit log exceeds the %d MiB / %d event bound; split or pre-filter it", guardian.MaxAuditBytes>>20, guardian.MaxAuditEvents)
	}
	return events, nil
}

// loadFalcoLog reads a local Falco JSON alert log, rejecting symlinks.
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

// loadTetragonLog reads a local Tetragon JSON process-visibility export,
// rejecting symlinks.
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
			events, err := loadAuditLog(auditLog, cmd.InOrStdin())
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
	cmd.Flags().StringVar(&before, "before", "", "Earlier evidence bundle, e.g. from 'k8g scan --export'; requires --after")
	cmd.Flags().StringVar(&after, "after", "", "Later evidence bundle of the same cluster and namespace; requires --before")
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Kubernetes audit log file, or - for stdin: JSON lines or an EKS, GKE or AKS log export")
	cmd.Flags().StringVar(&falcoLog, "falco-log", "", "Falco JSON alert log file (json_output=true); reports alerts of Warning and above")
	cmd.Flags().StringVar(&tetragonLog, "tetragon-log", "", "Tetragon JSON export file; reports sensitive file reads, shells, package and network tools")
	cmd.Flags().DurationVar(&correlationWindow, "correlation-window", 0, "Also report signals about one resource seen within this time of each other; 0 is off")
	cmd.Long = `Look for risky changes after the fact, in files you already have:

- two evidence snapshots (--before, --after): workloads scaled to zero,
  many resources gone at once, privileged pods appearing, pod templates
  gaining privileges
- a Kubernetes audit log: RBAC changes, impersonation, exec, attach and
  port-forward into pods, Secret reads and token requests
- a Falco alert log or a Tetragon export: suspicious process activity

Give any combination in one run; each finding is printed as a signal with
its category, resource and explanation. With --correlation-window, signals
about the same resource close together in time are also reported as one
correlated signal.

guardian only observes: it reads local files and never blocks or changes
anything. To follow logs that keep growing and send notifications, use the
watch-* subcommands; to block risky requests as they happen, use
'k8g guardian-webhook'.`
	cmd.Example = `# Compare snapshots taken before and after a deploy to shop
k8g guardian --before shop-before.json --after shop-after.json

# Check an audit log exported from EKS (CloudWatch Logs)
k8g guardian --audit-log eks-audit.json

# Read audit events from standard input, as JSON
cat audit.log | k8g guardian --audit-log - -o json

# Combine Falco and Tetragon and link related signals within 30s
k8g guardian --falco-log falco.json --tetragon-log tetragon.json \
  --correlation-window 30s`
	cmd.AddCommand(guardianWatchAuditLogCommand(out))
	cmd.AddCommand(guardianWatchFalcoLogCommand(out))
	cmd.AddCommand(guardianWatchTetragonLogCommand(out))
	cmd.AddCommand(guardianWatchRuntimeCommand(out))
	return cmd
}

// guardianWatchCommand is the shared implementation behind watch-audit-log,
// watch-falco-log and watch-tetragon-log; only the log flag and the Tick
// function differ.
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
		st, err := os.Lstat(logPath)
		if err != nil {
			return fail(1, "cannot read --"+logFlagName+": "+err.Error())
		}
		if !st.Mode().IsRegular() {
			return fail(2, "--"+logFlagName+" must be a regular file, not a symlink")
		}
		checkpointPath, checkpoint, err := loadGuardianCheckpoint(logFor(cmd, "guardian"), logPath, checkpointPath)
		if err != nil {
			return checkpointFailure(err)
		}
		var webhook *notify.Webhook
		if webhookURL != "" {
			if _, err := notify.CheckWebhookURL(webhookURL); err != nil {
				return fail(2, "--notify-webhook: "+err.Error())
			}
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
		// One Dedup per destination so a failure at one destination neither
		// suppresses delivery to the others nor blocks its own retry.
		dedupWindow := interval * 1000 // generous: a long-running watch should rarely re-notify the same signal
		webhookDedup := notify.NewDedup(dedupWindow, 4096)
		slackDedup := notify.NewDedup(dedupWindow, 4096)
		teamsDedup := notify.NewDedup(dedupWindow, 4096)
		log := logFor(cmd, "guardian")
		ctx := cmd.Context()
		enc := json.NewEncoder(evidence.JSONWriter(out))
		for n := 0; samples == 0 || n < samples; n++ {
			signals, next, err := tickTraced(ctx, logFlagName, tick, logPath, checkpoint)
			if err != nil {
				return fail(1, "cannot tick --"+logFlagName+": "+err.Error())
			}
			// The checkpoint is saved only after this tick's signals were
			// emitted. Saving first would permanently lose them on a crash,
			// because the next Tick resumes after the advanced offset. Saving
			// last can re-emit on a crash instead, which is safe: signal IDs
			// are deterministic.
			now := time.Now().UTC()
			for _, s := range signals {
				if err := enc.Encode(s); err != nil {
					return fail(1, "cannot write signal")
				}
				if webhook != nil && webhookDedup.ShouldSend(s.ID, now) {
					if err := webhook.Send(ctx, "guardian-signal", s); err != nil {
						log.Warnf("guardian signal notification delivery failed: %s", err)
						webhookDedup.MarkFailed(s.ID)
					}
				}
				if slack != nil && slackDedup.ShouldSend(s.ID, now) {
					if err := slack.SendGuardianSignal(ctx, s); err != nil {
						log.Warnf("Slack guardian signal notification delivery failed: %s", err)
						slackDedup.MarkFailed(s.ID)
					}
				}
				if teams != nil && teamsDedup.ShouldSend(s.ID, now) {
					if err := teams.SendGuardianSignal(ctx, s); err != nil {
						log.Warnf("Teams guardian signal notification delivery failed: %s", err)
						teamsDedup.MarkFailed(s.ID)
					}
				}
			}
			reportDedupSuppressed(log, 0, webhookDedup, slackDedup, teamsDedup)
			if next != checkpoint {
				if err := guardian.SaveCheckpoint(checkpointPath, next); err != nil {
					return fail(1, "cannot persist checkpoint: "+storageError(err))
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
	cmd.Flags().StringVar(&checkpointPath, "checkpoint-file", "", "Read-position file, in a folder only you can write (default: under $K8G_STATE_DIR or cache)")
	cmd.Flags().DurationVar(&interval, "interval", 10*time.Second, "Time between checks of the log, from 1s to 5m")
	cmd.Flags().IntVar(&samples, "samples", 0, "Stop after this many checks; 0 runs until Ctrl+C")
	cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "URL that receives each new signal as a JSON POST")
	cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "File with the secret that HMAC-signs --notify-webhook posts (X-K8G-Signature)")
	cmd.Flags().StringVar(&slackWebhookURL, "notify-slack-webhook", "", "Slack incoming webhook URL that receives each new signal")
	cmd.Flags().StringVar(&teamsWebhookURL, "notify-teams-webhook", "", "Microsoft Teams incoming webhook URL that receives each new signal")
	return cmd
}

// loadGuardianCheckpoint resolves and loads the checkpoint for logPath.
// An explicit path is used as given; otherwise the private
// guardian.DefaultCheckpointPath is used, falling back once to a trusted
// checkpoint at guardian.LegacyCheckpointPathFor so an upgrade resumes
// instead of re-reading the whole log. A checkpoint that fails
// LoadCheckpoint's trust checks is ignored with a warning and the log is
// re-read from its start (bounded per tick): re-emitting old signals is
// safe because their IDs are deterministic, while trusting a planted
// offset could hide new ones. Other errors are returned.
func loadGuardianCheckpoint(log *logx.Logger, logPath, explicit string) (string, guardian.Checkpoint, error) {
	path := explicit
	if path == "" {
		var err error
		if path, err = guardian.DefaultCheckpointPath(logPath); err != nil {
			return "", guardian.Checkpoint{}, err
		}
	}
	_, statErr := os.Lstat(path)
	checkpoint, err := guardian.LoadCheckpoint(path)
	if errors.Is(err, guardian.ErrUntrustedCheckpoint) {
		// Replace it now rather than at the first save: in a shared sticky
		// directory another user's planted file cannot be replaced, and
		// failing here with a clear message beats failing every pass.
		if serr := guardian.SaveCheckpoint(path, guardian.Checkpoint{}); serr != nil {
			return "", guardian.Checkpoint{}, fmt.Errorf("%w: checkpoint %s is untrusted and cannot be replaced; keep it in a directory only this user can write (another user may have planted it): %v; %v", guardian.ErrUnsafeCheckpointDir, path, err, serr)
		}
		log.Warnf("replaced untrusted checkpoint %s and re-reading %s from its start: %s", path, logPath, err)
		return path, guardian.Checkpoint{}, nil
	}
	if err != nil {
		return "", guardian.Checkpoint{}, err
	}
	if explicit == "" && errors.Is(statErr, os.ErrNotExist) {
		legacy := guardian.LegacyCheckpointPathFor(logPath)
		if _, err := os.Lstat(legacy); err == nil {
			old, err := guardian.LoadCheckpoint(legacy)
			if err != nil {
				log.Warnf("not resuming from the previous release's checkpoint %s, re-reading %s from its start: %s", legacy, logPath, err)
				return path, guardian.Checkpoint{}, nil
			}
			log.Infof("resuming from the previous release's checkpoint %s; it is saved to %s from now on and the old file can be deleted", legacy, path)
			return path, old, nil
		}
	}
	return path, checkpoint, nil
}

// checkpointFailure maps a loadGuardianCheckpoint error to an exit: a
// configuration problem (unsafe directory, unusable state directory) is
// exit 2 with the actionable message, anything else exit 1.
func checkpointFailure(err error) error {
	if errors.Is(err, guardian.ErrUnsafeCheckpointDir) || errors.Is(err, guardian.ErrNoStateDir) {
		return fail(2, "cannot use the guardian checkpoint: "+err.Error())
	}
	return fail(1, "cannot read the guardian checkpoint: "+err.Error())
}

// guardianWatchNote ends the help of every guardian watch-* command.
const guardianWatchNote = `

The read position is saved in a private checkpoint file after each check,
so a restarted watch continues where it stopped instead of re-reading the
whole log. Each new signal can also go to a generic webhook (HMAC-signed
with --notify-webhook-secret-file), Slack or Microsoft Teams; the same signal
is not sent twice to one destination.

The watch only observes: it reads local regular files (symlinks are
refused) and never blocks or changes anything. Stop it with Ctrl+C, or
use --samples to stop after a fixed number of checks.`

// guardianWatchAuditLogCommand tails an audit log continuously, persisting
// a Checkpoint between ticks so a restart resumes where it left off, and
// sends each new Signal to the configured notification destinations.
func guardianWatchAuditLogCommand(out io.Writer) *cobra.Command {
	cmd := guardianWatchCommand(out, "watch-audit-log",
		"Follow a growing audit log and notify on new signals",
		"audit-log", "Audit log to follow: a regular file of audit.k8s.io/v1 JSON lines; required",
		guardian.Tick)
	cmd.Long = `Follow a Kubernetes audit log that keeps growing, like 'tail -f', and
print each new signal as one JSON line: RBAC changes, impersonation, exec,
attach and port-forward into pods, Secret reads and token requests (the
same checks as 'k8g guardian --audit-log'). The file must be the API
server's log backend output: audit.k8s.io/v1 events, one JSON per line.` + guardianWatchNote
	cmd.Example = `# Follow the API server's audit log and print new signals
k8g guardian watch-audit-log --audit-log /var/log/kubernetes/audit.log

# Also send each new signal to Slack
k8g guardian watch-audit-log --audit-log /var/log/kubernetes/audit.log \
  --notify-slack-webhook "$SLACK_WEBHOOK_URL"

# Read only what is new since the last run, then exit (for cron)
k8g guardian watch-audit-log --audit-log audit.log --samples 1`
	return cmd
}

// guardianWatchFalcoLogCommand is the Falco counterpart of
// guardianWatchAuditLogCommand.
func guardianWatchFalcoLogCommand(out io.Writer) *cobra.Command {
	cmd := guardianWatchCommand(out, "watch-falco-log",
		"Follow a growing Falco log and notify on new signals",
		"falco-log", "Falco JSON alert log to follow (json_output=true), a regular file; required",
		guardian.TickFalco)
	cmd.Long = `Follow a Falco alert log that keeps growing, like 'tail -f', and print
each new alert of Warning severity or above as one JSON line (the same
check as 'k8g guardian --falco-log'). Falco must write JSON alerts to a
file (json_output: true and a file_output).` + guardianWatchNote
	cmd.Example = `# Follow Falco's alert file and print new signals
k8g guardian watch-falco-log --falco-log /var/log/falco/events.json

# Also send each new signal to Microsoft Teams
k8g guardian watch-falco-log --falco-log /var/log/falco/events.json \
  --notify-teams-webhook "$TEAMS_WEBHOOK_URL"`
	return cmd
}

// guardianWatchTetragonLogCommand is the Tetragon counterpart of
// guardianWatchAuditLogCommand.
func guardianWatchTetragonLogCommand(out io.Writer) *cobra.Command {
	cmd := guardianWatchCommand(out, "watch-tetragon-log",
		"Follow a Tetragon export and notify on new signals",
		"tetragon-log", "Tetragon JSON export to follow (its exportFilename), a regular file; required",
		guardian.TickTetragon)
	cmd.Long = `Follow a Tetragon JSON export that keeps growing, like 'tail -f', and
print each new signal as one JSON line: sensitive file reads, interactive
shells, package managers and network tools started in containers (the
same checks as 'k8g guardian --tetragon-log').` + guardianWatchNote
	cmd.Example = `# Follow Tetragon's export file and print new signals
k8g guardian watch-tetragon-log \
  --tetragon-log /var/run/cilium/tetragon/tetragon.log

# Post each new signal, HMAC-signed, to your own endpoint
k8g guardian watch-tetragon-log --tetragon-log tetragon.log \
  --notify-webhook https://alerts.example.com/k8g \
  --notify-webhook-secret-file ~/.k8g/notify-secret`
	return cmd
}

// guardianWatchRuntimeCommand ticks any configured subset of --audit-log,
// --falco-log and --tetragon-log on one interval, each with its own
// Checkpoint, merges the tick's signals and, when --correlation-window > 0,
// runs guardian.Correlate over that batch before notifying.
//
// Correlation is scoped to one tick's batch: a Falco alert and a Tetragon
// process_exec for the same action arrive milliseconds apart, so they
// almost always share a tick. A cross-tick window would re-emit the same
// correlated signal on every tick it stays buffered.
func guardianWatchRuntimeCommand(out io.Writer) *cobra.Command {
	var auditLog, falcoLog, tetragonLog string
	var auditCheckpointPath, falcoCheckpointPath, tetragonCheckpointPath string
	var correlationWindow time.Duration
	var webhookURL, webhookSecretFile, slackWebhookURL, teamsWebhookURL string
	var interval time.Duration
	var samples int
	cmd := &cobra.Command{Use: "watch-runtime", Short: "Follow audit, Falco and Tetragon logs together", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
			ckptPath, checkpoint, err := loadGuardianCheckpoint(logFor(cmd, "guardian"), path, ckptFlag)
			if err != nil {
				return checkpointFailure(err)
			}
			sources = append(sources, &source{name: name, path: path, checkpoint: checkpoint, ckptPath: ckptPath, tick: tick})
			return nil
		}
		if err := addSource("audit", auditLog, auditCheckpointPath, guardian.Tick); err != nil {
			var exit *ExitError
			if errors.As(err, &exit) {
				return err
			}
			return fail(1, "cannot read --audit-log: "+err.Error())
		}
		if err := addSource("falco", falcoLog, falcoCheckpointPath, guardian.TickFalco); err != nil {
			var exit *ExitError
			if errors.As(err, &exit) {
				return err
			}
			return fail(1, "cannot read --falco-log: "+err.Error())
		}
		if err := addSource("tetragon", tetragonLog, tetragonCheckpointPath, guardian.TickTetragon); err != nil {
			var exit *ExitError
			if errors.As(err, &exit) {
				return err
			}
			return fail(1, "cannot read --tetragon-log: "+err.Error())
		}
		var webhook *notify.Webhook
		if webhookURL != "" {
			if _, err := notify.CheckWebhookURL(webhookURL); err != nil {
				return fail(2, "--notify-webhook: "+err.Error())
			}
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
		log := logFor(cmd, "guardian")
		ctx := cmd.Context()
		enc := json.NewEncoder(evidence.JSONWriter(out))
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
						return fail(1, "cannot persist "+s.name+" checkpoint: "+storageError(err))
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
						log.Warnf("guardian signal notification delivery failed: %s", err)
						webhookDedup.MarkFailed(sig.ID)
					}
				}
				if slack != nil && slackDedup.ShouldSend(sig.ID, now) {
					if err := slack.SendGuardianSignal(ctx, sig); err != nil {
						log.Warnf("Slack guardian signal notification delivery failed: %s", err)
						slackDedup.MarkFailed(sig.ID)
					}
				}
				if teams != nil && teamsDedup.ShouldSend(sig.ID, now) {
					if err := teams.SendGuardianSignal(ctx, sig); err != nil {
						log.Warnf("Teams guardian signal notification delivery failed: %s", err)
						teamsDedup.MarkFailed(sig.ID)
					}
				}
			}
			reportDedupSuppressed(log, 0, webhookDedup, slackDedup, teamsDedup)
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
	cmd.Long = `Follow any combination of a Kubernetes audit log, a Falco alert log and
a Tetragon export at once, each with its own saved read position, and
print each new signal as one JSON line. Signals about the same resource
found in the same check within --correlation-window are also reported as
one correlated signal, e.g. a Falco shell alert and the Tetragon process
event for the same pod. Give at least one of the three logs.` + guardianWatchNote
	cmd.Example = `# Follow Falco and Tetragon together and link related signals
k8g guardian watch-runtime --falco-log /var/log/falco/events.json \
  --tetragon-log /var/run/cilium/tetragon/tetragon.log

# Follow all three logs and send each new signal to Slack
k8g guardian watch-runtime --audit-log audit.log --falco-log falco.json \
  --tetragon-log tetragon.log --notify-slack-webhook "$SLACK_WEBHOOK_URL"`
	cmd.Flags().StringVar(&auditLog, "audit-log", "", "Audit log to follow: a regular file of audit.k8s.io/v1 JSON lines")
	cmd.Flags().StringVar(&falcoLog, "falco-log", "", "Falco JSON alert log to follow (json_output=true), a regular file")
	cmd.Flags().StringVar(&tetragonLog, "tetragon-log", "", "Tetragon JSON export to follow (its exportFilename), a regular file")
	cmd.Flags().StringVar(&auditCheckpointPath, "audit-checkpoint-file", "", "Read-position file for --audit-log, in a folder only you can write (default: under $K8G_STATE_DIR)")
	cmd.Flags().StringVar(&falcoCheckpointPath, "falco-checkpoint-file", "", "Read-position file for --falco-log, in a folder only you can write (default: under $K8G_STATE_DIR)")
	cmd.Flags().StringVar(&tetragonCheckpointPath, "tetragon-checkpoint-file", "", "Read-position file for --tetragon-log, in a folder only you can write (default: under $K8G_STATE_DIR)")
	cmd.Flags().DurationVar(&correlationWindow, "correlation-window", 30*time.Second, "Also report signals about one resource seen in the same check within this time; 0 is off")
	cmd.Flags().DurationVar(&interval, "interval", 10*time.Second, "Time between checks of the log, from 1s to 5m")
	cmd.Flags().IntVar(&samples, "samples", 0, "Stop after this many checks; 0 runs until Ctrl+C")
	cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "URL that receives each new signal as a JSON POST")
	cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "File with the secret that HMAC-signs --notify-webhook posts (X-K8G-Signature)")
	cmd.Flags().StringVar(&slackWebhookURL, "notify-slack-webhook", "", "Slack incoming webhook URL that receives each new signal")
	cmd.Flags().StringVar(&teamsWebhookURL, "notify-teams-webhook", "", "Microsoft Teams incoming webhook URL that receives each new signal")
	return cmd
}

func renderGuardian(out io.Writer, signals []guardian.Signal, format string) error {
	if format == "json" {
		enc := json.NewEncoder(evidence.JSONWriter(out))
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"signals": signals})
	}
	if format == "yaml" {
		raw, err := json.Marshal(map[string]any{"signals": signals})
		if err != nil {
			return err
		}
		raw, err = safeYAML(raw)
		if err != nil {
			return err
		}
		_, err = out.Write(raw)
		return err
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "CATEGORY\tSTATUS\tRESOURCE\tEXPLANATION")
	for _, s := range guardianRows(signals) {
		resource := "-/-/-"
		if s.Resource != nil {
			resource = fmt.Sprintf("%s/%s/%s", evidence.Safe(s.Resource.Kind), evidence.Safe(s.Resource.Namespace), evidence.Safe(s.Resource.Name))
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", s.Category, s.Status, resource, evidence.Safe(s.Explanation))
	}
	fmt.Fprintln(w, "Observation only: nothing here was blocked, denied or mutated.")
	return w.Flush()
}

// guardianRows orders signals for the table: correlated groups first, as
// they tie several signals to one object, denied attempts last; then by
// category, newest first, resource and ID.
func guardianRows(signals []guardian.Signal) []guardian.Signal {
	weight := func(s guardian.Signal) int {
		switch {
		case s.Category == "correlated-runtime-signal":
			return 0
		case strings.HasSuffix(s.Category, "-denied"):
			return 2
		}
		return 1
	}
	resource := func(s guardian.Signal) string {
		if s.Resource == nil {
			return ""
		}
		return s.Resource.Kind + "/" + s.Resource.Namespace + "/" + s.Resource.Name
	}
	return sortedRows(signals, func(a, b guardian.Signal) int {
		return cmp.Or(
			cmp.Compare(weight(a), weight(b)),
			cmp.Compare(a.Category, b.Category),
			newestFirst(a.DetectedAt, b.DetectedAt),
			cmp.Compare(resource(a), resource(b)),
			cmp.Compare(a.ID, b.ID),
		)
	})
}
