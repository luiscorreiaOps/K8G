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
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/graph"
	"github.com/luiscorreiaOps/K8G/internal/guardian"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/monitor"
	"github.com/luiscorreiaOps/K8G/internal/notify"
	"github.com/luiscorreiaOps/K8G/internal/planner"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"github.com/luiscorreiaOps/K8G/internal/store"
	"github.com/spf13/cobra"
	"k8s.io/client-go/dynamic"
)

// outboxMaxAttempts bounds DrainOutbox attempts per pending notification,
// across samples and restarts, before it is dead-lettered. It exceeds
// notify's in-process retry limit (at most 5) because the outbox exists to
// outlast failures longer than one process's retries.
const outboxMaxAttempts = 10

// outboxSender delivers one outbox entry to its destination, decoding the
// payload back into domain.Incident or guardian.Signal for the formatted
// destinations; the webhook forwards the bytes as-is. Its errors are
// deliveryReason's short text: they are stored in the outbox and logged,
// and a destination URL can be a credential.
func outboxSender(webhook *notify.Webhook, slack *notify.Slack, teams *notify.Teams, pagerDuty *notify.PagerDuty, jira *notify.Jira, serviceNow *notify.ServiceNow) incidentstore.OutboxSend {
	// MaxAttempts is forced to 1: the outbox already retries with backoff
	// across drains, so in-process retries would only compound and slow each
	// drain.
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
	if pagerDuty != nil {
		single := *pagerDuty
		single.MaxAttempts = 1
		pagerDuty = &single
	}
	deliver := func(ctx context.Context, destination, event string, payload []byte) error {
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
		case "jira":
			if jira == nil {
				return errors.New("jira destination no longer configured")
			}
			var incident domain.Incident
			if err := json.Unmarshal(payload, &incident); err != nil {
				return err
			}
			switch event {
			case "incident":
				return jira.SendIncident(ctx, incident)
			case "incident-resolved":
				return jira.ResolveIncident(ctx, incident)
			}
		case "servicenow":
			if serviceNow == nil {
				return errors.New("servicenow destination no longer configured")
			}
			var incident domain.Incident
			if err := json.Unmarshal(payload, &incident); err != nil {
				return err
			}
			switch event {
			case "incident":
				return serviceNow.SendIncident(ctx, incident)
			case "incident-resolved":
				return serviceNow.ResolveIncident(ctx, incident)
			}
		case "pagerduty":
			if pagerDuty == nil {
				return errors.New("pagerduty destination no longer configured")
			}
			switch event {
			case "incident":
				var incident domain.Incident
				if err := json.Unmarshal(payload, &incident); err != nil {
					return err
				}
				return pagerDuty.SendIncident(ctx, incident)
			case "incident-resolved":
				var incident domain.Incident
				if err := json.Unmarshal(payload, &incident); err != nil {
					return err
				}
				return pagerDuty.ResolveIncident(ctx, incident.ID)
			case "guardian-signal":
				var signal guardian.Signal
				if err := json.Unmarshal(payload, &signal); err != nil {
					return err
				}
				return pagerDuty.SendGuardianSignal(ctx, signal)
			}
		}
		return fmt.Errorf("unknown outbox destination/event %q/%q", destination, event)
	}
	return func(ctx context.Context, destination, event string, payload []byte) error {
		if err := deliver(ctx, destination, event, payload); err != nil {
			return errors.New(deliveryReason(err))
		}
		return nil
	}
}

func watchCommand(out io.Writer, cfg *config.Config, output *string, requireComplete *bool, failOn *string, allNamespaces *bool, collect func(context.Context) (domain.Bundle, error), connect func() (dynamic.Interface, error)) *cobra.Command {
	var count int
	var interval time.Duration
	var storeDir, storeKeyFile string
	var storeKeep int
	var storeBytes int64
	var webhookURL, webhookSecretFile, slackWebhookURL, teamsWebhookURL, pagerDutyKeyFile, pagerDutyEventsURL string
	var jiraURL, jiraProject, jiraIssueType, jiraCredentialsFile, jiraResolveTransition string
	var serviceNowOpts serviceNowOptions
	var anomalyExcludeFlags []string
	var triggerOnChange bool
	var baselineFile string
	var outboxDB string
	var dbMaxBytes int64
	var investigate bool
	rf := &rankingFlags{}
	extFlags := &externalAnalyzerFlags{}
	extFlags.learned.decl = &learnedDecl{cfg: cfg}
	var retrainEvery int
	guardFlags := &rankingGuardFlags{}
	cmd := &cobra.Command{Use: "watch", Short: "Sample read-only snapshots within count and total time limits", Long: watchLong, Example: watchExample, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if count < 1 || count > 60 || interval < time.Second || interval > 5*time.Minute {
			return fail(2, "samples must be 1..60 and interval must be 1s..5m")
		}
		log := logFor(cmd, "watch")
		if investigate && outboxDB == "" {
			return fail(2, "--investigate requires --db (its own hypotheses/plans are persisted there, by incident ID)")
		}
		if err := rf.validate(cmd, outboxDB); err != nil {
			return err
		}
		extRunner, err := extFlags.build()
		if err != nil {
			return err
		}
		defer extRunner.Close()
		localRules, err := extFlags.rules(cmd.Context())
		if err != nil {
			return err
		}
		var augment monitor.Augment
		if extRunner != nil || localRules != nil || len(extFlags.learned.dirs) > 0 {
			augment = func(ctx context.Context, b domain.Bundle, r *domain.Report) {
				r.AdvisorySeverityCap = extFlags.advisoryCap()
				extRunner.Apply(ctx, b, r)
				localRules.Apply(b, r, time.Now())
				extFlags.learned.annotate(ctx, r, b.CollectedAt)
			}
		}
		if retrainEvery < 1 || retrainEvery > 1000 {
			return fail(2, "--ranking-retrain-every must be 1..1000")
		}
		if !rf.enabled && cmd.Flags().Changed("ranking-retrain-every") {
			return fail(2, "--ranking-retrain-every requires --ranking")
		}
		guards, gates := ranking.DefaultGuards(), ranking.DefaultGates()
		for _, name := range []string{"actor-share", "burst-window", "min-actors", "min-sources"} {
			if !rf.enabled && cmd.Flags().Changed("ranking-"+name) {
				return fail(2, "--ranking-"+name+" requires --ranking")
			}
		}
		if rf.enabled {
			if err := guardFlags.apply(cmd.Context(), cmd.Flags(), &guards, &gates); err != nil {
				return err
			}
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
		var pagerDuty *notify.PagerDuty
		if pagerDutyEventsURL != "" && pagerDutyKeyFile == "" {
			return fail(2, "--notify-pagerduty-events-url requires --notify-pagerduty-routing-key-file")
		}
		if pagerDutyKeyFile != "" {
			key, err := readPrivateSecret(pagerDutyKeyFile)
			if err != nil {
				return fail(2, "cannot read PagerDuty routing key file: "+err.Error())
			}
			if _, err := notify.CheckPagerDutyEventsURL(pagerDutyEventsURL); err != nil {
				return fail(2, "--notify-pagerduty-events-url: "+err.Error())
			}
			pagerDuty = &notify.PagerDuty{RoutingKey: key, EventsURL: pagerDutyEventsURL}
		}
		jira, jiraErr := jiraFromFlags(jiraURL, jiraProject, jiraIssueType, jiraCredentialsFile)
		if jiraErr != nil {
			return jiraErr
		}
		if jira != nil {
			jira.ResolveTransition = jiraResolveTransition
		} else if jiraResolveTransition != "" {
			return fail(2, "--notify-jira-resolve-transition requires --notify-jira-url")
		}
		serviceNow, serviceNowErr := serviceNowFromFlags(serviceNowOpts)
		if serviceNowErr != nil {
			return serviceNowErr
		}
		// One Dedup per destination: a fingerprint is marked sent only for the
		// destination that accepted it, so a failure at one destination is
		// retried on the next sample regardless of the others.
		webhookDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		slackDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		teamsDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		pagerDutyDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		jiraDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		serviceNowDedup := notify.NewDedup(interval*time.Duration(count+1), 256)
		timeout, _ := time.ParseDuration(cfg.Timeout)
		if wait := interval * time.Duration(count-1); count > 1 && wait >= timeout {
			log.Warnf("--samples %d every --interval %s wait %s between snapshots alone, more than --timeout %s for the whole run: the last samples will not run (raise --timeout above %s plus collection time)", count, interval, wait, cfg.Timeout, wait)
		}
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
			if errors.Is(err, os.ErrExist) {
				return fail(1, "--store-dir "+storeDir+" already exists: each watch run writes a new directory of its own, so two runs (two terminals) never write into one; name another")
			}
			if err != nil {
				return fail(1, "cannot create private run directory: "+err.Error())
			}
			defer archive.Close()
			if err := archive.KeepNewest(storeKeep); err != nil {
				return fail(2, err.Error())
			}
		} else if cmd.Flags().Changed("store-max-bytes") || cmd.Flags().Changed("store-keep") || storeKeyFile != "" {
			return fail(2, "store-max-bytes/store-keep/store-key-file require store-dir")
		}
		if dbMaxBytes != 0 && (outboxDB == "" || dbMaxBytes < 1<<20) {
			return fail(2, "--db-max-bytes needs --db and at least 1048576 (1 MiB)")
		}
		var outbox *incidentstore.Store
		var drains *watchOutbox
		if outboxDB != "" {
			var err error
			outbox, err = incidentstore.Open(outboxDB)
			if err != nil {
				return fail(1, "cannot open --db database: "+storageError(err))
			}
			defer outbox.Close()
			// Registered after Close, so it runs first: the last delivery
			// pass ends (within one interval, or outboxStopGrace once
			// stopping) before the database closes.
			drains = newWatchOutbox(outbox, interval, outboxSender(webhook, slack, teams, pagerDuty, jira, serviceNow), log, outboxDB)
			defer drains.wait()
			if dbMaxBytes > 0 {
				if err := outbox.LimitWAL(cmd.Context(), dbMaxBytes); err != nil {
					return fail(1, "cannot configure --db: "+storageError(err))
				}
			}
		}
		var learner *watchRanking
		if rf.enabled {
			var err error
			if err := applyScoringRankingKey(cmd.Context(), outbox); err != nil {
				return err
			}
			learner, err = newWatchRanking(cmd.Context(), outbox, rf.scope, retrainEvery, guards, gates, log)
			if err != nil {
				return fail(1, "cannot start ranking: "+err.Error())
			}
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
		// investigatedIncidents limits automatic --investigate to once per
		// incident per process, so a long-lived incident is not re-investigated
		// every sample. It is not persisted, so a restart investigates again.
		investigatedIncidents := map[string]bool{}
		// openIncidents holds the incidents notified in the previous sample.
		// One that is absent from a later complete sample has cleared: its
		// PagerDuty alert is resolved, its Jira issue commented (and
		// transitioned when configured) and its ServiceNow incident noted (and
		// resolved when configured). A partial sample resolves nothing,
		// because an incident may only be missing from what was collected.
		openIncidents := map[string]domain.Incident{}
		var clearedIncidents []domain.Incident
		var trigger chan struct{}
		if triggerOnChange {
			client, err := connect()
			if err != nil {
				return fail(1, "cannot establish watch connection: "+err.Error())
			}
			trigger = make(chan struct{}, 1)
			collector.WatchTriggerWithNotice(ctx, client, cfg.Namespace, *allNamespaces, trigger, func(msg string) {
				log.Warnf("%s; --interval still applies", msg)
			})
		}
		var destinations []string
		for _, d := range []struct {
			name string
			on   bool
		}{{"webhook", webhook != nil}, {"slack", slack != nil}, {"teams", teams != nil}, {"pagerduty", pagerDuty != nil}, {"jira", jira != nil}, {"servicenow", serviceNow != nil}} {
			if d.on {
				destinations = append(destinations, d.name)
			}
		}
		scope := cfg.Namespace
		if *allNamespaces {
			scope = "all namespaces"
		}
		storeSummary := orOff(storeDir)
		if storeDir != "" && storeKeep > 0 {
			storeSummary += fmt.Sprintf(" (keep newest %d)", storeKeep)
		}
		log.Banner("K8G watch", logx.F("version", versionLabel()), logx.F("scope", scope), logx.F("samples", fmt.Sprintf("%d every %s (trigger on change: %t)", count, interval, triggerOnChange)),
			logx.F("timeout", cfg.Timeout), logx.F("store", storeSummary), logx.F("db", orOff(outboxDB)), logx.F("notify", orOff(strings.Join(destinations, ", "))), logx.F("investigate", investigate), logx.F("ranking", rankingSummary(rf, retrainEvery)))
		started := time.Now()
		persistFailures := 0
		// persist runs one write to --db. With --db-max-bytes, a write the
		// file has no room for trims the oldest history and is retried once,
		// so a full database never stops the watch.
		persist := func(write func() error) error {
			err := write()
			if err != nil && dbMaxBytes > 0 && incidentstore.IsFull(err) {
				if t, terr := outbox.Trim(cmd.Context(), 0.25); t.Total() > 0 {
					log.WarnEvery("db-trim-full", "--db had no room; removed the oldest history (%s) and retried", t)
					err = write()
				} else if terr != nil {
					log.WarnEvery("db-trim-failed", "--db had no room and trimming failed: %s", storageError(terr))
				}
			}
			return err
		}
		caseLogOverBudget := false
		fitBudget := func() {
			if dbMaxBytes <= 0 {
				return
			}
			t, err := outbox.FitBudget(cmd.Context(), dbMaxBytes)
			if errors.Is(err, incidentstore.ErrCaseLogOverBudget) {
				// The case log is never shortened; trimming the rest could
				// not fit the budget, so nothing is trimmed. Said once.
				if !caseLogOverBudget {
					caseLogOverBudget = true
					log.Warnf("--db-max-bytes: %s; the case log is never shortened, so no other history is trimmed to fit the budget: raise --db-max-bytes", err)
				}
			} else if err != nil {
				log.WarnEvery("db-budget", "cannot keep --db within --db-max-bytes: %s", storageError(err))
			} else if t.Total() > 0 {
				log.Infof("--db reached its --db-max-bytes budget; removed the oldest history (%s)", t)
			}
		}
		err = monitor.RunAugmented(ctx, count, interval, anomalyExceptions, trigger, baselineFile, collectAndSave, augment, func(s monitor.Sample) error {
			s.SavedBundle = saved
			// With ranking, incidents are persisted before rendering so their
			// history (occurrences, reopens) is current when they are scored.
			persisted := false
			if learner != nil {
				if err := persist(func() error {
					return outbox.Upsert(cmd.Context(), s.Report.Cluster, s.Report.Namespace, s.Report.Incidents, time.Now().UTC(), domain.ResolvableCoverage(s.Report.Coverage), s.SavedBundle)
				}); err != nil {
					persistFailures++
					log.WarnEvery("persist-incidents", "cannot persist incidents: %s", storageError(err))
				}
				persisted = true
				learner.sample(cmd.Context(), &s)
			}
			if err := renderSample(out, s, *output); err != nil {
				return fail(1, "cannot write watch sample")
			}
			log.Infof("sample %d: %s collection, %d finding(s), %d incident(s), %d anomaly signal(s)", s.Sequence, s.Report.Status, len(s.Report.Findings), len(s.Report.Incidents), len(s.Anomaly)+len(s.ResourceAnomaly))
			if !domain.ResolvableCoverage(s.Report.Coverage) {
				log.WarnEvery("partial", "sample %d collection was partial; incidents are not resolved from it (see the report's coverage)", s.Sequence)
			}
			clearedIncidents = clearedIncidents[:0]
			if pagerDuty != nil || jira != nil || serviceNow != nil {
				current := map[string]domain.Incident{}
				for _, incident := range s.Report.Incidents {
					current[incident.ID] = incident
				}
				if domain.ResolvableCoverage(s.Report.Coverage) {
					for id, incident := range openIncidents {
						if _, still := current[id]; !still {
							clearedIncidents = append(clearedIncidents, incident)
							delete(openIncidents, id)
						}
					}
				}
				for id, incident := range current {
					openIncidents[id] = incident
				}
			}
			if outbox != nil {
				// Durable path: enqueue each incident/signal per destination
				// (EnqueueNotification skips pairs already pending), then drain
				// everything pending, including leftovers from earlier samples
				// or runs. Unlike the in-memory Dedup path, entries survive
				// restarts until delivered or dead-lettered after
				// outboxMaxAttempts.
				now := time.Now().UTC()
				if !persisted {
					if err := persist(func() error {
						return outbox.Upsert(cmd.Context(), s.Report.Cluster, s.Report.Namespace, s.Report.Incidents, now, domain.ResolvableCoverage(s.Report.Coverage), s.SavedBundle)
					}); err != nil {
						persistFailures++
						log.WarnEvery("persist-incidents", "cannot persist incidents: %s", storageError(err))
					}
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
						log.Warnf("cannot enqueue outbox notification: %s", err)
					}
				}
				// An incident is in every sample while it stays open, so it
				// is enqueued once per open period (a new period starts when
				// it resolved and came back), not once per sample.
				alreadyDelivered := 0
				enqueueOnce := func(destination string, configured bool, fingerprint, event string, data any) {
					if !configured {
						return
					}
					raw, err := json.Marshal(data)
					if err != nil {
						return
					}
					enqueued, err := outbox.EnqueueNotificationOnce(cmd.Context(), destination, fingerprint, event, raw, now)
					if err != nil {
						log.Warnf("cannot enqueue outbox notification: %s", err)
					} else if !enqueued {
						alreadyDelivered++
					}
				}
				period := func(incident domain.Incident) string {
					fp, err := outbox.IncidentNotificationFingerprint(cmd.Context(), incident.ID)
					if err != nil {
						log.Warnf("cannot read incident history for its notification key: %s", err)
						return incident.ID
					}
					return fp
				}
				for _, incident := range s.Report.Incidents {
					fp := period(incident)
					enqueueOnce("webhook", webhook != nil, fp, "incident", incident)
					enqueueOnce("slack", slack != nil, fp, "incident", incident)
					enqueueOnce("teams", teams != nil, fp, "incident", incident)
					enqueueOnce("pagerduty", pagerDuty != nil, fp, "incident", incident)
					enqueueOnce("jira", jira != nil, fp, "incident", incident)
					enqueueOnce("servicenow", serviceNow != nil, fp, "incident", incident)
				}
				for _, incident := range clearedIncidents {
					fp := "resolved:" + period(incident)
					enqueueOnce("pagerduty", pagerDuty != nil, fp, "incident-resolved", incident)
					enqueueOnce("jira", jira != nil, fp, "incident-resolved", incident)
					enqueueOnce("servicenow", serviceNow != nil, fp, "incident-resolved", incident)
				}
				if alreadyDelivered > 0 {
					log.Infof("sample %d: %d notification(s) not re-sent: already queued or delivered for the incident's current open period", s.Sequence, alreadyDelivered)
				}
				for _, signal := range s.Guardian {
					enqueue("webhook", webhook != nil, signal.ID, "guardian-signal", signal)
					enqueue("slack", slack != nil, signal.ID, "guardian-signal", signal)
					enqueue("teams", teams != nil, signal.ID, "guardian-signal", signal)
					enqueue("pagerduty", pagerDuty != nil, signal.ID, "guardian-signal", signal)
				}
				// Delivery runs in the background, bounded by one interval,
				// so a slow destination never delays the next sample.
				drains.start(cmd.Context(), now)
			} else if webhook != nil || slack != nil || teams != nil || pagerDuty != nil || jira != nil || serviceNow != nil {
				now := time.Now().UTC()
				for _, incident := range s.Report.Incidents {
					if webhook != nil && webhookDedup.ShouldSend(incident.ID, now) {
						if err := webhook.Send(cmd.Context(), "incident", incident); err != nil {
							log.WarnEvery("notify:webhook:incident", "incident notification delivery failed: %s", err)
							webhookDedup.MarkFailed(incident.ID)
						}
					}
					if slack != nil && slackDedup.ShouldSend(incident.ID, now) {
						if err := slack.SendIncident(cmd.Context(), incident); err != nil {
							log.WarnEvery("notify:slack:incident", "Slack incident notification delivery failed: %s", err)
							slackDedup.MarkFailed(incident.ID)
						}
					}
					if teams != nil && teamsDedup.ShouldSend(incident.ID, now) {
						if err := teams.SendIncident(cmd.Context(), incident); err != nil {
							log.WarnEvery("notify:teams:incident", "Teams incident notification delivery failed: %s", err)
							teamsDedup.MarkFailed(incident.ID)
						}
					}
					if pagerDuty != nil && pagerDutyDedup.ShouldSend(incident.ID, now) {
						if err := pagerDuty.SendIncident(cmd.Context(), incident); err != nil {
							log.WarnEvery("notify:pagerduty:incident", "PagerDuty incident notification delivery failed: %s", err)
							pagerDutyDedup.MarkFailed(incident.ID)
						}
					}
					if jira != nil && jiraDedup.ShouldSend(incident.ID, now) {
						if err := jira.SendIncident(cmd.Context(), incident); err != nil {
							log.WarnEvery("notify:jira:incident", "Jira incident delivery failed: %s", err)
							jiraDedup.MarkFailed(incident.ID)
						}
					}
					if serviceNow != nil && serviceNowDedup.ShouldSend(incident.ID, now) {
						if err := serviceNow.SendIncident(cmd.Context(), incident); err != nil {
							log.WarnEvery("notify:servicenow:incident", "ServiceNow incident delivery failed: %s", err)
							serviceNowDedup.MarkFailed(incident.ID)
						}
					}
				}
				for _, incident := range clearedIncidents {
					if pagerDuty != nil {
						if err := pagerDuty.ResolveIncident(cmd.Context(), incident.ID); err != nil {
							log.WarnEvery("notify:pagerduty:resolve", "PagerDuty resolve delivery failed: %s", err)
							openIncidents[incident.ID] = incident
						}
					}
					if jira != nil {
						if err := jira.ResolveIncident(cmd.Context(), incident); err != nil {
							log.WarnEvery("notify:jira:resolve", "Jira resolve delivery failed: %s", err)
							openIncidents[incident.ID] = incident
						}
					}
					if serviceNow != nil {
						if err := serviceNow.ResolveIncident(cmd.Context(), incident); err != nil {
							log.WarnEvery("notify:servicenow:resolve", "ServiceNow resolve delivery failed: %s", err)
							openIncidents[incident.ID] = incident
						}
					}
				}
				for _, signal := range s.Guardian {
					if webhook != nil && webhookDedup.ShouldSend(signal.ID, now) {
						if err := webhook.Send(cmd.Context(), "guardian-signal", signal); err != nil {
							log.WarnEvery("notify:webhook:guardian", "guardian signal notification delivery failed: %s", err)
							webhookDedup.MarkFailed(signal.ID)
						}
					}
					if slack != nil && slackDedup.ShouldSend(signal.ID, now) {
						if err := slack.SendGuardianSignal(cmd.Context(), signal); err != nil {
							log.WarnEvery("notify:slack:guardian", "Slack guardian signal notification delivery failed: %s", err)
							slackDedup.MarkFailed(signal.ID)
						}
					}
					if teams != nil && teamsDedup.ShouldSend(signal.ID, now) {
						if err := teams.SendGuardianSignal(cmd.Context(), signal); err != nil {
							log.WarnEvery("notify:teams:guardian", "Teams guardian signal notification delivery failed: %s", err)
							teamsDedup.MarkFailed(signal.ID)
						}
					}
					if pagerDuty != nil && pagerDutyDedup.ShouldSend(signal.ID, now) {
						if err := pagerDuty.SendGuardianSignal(cmd.Context(), signal); err != nil {
							log.WarnEvery("notify:pagerduty:guardian", "PagerDuty guardian signal notification delivery failed: %s", err)
							pagerDutyDedup.MarkFailed(signal.ID)
						}
					}
				}
				reportDedupSuppressed(log, s.Sequence, webhookDedup, slackDedup, teamsDedup, pagerDutyDedup, jiraDedup, serviceNowDedup)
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
					if learner != nil {
						// The planner's primary finding is Findings[0]; keep it
						// the highest severity under a global ranking scope.
						scoped.Findings = ranking.ReorderFindings(scoped.Findings, ranking.ScopeWithinSeverity)
					}
					// One deterministic step with no advisor keeps the
					// automatic pass as cheap as a watch sample: no model call.
					result, err := planner.RunBounded(cmd.Context(), lastBundle, scoped, nil, 1)
					if err != nil {
						log.Warnf("automatic investigation failed: %s", err)
						continue
					}
					if err := persist(func() error {
						return outbox.SaveInvestigation(cmd.Context(), incident.ID, s.Report.Cluster, s.Report.Namespace, incident.Resource.Kind, incident.Resource.Name, time.Now().UTC(), result)
					}); err != nil {
						persistFailures++
						log.WarnEvery("persist-investigations", "cannot persist investigation history: %s", storageError(err))
					}
				}
			}
			if outbox != nil {
				fitBudget()
			}
			if *requireComplete && s.Report.Status != "complete" {
				return fail(3, "watch sample has partial coverage")
			}
			for _, f := range s.Report.Findings {
				if failOnTriggered(*failOn, f, s.Report.AdvisorySeverityCap) {
					return fail(6, "finding threshold triggered")
				}
			}
			return nil
		})
		// The last delivery pass ends within one interval; wait for it here
		// so its log line comes before the closing one, and deliver what a
		// skipped pass left unread.
		if drains != nil {
			drains.finish(cmd.Context())
		}
		elapsed := time.Since(started).Round(time.Second)
		// Stopped on request (SIGINT or SIGTERM): the samples taken stand,
		// and no --timeout advice applies.
		if errors.Is(err, context.Canceled) && cmd.Context().Err() != nil {
			if persistFailures > 0 {
				log.Warnf("%d write(s) to --db failed during this run; the samples above were analyzed but not all were saved", persistFailures)
			}
			log.Closing("watch stopped on request after %s", elapsed)
			return nil
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			log.Warnf("watch stopped by the %s deadline or a cancellation after %s; requested samples may be incomplete (raise --timeout)", cfg.Timeout, elapsed)
			log.Closing("watch stopped early after %s", elapsed)
			return fail(3, "watch stopped at deadline or cancellation; requested samples may be incomplete")
		}
		if err != nil {
			log.Closing("watch stopped after %s: %s", elapsed, err)
			return err
		}
		if persistFailures > 0 {
			log.Warnf("%d write(s) to --db failed during this run; the samples above were analyzed but not all were saved", persistFailures)
		}
		log.Closing("watch finished after %s", elapsed)
		return nil
	}}
	cmd.Flags().IntVar(&count, "samples", 2, "How many snapshots to take (1-60)")
	cmd.Flags().DurationVar(&interval, "interval", 5*time.Second, "Time between snapshots (1s-5m); --timeout limits the whole run")
	cmd.Flags().StringVar(&storeDir, "store-dir", "", "Save every snapshot in this new private directory, for replay, console or compare")
	cmd.Flags().Int64Var(&storeBytes, "store-max-bytes", 64<<20, "Disk budget of --store-dir (1 MiB-1 GiB); when spent the run stops, unless --store-keep is set")
	cmd.Flags().IntVar(&storeKeep, "store-keep", 0, "Keep only the newest N snapshots in --store-dir, deleting older ones; 0 keeps all")
	cmd.Flags().StringVar(&storeKeyFile, "store-key-file", "", "Encrypt saved snapshots with this key file ('k8g store new-key'); replay needs the same key")
	cmd.Flags().StringVar(&webhookURL, "notify-webhook", "", "URL that receives one JSON POST per new incident")
	cmd.Flags().StringVar(&webhookSecretFile, "notify-webhook-secret-file", "", "File with a secret that signs --notify-webhook messages (X-K8G-Signature header)")
	cmd.Flags().StringVar(&slackWebhookURL, "notify-slack-webhook", "", "Slack incoming webhook URL; one message per new incident or risky change")
	cmd.Flags().StringVar(&teamsWebhookURL, "notify-teams-webhook", "", "Microsoft Teams incoming webhook URL; one message per new incident or risky change")
	cmd.Flags().StringVar(&pagerDutyKeyFile, "notify-pagerduty-routing-key-file", "", "Private (0600) file with a PagerDuty routing key; opens an alert per new incident and resolves it")
	cmd.Flags().StringVar(&pagerDutyEventsURL, "notify-pagerduty-events-url", "", "PagerDuty Events API v2 URL; empty is "+notify.PagerDutyEventsURL+" (EU accounts: https://events.eu.pagerduty.com/v2/enqueue). https, or http only to a loopback host")
	cmd.Flags().StringVar(&jiraResolveTransition, "notify-jira-resolve-transition", "", "Jira transition, such as Done, applied when the incident clears; without it only a comment is added")
	addJiraFlags(cmd, &jiraURL, &jiraProject, &jiraIssueType, &jiraCredentialsFile)
	addServiceNowFlags(cmd, &serviceNowOpts)
	cmd.Flags().StringVar(&serviceNowOpts.closeCode, "notify-servicenow-close-code", "Resolved by caller", "ServiceNow close_code set when the incident clears; empty only adds a work note")
	cmd.Flags().StringVar(&serviceNowOpts.closeNotes, "notify-servicenow-close-notes", "", "ServiceNow close_notes set when the incident clears (default: a note naming the incident)")
	cmd.Flags().StringArrayVar(&anomalyExcludeFlags, "anomaly-exclude", nil, "Skip restart tracking for one Pod, as Pod/NS/NAME=REASON; repeatable")
	cmd.Flags().BoolVar(&triggerOnChange, "trigger-on-change", false, "Take the next snapshot early when the cluster changes, never sooner than --interval; needs the watch RBAC verb")
	cmd.Flags().StringVar(&baselineFile, "baseline-file", "", "File that keeps restart-count baselines across runs, so unusual restarts are found sooner")
	cmd.Flags().Int64Var(&dbMaxBytes, "db-max-bytes", 0, "Keep --db near this size (at least 1 MiB) by deleting its oldest resolved history; the case log, which is never shortened, is not counted; 0 keeps everything")
	cmd.Flags().StringVar(&outboxDB, "db", "", "SQLite file for incident history and a durable notification queue ('k8g outbox'); survives restarts")
	rf.register(cmd)
	extFlags.register(cmd)
	cmd.Flags().IntVar(&retrainEvery, "ranking-retrain-every", 20, "With --ranking, retrain and re-check the ranking model after this many new labels (1-1000)")
	guardFlags.register(cmd.Flags(), "ranking-")
	cmd.Flags().BoolVar(&investigate, "investigate", false, "Run one quick investigation (one check, no model) for each new incident and save it; needs --db")
	return cmd
}

// reportDedupSuppressed logs what the in-memory dedup refused since the
// last call: repeats of an already delivered incident or signal, and new
// ones never delivered because the bounded dedup table was full.
func reportDedupSuppressed(log *logx.Logger, sample int, dedups ...*notify.Dedup) {
	repeats, overflow := 0, 0
	for _, d := range dedups {
		r, o := d.TakeSuppressed()
		repeats += r
		overflow += o
	}
	prefix := ""
	if sample > 0 {
		prefix = fmt.Sprintf("sample %d: ", sample)
	}
	if repeats > 0 {
		log.Infof("%s%d repeat notification(s) suppressed: already delivered in this run", prefix, repeats)
	}
	if overflow > 0 {
		log.Warnf("%s%d notification(s) not delivered: the in-memory dedup table is full (--db keeps a durable outbox instead)", prefix, overflow)
	}
}

func renderSample(out io.Writer, s monitor.Sample, format string) error {
	if format == "json" {
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(s)
	}
	if format == "yaml" {
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		raw, err = safeYAML(raw)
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
	if err := render(out, s.Report, format, "watch", false); err != nil {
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

const watchLong = `Takes several read-only snapshots in a row (--samples, one every
--interval) and prints a report for each: findings, incidents, what
appeared or cleared since the previous snapshot, unusual restarts and
risky changes. Use it to follow an incident as it develops, to confirm
that a fix holds, or as a small monitor that notifies your team.

The --timeout flag limits the whole run, not each snapshot: for 10
snapshots one minute apart, set --timeout to 11m or more.

Each of these is optional and off by default:
- --store-dir saves every snapshot for replay, console or compare,
  encrypted when you add --store-key-file.
- --notify-* flags send one message per new incident to a webhook,
  Slack, Teams, PagerDuty, Jira or ServiceNow, and resolve the alert or
  ticket when the incident clears.
- --db keeps incident history and a notification queue that survives
  restarts; --investigate and --ranking build on it.
- --trigger-on-change takes the next snapshot early when the cluster
  changes.

watch only reads the cluster; messages go only to the destinations you
configure.`

const watchExample = `# Take 2 snapshots 5 seconds apart and show what changed
k8g watch -n shop
# 8 snapshots one minute apart; --timeout covers the whole run, and 10m is its ceiling
k8g watch -n shop --samples 8 --interval 1m --timeout 9m
# Also save each snapshot for replay or compare
k8g watch -n shop --samples 8 --interval 1m --timeout 9m --store-dir runs
# Post new incidents to Slack, keeping history in k8g.db
k8g watch -A --samples 8 --interval 1m --timeout 9m --db k8g.db --notify-slack-webhook "$SLACK_URL"`
