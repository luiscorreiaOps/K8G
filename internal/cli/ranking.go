package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode/utf8"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/osuser"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/spf13/cobra"
)

// rankingFlags are the opt-in learned-ranking flags shared by scan,
// investigate, incidents and watch.
type rankingFlags struct {
	enabled bool
	scope   string
}

func (f *rankingFlags) register(cmd *cobra.Command) {
	cmd.Flags().BoolVar(&f.enabled, "ranking", false, "Order by a learned priority score (requires --db); never changes severity or hides findings")
	cmd.Flags().StringVar(&f.scope, "ranking-scope", ranking.ScopeWithinSeverity, "With --ranking: within-severity (reorder equal severities only) or global (score alone)")
}

// validate checks the flags against the command's --db value.
func (f *rankingFlags) validate(cmd *cobra.Command, db string) error {
	if !f.enabled {
		if cmd.Flags().Changed("ranking-scope") {
			return fail(2, "--ranking-scope requires --ranking")
		}
		return nil
	}
	if db == "" {
		return fail(2, "--ranking requires --db (the active model and incident history live there)")
	}
	if !ranking.ValidScope(f.scope) {
		return fail(2, "--ranking-scope must be within-severity or global")
	}
	return nil
}

// rankReport scores report with the active model in dbPath. With
// snapshots, the vectors of the report's incidents are stored as their
// decision-time features (only where incidents are persisted).
//
// A ranking state that fails verification is logged and scored with the
// built-in prior (severity order): ranking never breaks a scan.
func rankReport(ctx context.Context, store *incidentstore.Store, scope string, report *domain.Report, signals map[string]domain.AnomalySignal, snapshots bool) (ranking.Model, error) {
	if err := applyScoringRankingKey(ctx, store); err != nil {
		return ranking.Model{}, err
	}
	service := ranking.NewService(store)
	model, err := service.ScoringModel(ctx)
	if err != nil {
		return model, err
	}
	ranker := ranking.Ranker{Model: model, Scope: scope, Now: service.Now(), History: service.History}
	scored, err := ranker.Apply(ctx, report, signals)
	if err != nil {
		return model, err
	}
	if snapshots {
		if err := service.SaveSnapshots(ctx, report.Cluster, report.Namespace, model, scored); err != nil {
			return model, err
		}
	}
	return model, nil
}

// resolveActor picks the identity recorded with a label or a lifecycle
// change: --actor, then K8G_ACTOR, then the operating-system user. It must
// be ASCII letters, digits and . _ @ : + - / = (ranking.ValidateActor).
func resolveActor(flag string) (string, error) {
	for _, candidate := range []string{flag, os.Getenv("K8G_ACTOR")} {
		// Refuse a long identity rather than cut it: two long names that
		// share their first characters must not become the same actor.
		if utf8.RuneCountInString(strings.TrimSpace(candidate)) > ranking.MaxActorRunes {
			return "", fmt.Errorf("an actor identity is at most %d characters", ranking.MaxActorRunes)
		}
		if s := ranking.SanitizeActor(candidate); s != "" {
			return s, ranking.ValidateActor(s)
		}
	}
	if s := ranking.SanitizeActor(osuser.Name()); s != "" {
		return "os:" + s, nil
	}
	return "", errors.New("cannot determine an actor identity; pass --actor or set K8G_ACTOR")
}

func incidentsFeedbackCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, id, label, note, actorFlag string
	cmd := &cobra.Command{Use: "feedback", Short: "Label an incident as actionable or noise for ranking",
		Long: `Record whether a stored incident deserved attention (actionable) or
not (noise). 'k8g ranking train' learns from these labels, so that
the --ranking flag puts similar incidents higher or lower next time.

The label is stored in the --db file with who gave it (--actor, else
K8G_ACTOR, else your operating-system user; ASCII letters, digits and
. _ @ : + - / =) and the incident's features at that moment, and recorded
in the ranking event log with the operating-system user that ran the
command. The note is cleaned: whitespace is collapsed and
secret-shaped text is redacted. A label never changes severity, never
hides an incident and never triggers a remediation.

See docs/ai/ranking.md.`,
		Example: `# Find the incident ID, then mark it as noise with a reason
k8g incidents list --db k8g.db
k8g incidents feedback --db k8g.db --id <incident-id> --label noise \
  --note 'expected during the nightly batch window'
# Mark an incident as actionable
k8g incidents feedback --db k8g.db --id <incident-id> --label actionable`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if dbPath == "" || id == "" {
				return fail(2, "incidents feedback requires --db and --id")
			}
			if label != ranking.LabelActionable && label != ranking.LabelNoise {
				return fail(2, "--label must be actionable or noise")
			}
			actor, err := resolveActor(actorFlag)
			if err != nil {
				return fail(2, err.Error())
			}
			store, err := incidentstore.Open(dbPath)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
			}
			defer store.Close()
			if err := applyRankingKey(cmd.Context(), store); err != nil {
				return err
			}
			rec, err := ranking.NewService(store).RecordOperatorFeedback(cmd.Context(), id, label, actor, note)
			if errors.Is(err, ranking.ErrIncidentNotFound) {
				return fail(3, err.Error())
			}
			if err != nil {
				return fail(1, "cannot record feedback: "+err.Error())
			}
			if *output != "table" {
				return renderStructured(out, rec, *output)
			}
			_, err = fmt.Fprintf(out, "Recorded %s label for incident %s by %s (features: %s).\n", rec.Label, rec.IncidentID, evidence.Safe(rec.Actor), rec.FeaturesOrigin)
			return err
		}}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file written by 'k8g incidents --db' or 'k8g watch --db'")
	cmd.Flags().StringVar(&id, "id", "", "ID of the incident to label, as 'k8g incidents list' shows it")
	cmd.Flags().StringVar(&label, "label", "", "Label to record: actionable or noise")
	cmd.Flags().StringVar(&note, "note", "", fmt.Sprintf("Optional reason, at most %d characters; secret-shaped text is redacted", ranking.MaxNoteRunes))
	cmd.Flags().StringVar(&actorFlag, "actor", "", "Who gives the label; defaults to K8G_ACTOR, then the operating-system user")
	return cmd
}

func rankingCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "ranking", Short: "Inspect, train, promote, roll back and explain the learned incident ranking model",
		Long: `Manage the learned incident ranking: a small model, trained on your own
labels, that scores incidents so the ones that usually need attention
come first. Scan, investigate, incidents and watch use it with --ranking.

Labels come from people ('k8g incidents feedback') and from history
(verified remediations, incidents that resolved on their own). Train
with 'k8g ranking train': a new version is promoted only if it scores at
least as well as the active one on recent incidents it did not see.
Every score can be explained, and rollback restores the previous version.

Ranking is opt-in and advisory: it never changes severity, never hides
or drops anything, and never triggers remediation or notification.

Every ranking command needs --db, the SQLite file written by
'k8g incidents --db' or 'k8g watch --db'; models and labels live there.

See docs/ai/ranking.md.`,
		Example: `# See the active model and how many labels exist
k8g ranking status --db k8g.db
# Train a new version and promote it if it passes the gates
k8g ranking train --db k8g.db
# Show why one incident got its score
k8g ranking explain --db k8g.db --id <incident-id>
# Use the ranking when listing incidents
k8g incidents -n shop --db k8g.db --ranking`}
	var dbPath string
	root.PersistentFlags().StringVar(&dbPath, "db", "", "SQLite file written by 'k8g incidents --db' or 'k8g watch --db'")
	open := func(cmd *cobra.Command) (*incidentstore.Store, error) {
		if dbPath == "" {
			return nil, fail(2, "ranking requires --db")
		}
		store, err := incidentstore.Open(dbPath)
		if err != nil {
			return nil, fail(1, "cannot open incidents database: "+storageError(err))
		}
		if err := applyRankingKey(cmd.Context(), store); err != nil {
			_ = store.Close()
			return nil, err
		}
		return store, nil
	}
	actorFor := func() (string, error) {
		actor, err := resolveActor("")
		if err != nil {
			return "", fail(2, err.Error())
		}
		return actor, nil
	}

	status := &cobra.Command{Use: "status", Short: "Show the active model, its verification, history and labels",
		Long: `Show which ranking model version is active, whether the ranking state
verifies, every promotion and rollback, the most recent versions with
their holdout metrics, and how many labels of each kind exist. With no
trained model, the built-in prior (plain severity order) is in effect.

Verification checks the ranking event log in --db: an append-only,
hash-chained record of every label, trained version, promotion and
rollback. A model row or label edited outside K8G, a second active model,
or a removed or edited event is reported here, and every command that
ranks then uses the prior instead. With --ranking-event-key the log's
MACs are checked as well.

See docs/ai/ranking.md.`,
		Example: `# Show the ranking state of a database
k8g ranking status --db k8g.db
# The same as JSON
k8g ranking status --db k8g.db -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			store, err := open(cmd)
			if err != nil {
				return err
			}
			defer store.Close()
			ledger, err := store.RankingLedger(cmd.Context())
			if err != nil {
				return fail(1, "cannot read the ranking event log: "+err.Error())
			}
			models, err := store.ListRankingModels(cmd.Context(), 20)
			if err != nil {
				return fail(1, "cannot list ranking models: "+err.Error())
			}
			counts, err := store.FeedbackCounts(cmd.Context())
			if err != nil {
				return fail(1, "cannot count labels: "+err.Error())
			}
			active := ledger.ActiveVersion
			if !ledger.Verified {
				active = ranking.PriorVersion
			}
			if *output != "table" {
				return renderStructured(out, struct {
					ActiveVersion int                                `json:"activeVersion"`
					FeatureSet    string                             `json:"featureSet"`
					Integrity     incidentstore.RankingLedgerReport  `json:"integrity"`
					Models        []incidentstore.RankingModelRecord `json:"models"`
					Labels        []incidentstore.FeedbackCount      `json:"labels"`
				}{active, ranking.FeatureSet, ledger, models, counts}, *output)
			}
			w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			switch {
			case !ledger.Verified:
				fmt.Fprintln(w, "Active model: prior (severity order); the ranking state failed verification")
			case active == ranking.PriorVersion:
				fmt.Fprintln(w, "Active model: prior (severity order; no model has been promoted)")
			default:
				fmt.Fprintf(w, "Active model: version %d\n", active)
			}
			writeIntegrity(w, ledger)
			fmt.Fprintln(w, "\nHISTORY\nSEQ\tEVENT\tVERSION\tACTOR\tRUN BY\tAT\tREASON")
			for _, e := range ledger.History {
				version := "-"
				switch {
				case e.Kind == incidentstore.EventRollback && e.TargetVersion != 0:
					version = fmt.Sprintf("%d -> %d", e.ModelVersion, e.TargetVersion)
				case e.Kind == incidentstore.EventRollback:
					version = fmt.Sprintf("%d -> prior", e.ModelVersion)
				case e.ModelVersion != 0:
					version = strconv.Itoa(e.ModelVersion)
				}
				fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Seq, evidence.Safe(e.Kind), version, evidence.Safe(e.Actor), evidence.Safe(e.Principal), evidence.Safe(e.At), evidence.Safe(e.Reason))
			}
			fmt.Fprintln(w, "\nVERSION\tSTATUS\tLABELS\tAUC\tNDCG@10\tP@5\tCREATED\tTRAINED BECAUSE")
			for _, m := range models {
				var sm struct {
					Evaluation ranking.Evaluation `json:"evaluation"`
				}
				_ = json.Unmarshal(m.Metrics, &sm)
				c := sm.Evaluation.CandidateMetrics
				fmt.Fprintf(w, "%d\t%s\t%d\t%.3f\t%.3f\t%.3f\t%s\t%s\n", m.Version, evidence.Safe(m.Status), m.Labels, c.AUC, c.NDCG10, c.Precision5, m.CreatedAt.Format(time.RFC3339), evidence.Safe(m.Reason))
			}
			fmt.Fprintln(w, "\nSOURCE\tLABEL\tCOUNT")
			for _, c := range feedbackCountRows(counts) {
				fmt.Fprintf(w, "%s\t%s\t%d\n", evidence.Safe(c.Source), evidence.Safe(c.Label), c.Count)
			}
			return w.Flush()
		}}

	var noPromote bool
	gates := ranking.DefaultGates()
	guardFlags := &rankingGuardFlags{}
	train := &cobra.Command{Use: "train", Short: "Train a new model version and promote it if it passes",
		Long: `Collect new labels from history, train a candidate model on all labels
and compare it with the active model on the newest incidents, which the
candidate did not train on. It is promoted only when its holdout AUC
reaches --min-auc and its AUC and NDCG@10 are at most --margin below the
active model's. Otherwise it is stored as rejected, and the active model
stays.

Training uses only labels the ranking event log recorded with the same
content, and limits how much any actor can weigh: one actor at most
--actor-share of the operator label weight, and actors first seen within
--burst-window together at most that share of the weight of earlier
actors. When more operator labels arrived within --burst-window than
before it, a passing candidate is kept for review instead of promoted.
--min-actors and --min-sources reject a candidate whose labels come from
too few actors or sources. The output lists labels by source and actor.

Nothing is trained with fewer than --min-labels labels. Use --no-promote
to store a passing candidate and promote it later by hand. The watch loop
runs the same procedure on its own when --ranking-retrain-every is set.

See docs/ai/ranking.md.`,
		Example: `# Train and promote if the candidate passes
k8g ranking train --db k8g.db
# Train with stricter gates and keep the result as a candidate
k8g ranking train --db k8g.db --min-labels 50 --min-auc 0.7 --no-promote
# Require operator labels from at least two people
k8g ranking train --db k8g.db --min-actors 2`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			guards := ranking.DefaultGuards()
			if err := guardFlags.apply(cmd.Context(), cmd.Flags(), &guards, &gates); err != nil {
				return err
			}
			actor, err := actorFor()
			if err != nil {
				return err
			}
			store, err := open(cmd)
			if err != nil {
				return err
			}
			defer store.Close()
			service := ranking.NewService(store)
			service.Gates, service.Guards, service.Actor = gates, guards, actor
			if _, err := service.IngestImplicit(cmd.Context()); err != nil {
				return fail(1, "cannot ingest implicit labels: "+rankingError(err))
			}
			outcome, err := service.TrainAndGate(cmd.Context(), !noPromote)
			if err != nil {
				return fail(1, "cannot train ranking model: "+rankingError(err))
			}
			if *output != "table" {
				return renderStructured(out, outcome, *output)
			}
			ev := outcome.Evaluation
			switch {
			case outcome.Version == 0:
				fmt.Fprintf(out, "No candidate stored: %s.\n", ev.Reason)
			case outcome.Promoted:
				fmt.Fprintf(out, "Version %d trained on %d labels and promoted: %s.\n", outcome.Version, ev.Labels, ev.Reason)
			case outcome.Held != "":
				fmt.Fprintf(out, "Version %d trained on %d labels passed the gates but was not promoted (%s). Review the labels below, then promote it with 'ranking promote --version %d'.\n", outcome.Version, ev.Labels, outcome.Held, outcome.Version)
			case outcome.Status == incidentstore.ModelCandidate:
				fmt.Fprintf(out, "Version %d trained on %d labels passed the gates and is a candidate (promote with 'ranking promote --version %d'): %s.\n", outcome.Version, ev.Labels, outcome.Version, ev.Reason)
			default:
				fmt.Fprintf(out, "Version %d trained on %d labels was rejected: %s.\n", outcome.Version, ev.Labels, ev.Reason)
			}
			return writeLabelProvenance(out, outcome.Guards)
		}}
	train.Flags().BoolVar(&noPromote, "no-promote", false, "Store a passing candidate without promoting it")
	train.Flags().IntVar(&gates.MinLabels, "min-labels", gates.MinLabels, fmt.Sprintf("Fewest labels needed to train a candidate (%d..%d)", ranking.MinMinLabels, ranking.MaxMinLabels))
	train.Flags().Float64Var(&gates.Margin, "margin", gates.Margin, fmt.Sprintf("How far below the active model's holdout AUC and NDCG@10 a candidate may score (0..%g)", ranking.MaxMargin))
	train.Flags().Float64Var(&gates.MinAUC, "min-auc", gates.MinAUC, fmt.Sprintf("Lowest holdout AUC a candidate may have and still be promoted (%g..%g)", ranking.MinMinAUC, ranking.MaxMinAUC))
	guardFlags.register(train.Flags(), "")

	var version int
	var force bool
	var promoteReason string
	promote := &cobra.Command{Use: "promote", Short: "Make a stored model version the active one",
		Long: `Make a stored model version active, for example a candidate kept with
'k8g ranking train --no-promote' or held after a label burst. A version
that failed the gates or was rolled back (rejected) is refused unless you
pass --force. The promotion is recorded in the ranking event log with
your identity (K8G_ACTOR, else your operating-system user), the
operating-system user that ran it, and --reason; earlier promotions and
rollbacks stay in the log.

See docs/ai/ranking.md.`,
		Example: `# Find the version, then promote it
k8g ranking status --db k8g.db
k8g ranking promote --db k8g.db --version 4 --reason "reviewed the labels"`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if version < 1 {
				return fail(2, "promote requires --version")
			}
			actor, err := actorFor()
			if err != nil {
				return err
			}
			store, err := open(cmd)
			if err != nil {
				return err
			}
			defer store.Close()
			rec, err := store.GetRankingModel(cmd.Context(), version)
			if err != nil {
				return fail(3, fmt.Sprintf("ranking model version %d not found", version))
			}
			if _, err := ranking.ParseWeights(rec.Version, rec.Weights); err != nil {
				return fail(1, "stored model cannot be loaded: "+err.Error())
			}
			reason := cmp.Or(ranking.SanitizeNote(promoteReason), "promoted by "+remediation.LocalRequester())
			err = store.PromoteRankingModel(cmd.Context(), incidentstore.RankingChange{Version: version, Force: force, Actor: actor, Reason: reason, At: time.Now().UTC()})
			if errors.Is(err, incidentstore.ErrRankingVersionRejected) {
				return fail(2, fmt.Sprintf("version %d was rejected (%s); pass --force to promote it anyway", version, evidence.Safe(rec.Reason)))
			}
			if err != nil {
				return fail(1, rankingError(err))
			}
			_, err = fmt.Fprintf(out, "Version %d is now active.\n", version)
			return err
		}}
	promote.Flags().IntVar(&version, "version", 0, "Model version to activate, as 'k8g ranking status' shows it")
	promote.Flags().BoolVar(&force, "force", false, "Also allow a version that was rejected by the gates or rolled back")
	promote.Flags().StringVar(&promoteReason, "reason", "", "Why, recorded in the ranking event log")

	var rollbackReason string
	rollback := &cobra.Command{Use: "rollback", Short: "Reject the active model and restore the previous one",
		Long: `Mark the active model version as rejected and make the previously
active version active again. If there is none, the built-in prior (plain
severity order) is in effect. Use it when the ranking starts putting the
wrong incidents first. The rollback is recorded in the ranking event log
with your identity and --reason.

See docs/ai/ranking.md.`,
		Example: `# Undo the last promotion
k8g ranking rollback --db k8g.db --reason "puts batch-job noise first"`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			actor, err := actorFor()
			if err != nil {
				return err
			}
			store, err := open(cmd)
			if err != nil {
				return err
			}
			defer store.Close()
			reason := cmp.Or(ranking.SanitizeNote(rollbackReason), "rolled back by "+remediation.LocalRequester())
			from, to, err := store.RollbackRankingModel(cmd.Context(), incidentstore.RankingChange{Actor: actor, Reason: reason, At: time.Now().UTC()})
			if err != nil {
				return fail(1, rankingError(err))
			}
			if to == 0 {
				_, err = fmt.Fprintf(out, "Version %d rejected; the prior (severity order) is in effect.\n", from)
			} else {
				_, err = fmt.Fprintf(out, "Version %d rejected; version %d is active again.\n", from, to)
			}
			return err
		}}
	rollback.Flags().StringVar(&rollbackReason, "reason", "", "Why, recorded in the ranking event log")

	seal := &cobra.Command{Use: "seal", Short: "Start authenticating the ranking event log with a key",
		Long: `Authenticate the ranking event log of --db with the key declared by
--ranking-event-key (or the config's ranking.eventKey). The current log
and model rows are verified first; then a seal event is added whose MAC
covers every event before it, and every later event carries a MAC too.
Without the key, nobody can then add or change events, labels or models
without it being reported. Run it once per database; a new database that
is used with the key from the start needs no seal.

The key is a file of at least 32 characters, private to you (chmod 600)
and outside the database. Keep it where a process that can write the
database cannot read it.

See docs/ai/ranking.md.`,
		Example: `# Create a key, then seal an existing database with it
(umask 077; head -c 32 /dev/urandom | base64 > ~/.config/k8g/ranking.key)
k8g ranking seal --db k8g.db --ranking-event-key ~/.config/k8g/ranking.key`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if rankingDeclFrom(cmd.Context()).keyPath == "" {
				return fail(2, "ranking seal needs --ranking-event-key (or ranking.eventKey in --config)")
			}
			actor, err := actorFor()
			if err != nil {
				return err
			}
			store, err := open(cmd)
			if err != nil {
				return err
			}
			defer store.Close()
			e, err := store.SealRankingEvents(cmd.Context(), actor, time.Now().UTC())
			if err != nil {
				return fail(1, rankingError(err))
			}
			_, err = fmt.Fprintf(out, "Ranking event log sealed at event %d; from now on every ranking change on this database needs the key, and reading without it leaves the log's MACs unchecked.\n", e.Seq)
			return err
		}}

	var recoverYes bool
	var recoverReason string
	recoverCmd := &cobra.Command{Use: "recover", Short: "Accept the current ranking state after a verification failure",
		Long: `When 'k8g ranking status' reports that the ranking state failed
verification, record a new baseline so ranking can learn again: every
stored model version is marked rejected, so the built-in prior (severity
order) is in effect until a new version is trained and promoted, and
labels that match no event in the log are deleted (with an event key,
no event the key authenticates). The earlier log stays as history. Nothing about incidents changes.

Find out first how the database was changed: a failed verification means
something other than K8G wrote to it. With a sealed log, recover needs
the key. There is no prompt; pass --yes.

See docs/ai/ranking.md.`,
		Example: `# See what failed, then accept the current state
k8g ranking status --db k8g.db
k8g ranking recover --db k8g.db --yes --reason "restored from backup"`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if !recoverYes {
				return fail(2, "ranking recover rejects every stored model version and deletes unrecorded labels; pass --yes")
			}
			actor, err := actorFor()
			if err != nil {
				return err
			}
			store, err := open(cmd)
			if err != nil {
				return err
			}
			defer store.Close()
			reason := cmp.Or(ranking.SanitizeNote(recoverReason), "recovered by "+remediation.LocalRequester())
			res, err := store.RecoverRanking(cmd.Context(), actor, reason, time.Now().UTC())
			if err != nil {
				return fail(1, rankingError(err))
			}
			if *output != "table" {
				return renderStructured(out, res, *output)
			}
			_, err = fmt.Fprintf(out, "Recovered: %d model version(s) rejected, %d label(s) kept, %d unrecorded label(s) deleted; the prior (severity order) is in effect.\n", res.Rejected, res.LabelsKept, res.LabelsRemoved)
			return err
		}}
	recoverCmd.Flags().BoolVar(&recoverYes, "yes", false, "Confirm: reject every stored model version and delete unrecorded labels")
	recoverCmd.Flags().StringVar(&recoverReason, "reason", "", "Why, recorded in the ranking event log")

	var incidentID string
	explain := &cobra.Command{Use: "explain", Short: "Explain one incident's score under the active model",
		Long: `Show how the active model scored one incident: the score, and each
feature's value and contribution (for example recurrence, blast radius or
anomaly strength), plus the labels already given to the incident. When
the ranking state fails verification, the prior explains the score.

See docs/ai/ranking.md.`,
		Example: `# Explain an incident's score
k8g ranking explain --db k8g.db --id <incident-id>
# The same as JSON, for a ticket or a script
k8g ranking explain --db k8g.db --id <incident-id> -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if incidentID == "" {
				return fail(2, "explain requires --id")
			}
			store, err := open(cmd)
			if err != nil {
				return err
			}
			defer store.Close()
			warnUncheckedRankingMACs(cmd.Context(), store)
			service := ranking.NewService(store)
			model, err := service.ScoringModel(cmd.Context())
			if err != nil {
				return fail(1, "cannot load the active ranking model: "+err.Error())
			}
			v, origin, err := service.DecisionVector(cmd.Context(), incidentID)
			if errors.Is(err, ranking.ErrIncidentNotFound) {
				return fail(3, err.Error())
			}
			if err != nil {
				return fail(1, err.Error())
			}
			rank := model.Rank(v, "", -1)
			labels, err := store.IncidentFeedback(cmd.Context(), incidentID)
			if err != nil {
				return fail(1, err.Error())
			}
			result := struct {
				IncidentID     string                         `json:"incidentID"`
				ModelVersion   int                            `json:"modelVersion"`
				Score          float64                        `json:"score"`
				Logit          float64                        `json:"logit"`
				Bias           float64                        `json:"bias"`
				FeaturesOrigin string                         `json:"featuresOrigin"`
				Contributions  []domain.RankContribution      `json:"contributions"`
				Labels         []incidentstore.FeedbackRecord `json:"labels"`
			}{incidentID, model.Version, rank.Score, model.Logit(v), model.Weights[ranking.FBias], origin, rank.Contributions, labels}
			if *output != "table" {
				return renderStructured(out, result, *output)
			}
			w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			fmt.Fprintf(w, "Incident %s: score %.3f (logit %.3f, bias %.3f) under model version %d; features from %s\n", incidentID, result.Score, result.Logit, result.Bias, model.Version, origin)
			fmt.Fprintln(w, "\nFEATURE\tVALUE\tCONTRIBUTION")
			for _, c := range rank.Contributions {
				fmt.Fprintf(w, "%s\t%.3f\t%+.3f\n", c.Feature, c.Value, c.Contribution)
			}
			if len(labels) > 0 {
				fmt.Fprintln(w, "\nLABEL\tSOURCE\tACTOR\tWEIGHT\tRECORDED")
				for _, l := range labelRows(labels) {
					fmt.Fprintf(w, "%s\t%s\t%s\t%.2f\t%s\n", l.Label, l.Source, evidence.Safe(l.Actor), l.Weight, l.CreatedAt.Format(time.RFC3339))
				}
			}
			return w.Flush()
		}}
	explain.Flags().StringVar(&incidentID, "id", "", "ID of the incident to explain, as 'k8g incidents list' shows it")

	root.AddCommand(status, train, promote, rollback, seal, recoverCmd, explain)
	return root
}

func renderStructured(out io.Writer, v any, format string) error {
	if format == "yaml" {
		raw, err := json.Marshal(v)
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
	enc := json.NewEncoder(evidence.JSONWriter(out))
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// labelRows lists an incident's labels newest first, then by ID.
func labelRows(labels []incidentstore.FeedbackRecord) []incidentstore.FeedbackRecord {
	return sortedRows(labels, func(a, b incidentstore.FeedbackRecord) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), cmp.Compare(b.ID, a.ID))
	})
}

// feedbackCountRows lists the most used label first, then by source and
// label.
func feedbackCountRows(counts []incidentstore.FeedbackCount) []incidentstore.FeedbackCount {
	return sortedRows(counts, func(a, b incidentstore.FeedbackCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Label, b.Label))
	})
}

// rankingError explains a ranking error; a verification failure points at
// 'k8g ranking status' and 'k8g ranking recover'.
func rankingError(err error) string {
	if errors.Is(err, ranking.ErrUntrusted) {
		return err.Error() + ". Nothing was changed; see 'k8g ranking status'"
	}
	return err.Error()
}

// writeIntegrity writes the verification lines of 'ranking status'.
func writeIntegrity(w io.Writer, l incidentstore.RankingLedgerReport) {
	head := l.Head
	if len(head) > 16 {
		head = head[:16]
	}
	if l.Verified {
		fmt.Fprintf(w, "Integrity: verified (%d events, %d of them labels; head %s)\n", l.Events, l.LabelEvents, head)
	} else {
		fmt.Fprintf(w, "Integrity: FAILED (%d events); every command that ranks uses the prior until this is resolved ('k8g ranking recover')\n", l.Events)
		for _, p := range l.Problems {
			fmt.Fprintf(w, "  - %s\n", evidence.Safe(p))
		}
	}
	switch {
	case l.Authenticated:
		fmt.Fprintln(w, "Event key: declared; every event since the seal is authenticated")
	case l.KeyDeclared:
		fmt.Fprintln(w, "Event key: declared, but the log does not verify with it")
	case l.MACsUnchecked:
		fmt.Fprintln(w, "Event key: not declared; the log carries MACs that were not checked (pass --ranking-event-key)")
	default:
		fmt.Fprintln(w, "Event key: not declared (off); the chain detects edits, not a rewrite of the whole log")
	}
	if l.UnrecordedLabels+l.AlteredLabels > 0 {
		fmt.Fprintf(w, "Labels left out of training: %d with no event, %d that differ from their event\n", l.UnrecordedLabels, l.AlteredLabels)
	}
	for _, p := range l.HistoryProblems {
		fmt.Fprintf(w, "History before the last recovery: %s\n", evidence.Safe(p))
	}
}

// writeLabelProvenance lists where the training labels came from.
func writeLabelProvenance(out io.Writer, g ranking.GuardReport) error {
	w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
	if g.Unrecorded+g.Altered > 0 {
		fmt.Fprintf(w, "\nLeft out: %d label(s) with no event in the ranking event log, %d that differ from their event.\n", g.Unrecorded, g.Altered)
	}
	if g.Burst != "" {
		fmt.Fprintf(w, "\nLabel burst: %s.\n", g.Burst)
	}
	if g.NewActorsCapped {
		fmt.Fprintf(w, "\n%d actor(s) first seen within the burst window were weighted down together.\n", g.NewActors)
	}
	if len(g.Sources) > 0 {
		fmt.Fprintln(w, "\nSOURCE\tLABELS\tWEIGHT")
		for _, s := range g.Sources {
			fmt.Fprintf(w, "%s\t%d\t%.2f\n", evidence.Safe(s.Source), s.Labels, s.Weight)
		}
	}
	if len(g.Actors) > 0 {
		fmt.Fprintln(w, "\nACTOR\tLABELS\tWEIGHT\tNEW")
		for _, a := range g.Actors {
			isNew := ""
			if a.New {
				isNew = "yes"
			}
			fmt.Fprintf(w, "%s\t%d\t%.2f\t%s\n", evidence.Safe(a.Actor), a.Labels, a.Weight, isNew)
		}
		if g.ActorsOmitted > 0 {
			fmt.Fprintf(w, "(%d more actors)\n", g.ActorsOmitted)
		}
	}
	return w.Flush()
}
