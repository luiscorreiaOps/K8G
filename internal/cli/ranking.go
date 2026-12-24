package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"text/tabwriter"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/spf13/cobra"
	"sigs.k8s.io/yaml"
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
func rankReport(ctx context.Context, store *incidentstore.Store, scope string, report *domain.Report, signals map[string]domain.AnomalySignal, snapshots bool) (ranking.Model, error) {
	service := ranking.NewService(store)
	model, err := service.ActiveModel(ctx)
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

// resolveActor picks the identity recorded with a label: --actor, then
// K8G_ACTOR, then the operating-system user.
func resolveActor(flag string) (string, error) {
	for _, candidate := range []string{flag, os.Getenv("K8G_ACTOR")} {
		if s := ranking.SanitizeActor(candidate); s != "" {
			return s, nil
		}
	}
	if u, err := user.Current(); err == nil {
		if s := ranking.SanitizeActor(u.Username); s != "" {
			return "os:" + s, nil
		}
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
K8G_ACTOR, else your operating-system user) and the incident's features
at that moment. The note is cleaned: whitespace is collapsed and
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
	open := func() (*incidentstore.Store, error) {
		if dbPath == "" {
			return nil, fail(2, "ranking requires --db")
		}
		store, err := incidentstore.Open(dbPath)
		if err != nil {
			return nil, fail(1, "cannot open incidents database: "+storageError(err))
		}
		return store, nil
	}

	status := &cobra.Command{Use: "status", Short: "Show the active model, recent versions and labels",
		Long: `Show which ranking model version is active, the most recent versions
with their status and holdout metrics, and how many labels of each kind
exist. With no trained model, the built-in prior (plain severity order)
is in effect.

See docs/ai/ranking.md.`,
		Example: `# Show the ranking state of a database
k8g ranking status --db k8g.db
# The same as JSON
k8g ranking status --db k8g.db -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			store, err := open()
			if err != nil {
				return err
			}
			defer store.Close()
			models, err := store.ListRankingModels(cmd.Context(), 20)
			if err != nil {
				return fail(1, "cannot list ranking models: "+err.Error())
			}
			counts, err := store.FeedbackCounts(cmd.Context())
			if err != nil {
				return fail(1, "cannot count labels: "+err.Error())
			}
			active, err := ranking.NewService(store).ActiveModel(cmd.Context())
			if err != nil {
				return fail(1, "cannot load the active ranking model: "+err.Error())
			}
			if *output != "table" {
				return renderStructured(out, struct {
					ActiveVersion int                                `json:"activeVersion"`
					FeatureSet    string                             `json:"featureSet"`
					Models        []incidentstore.RankingModelRecord `json:"models"`
					Labels        []incidentstore.FeedbackCount      `json:"labels"`
				}{active.Version, ranking.FeatureSet, models, counts}, *output)
			}
			w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
			if active.Version == ranking.PriorVersion {
				fmt.Fprintln(w, "Active model: prior (severity order; no model has been promoted)")
			} else {
				fmt.Fprintf(w, "Active model: version %d\n", active.Version)
			}
			fmt.Fprintln(w, "\nVERSION\tSTATUS\tLABELS\tAUC\tNDCG@10\tP@5\tCREATED\tREASON")
			for _, m := range models {
				var sm struct {
					Evaluation ranking.Evaluation `json:"evaluation"`
				}
				_ = json.Unmarshal(m.Metrics, &sm)
				c := sm.Evaluation.CandidateMetrics
				fmt.Fprintf(w, "%d\t%s\t%d\t%.3f\t%.3f\t%.3f\t%s\t%s\n", m.Version, m.Status, m.Labels, c.AUC, c.NDCG10, c.Precision5, m.CreatedAt.Format(time.RFC3339), evidence.Safe(m.Reason))
			}
			fmt.Fprintln(w, "\nSOURCE\tLABEL\tCOUNT")
			for _, c := range feedbackCountRows(counts) {
				fmt.Fprintf(w, "%s\t%s\t%d\n", c.Source, c.Label, c.Count)
			}
			return w.Flush()
		}}

	var noPromote bool
	gates := ranking.DefaultGates()
	train := &cobra.Command{Use: "train", Short: "Train a new model version and promote it if it passes",
		Long: `Collect new labels from history, train a candidate model on all labels
and compare it with the active model on the newest incidents, which the
candidate did not train on. It is promoted only when its holdout AUC
reaches --min-auc and its AUC and NDCG@10 are at most --margin below the
active model's. Otherwise it is stored as rejected, and the active model
stays.

Nothing is trained with fewer than --min-labels labels. Use --no-promote
to store a passing candidate and promote it later by hand. The watch loop
runs the same procedure on its own when --ranking-retrain-every is set.

See docs/ai/ranking.md.`,
		Example: `# Train and promote if the candidate passes
k8g ranking train --db k8g.db
# Train with stricter gates and keep the result as a candidate
k8g ranking train --db k8g.db --min-labels 50 --min-auc 0.7 --no-promote`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if err := gates.Validate(); err != nil {
				return fail(2, err.Error())
			}
			store, err := open()
			if err != nil {
				return err
			}
			defer store.Close()
			service := ranking.NewService(store)
			service.Gates = gates
			if _, err := service.IngestImplicit(cmd.Context()); err != nil {
				return fail(1, "cannot ingest implicit labels: "+err.Error())
			}
			outcome, err := service.TrainAndGate(cmd.Context(), !noPromote)
			if err != nil {
				return fail(1, "cannot train ranking model: "+err.Error())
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
			case outcome.Status == incidentstore.ModelCandidate:
				fmt.Fprintf(out, "Version %d trained on %d labels passed the gates and is a candidate (promote with 'ranking promote --version %d'): %s.\n", outcome.Version, ev.Labels, outcome.Version, ev.Reason)
			default:
				fmt.Fprintf(out, "Version %d trained on %d labels was rejected: %s.\n", outcome.Version, ev.Labels, ev.Reason)
			}
			return nil
		}}
	train.Flags().BoolVar(&noPromote, "no-promote", false, "Store a passing candidate without promoting it")
	train.Flags().IntVar(&gates.MinLabels, "min-labels", gates.MinLabels, fmt.Sprintf("Fewest labels needed to train a candidate (%d..%d)", ranking.MinMinLabels, ranking.MaxMinLabels))
	train.Flags().Float64Var(&gates.Margin, "margin", gates.Margin, fmt.Sprintf("How far below the active model's holdout AUC and NDCG@10 a candidate may score (0..%g)", ranking.MaxMargin))
	train.Flags().Float64Var(&gates.MinAUC, "min-auc", gates.MinAUC, fmt.Sprintf("Lowest holdout AUC a candidate may have and still be promoted (%g..%g)", ranking.MinMinAUC, ranking.MaxMinAUC))

	var version int
	var force bool
	promote := &cobra.Command{Use: "promote", Short: "Make a stored model version the active one",
		Long: `Make a stored model version active, for example a candidate kept with
'k8g ranking train --no-promote'. A version that failed the gates or was
rolled back (rejected) is refused unless you pass --force. The promotion
is recorded with your identity.

See docs/ai/ranking.md.`,
		Example: `# Find the version, then promote it
k8g ranking status --db k8g.db
k8g ranking promote --db k8g.db --version 4`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if version < 1 {
				return fail(2, "promote requires --version")
			}
			store, err := open()
			if err != nil {
				return err
			}
			defer store.Close()
			rec, err := store.GetRankingModel(cmd.Context(), version)
			if err != nil {
				return fail(3, fmt.Sprintf("ranking model version %d not found", version))
			}
			if rec.Status == incidentstore.ModelRejected && !force {
				return fail(2, fmt.Sprintf("version %d was rejected (%s); pass --force to promote it anyway", version, evidence.Safe(rec.Reason)))
			}
			if _, err := ranking.ParseWeights(rec.Version, rec.Weights); err != nil {
				return fail(1, "stored model cannot be loaded: "+err.Error())
			}
			// The operating-system user, not --actor or K8G_ACTOR: a
			// promotion is attributed to whoever ran it.
			reason := "promoted by " + remediation.LocalRequester()
			if err := store.PromoteRankingModel(cmd.Context(), version, reason, time.Now().UTC()); err != nil {
				return fail(1, err.Error())
			}
			_, err = fmt.Fprintf(out, "Version %d is now active.\n", version)
			return err
		}}
	promote.Flags().IntVar(&version, "version", 0, "Model version to activate, as 'k8g ranking status' shows it")
	promote.Flags().BoolVar(&force, "force", false, "Also allow a version that was rejected by the gates or rolled back")

	rollback := &cobra.Command{Use: "rollback", Short: "Reject the active model and restore the previous one",
		Long: `Mark the active model version as rejected and make the previously
active version active again. If there is none, the built-in prior (plain
severity order) is in effect. Use it when the ranking starts putting the
wrong incidents first.

See docs/ai/ranking.md.`,
		Example: `# Undo the last promotion
k8g ranking rollback --db k8g.db`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			store, err := open()
			if err != nil {
				return err
			}
			defer store.Close()
			from, to, err := store.RollbackRankingModel(cmd.Context(), "rolled back by "+remediation.LocalRequester(), time.Now().UTC())
			if err != nil {
				return fail(1, err.Error())
			}
			if to == 0 {
				_, err = fmt.Fprintf(out, "Version %d rejected; the prior (severity order) is in effect.\n", from)
			} else {
				_, err = fmt.Fprintf(out, "Version %d rejected; version %d is active again.\n", from, to)
			}
			return err
		}}

	var incidentID string
	explain := &cobra.Command{Use: "explain", Short: "Explain one incident's score under the active model",
		Long: `Show how the active model scored one incident: the score, and each
feature's value and contribution (for example recurrence, blast radius or
anomaly strength), plus the labels already given to the incident.

See docs/ai/ranking.md.`,
		Example: `# Explain an incident's score
k8g ranking explain --db k8g.db --id <incident-id>
# The same as JSON, for a ticket or a script
k8g ranking explain --db k8g.db --id <incident-id> -o json`,
		Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if incidentID == "" {
				return fail(2, "explain requires --id")
			}
			store, err := open()
			if err != nil {
				return err
			}
			defer store.Close()
			service := ranking.NewService(store)
			model, err := service.ActiveModel(cmd.Context())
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

	root.AddCommand(status, train, promote, rollback, explain)
	return root
}

func renderStructured(out io.Writer, v any, format string) error {
	if format == "yaml" {
		raw, err := json.Marshal(v)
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
	enc := json.NewEncoder(out)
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
