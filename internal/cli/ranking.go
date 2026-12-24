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
	cmd.Flags().BoolVar(&f.enabled, "ranking", false, "Attach a learned priority (score, model version, top feature contributions) to findings and incidents and order by it within --ranking-scope; requires --db, never changes severity, never hides a finding (see docs/ai/ranking.md)")
	cmd.Flags().StringVar(&f.scope, "ranking-scope", ranking.ScopeWithinSeverity, "With --ranking: within-severity reorders only among equal severities; global orders by score alone, so a lower severity can precede a higher one")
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
	cmd := &cobra.Command{Use: "feedback", Short: "Label a persisted incident as actionable or noise for learned ranking", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file written by 'incidents --db'/'watch --db'")
	cmd.Flags().StringVar(&id, "id", "", "Incident ID")
	cmd.Flags().StringVar(&label, "label", "", "actionable or noise")
	cmd.Flags().StringVar(&note, "note", "", fmt.Sprintf("Optional note (whitespace collapsed, secret-shaped tokens redacted, at most %d characters)", ranking.MaxNoteRunes))
	cmd.Flags().StringVar(&actorFlag, "actor", "", "Identity recorded with the label; defaults to K8G_ACTOR, then the operating-system user")
	return cmd
}

func rankingCommand(out io.Writer, output *string) *cobra.Command {
	root := &cobra.Command{Use: "ranking", Short: "Inspect, train, promote, roll back and explain the learned incident ranking model"}
	var dbPath string
	root.PersistentFlags().StringVar(&dbPath, "db", "", "SQLite file written by 'incidents --db'/'watch --db'")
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

	status := &cobra.Command{Use: "status", Short: "Show the active model, recent versions and label counts", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	train := &cobra.Command{Use: "train", Short: "Train a candidate from all labels, evaluate it against the active model and promote it if it passes the gates", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	train.Flags().IntVar(&gates.MinLabels, "min-labels", gates.MinLabels, fmt.Sprintf("Minimum effective labels for promotion (%d..%d)", ranking.MinMinLabels, ranking.MaxMinLabels))
	train.Flags().Float64Var(&gates.Margin, "margin", gates.Margin, fmt.Sprintf("How far below the active model's holdout AUC and NDCG@10 a candidate may be and still be promoted (0..%g)", ranking.MaxMargin))
	train.Flags().Float64Var(&gates.MinAUC, "min-auc", gates.MinAUC, fmt.Sprintf("Minimum holdout AUC a candidate needs to be promoted, whatever the active model scores (%g..%g)", ranking.MinMinAUC, ranking.MaxMinAUC))

	var version int
	var force bool
	promote := &cobra.Command{Use: "promote", Short: "Promote a stored model version to active", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		reason := "promoted by operator"
		if actor, aerr := resolveActor(""); aerr == nil {
			reason += " " + actor
		}
		if err := store.PromoteRankingModel(cmd.Context(), version, reason, time.Now().UTC()); err != nil {
			return fail(1, err.Error())
		}
		_, err = fmt.Fprintf(out, "Version %d is now active.\n", version)
		return err
	}}
	promote.Flags().IntVar(&version, "version", 0, "Model version (from 'ranking status')")
	promote.Flags().BoolVar(&force, "force", false, "Allow promoting a rejected version")

	rollback := &cobra.Command{Use: "rollback", Short: "Reject the active model and reactivate the previously active version (or the prior)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		store, err := open()
		if err != nil {
			return err
		}
		defer store.Close()
		from, to, err := store.RollbackRankingModel(cmd.Context(), "rolled back by operator", time.Now().UTC())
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
	explain := &cobra.Command{Use: "explain", Short: "Explain one incident's score under the active model", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
	explain.Flags().StringVar(&incidentID, "id", "", "Incident ID")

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
