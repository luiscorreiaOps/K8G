package ranking

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// Implicit-label heuristics (see docs/ai/ranking.md).
const (
	// QuickResolveWindow and QuickResolveMaxOccurrences define an incident
	// that cleared by itself: resolved within the window of first being seen,
	// after at most this many observations, with no remediation and no label.
	QuickResolveWindow         = 15 * time.Minute
	QuickResolveMaxOccurrences = 2
	// implicitBatch bounds implicit labels ingested per call.
	implicitBatch = 200
	// MaxTrainingLabels bounds the labels one training run reads (newest
	// first).
	MaxTrainingLabels = 5000
	// featureOriginSnapshot and featureOriginReconstructed record where a
	// label's vector came from.
	featureOriginSnapshot      = "snapshot"
	featureOriginReconstructed = "reconstructed"
)

// ErrIncidentNotFound is returned for an incident ID the store does not
// hold.
var ErrIncidentNotFound = errors.New("incident not found")

// ErrUntrusted is wrapped by every error that comes from ranking state
// failing verification: the event log, a model row, or a model's weights.
var ErrUntrusted = incidentstore.ErrRankingTampered

// ActorSystem is the actor recorded for training and promotions the watch
// loop does on its own.
const ActorSystem = "system:k8g"

// Service connects the model to an incidentstore database.
type Service struct {
	Store  *incidentstore.Store
	Train  TrainConfig
	Gates  Gates
	Guards GuardConfig
	// Actor is recorded in the event log with the versions TrainAndGate
	// stores and promotes.
	Actor string
	Now   func() time.Time
}

// NewService returns a Service with the default configuration.
func NewService(store *incidentstore.Store) *Service {
	return &Service{Store: store, Train: DefaultTrainConfig(), Gates: DefaultGates(), Guards: DefaultGuards(), Actor: ActorSystem, Now: func() time.Time { return time.Now().UTC() }}
}

// ActiveModel returns the active model after verifying the ranking state,
// or the prior when none is active. A state that does not verify, or a
// verified row whose weights do not load, returns an error wrapping
// ErrUntrusted.
func (s *Service) ActiveModel(ctx context.Context) (Model, error) {
	rec, ok, err := s.Store.ActiveRankingModel(ctx)
	if err != nil {
		return Model{}, err
	}
	if !ok {
		return Prior(), nil
	}
	m, err := ParseWeights(rec.Version, rec.Weights)
	if err != nil {
		return Model{}, &incidentstore.RankingVerifyError{Problems: []string{fmt.Sprintf("active model version %d: %v", rec.Version, err)}}
	}
	return m, nil
}

// ScoringModel is ActiveModel for commands that score output. When the
// ranking state does not verify, it logs a warning and returns the prior,
// so a tampered or ambiguous database never breaks a scan; scores then
// follow severity order. Other errors (the database cannot be read) are
// returned.
func (s *Service) ScoringModel(ctx context.Context) (Model, error) {
	m, err := s.ActiveModel(ctx)
	if errors.Is(err, ErrUntrusted) {
		logx.From(ctx).Named("ranking").WarnEvery("untrusted-state", "%s; scoring with the built-in prior (severity order) instead. Run 'k8g ranking status' for details", err)
		return Prior(), nil
	}
	return m, err
}

// History adapts the store to a HistoryLookup.
func (s *Service) History(ctx context.Context, incidentID string, root domain.ResourceRef) (History, error) {
	return s.historyBefore(ctx, incidentID, root, time.Time{})
}

// historyBefore is History counting only remediations started strictly
// before before (every remediation when before is zero).
func (s *Service) historyBefore(ctx context.Context, incidentID string, root domain.ResourceRef, before time.Time) (History, error) {
	h, err := s.Store.RankingHistoryBefore(ctx, incidentID, root, before)
	if err != nil {
		return History{}, err
	}
	return History{Occurrences: h.Occurrences, Reopens: h.Reopens, FirstSeen: h.FirstSeen, RemediationAttempts: h.RemediationAttempts, RemediationVerified: h.RemediationVerified}, nil
}

// SaveSnapshots stores the vectors scored for a report's incidents.
func (s *Service) SaveSnapshots(ctx context.Context, cluster, namespace string, model Model, scored []ScoredIncident) error {
	if len(scored) == 0 {
		return nil
	}
	now := s.Now()
	snapshots := make([]incidentstore.FeatureSnapshot, 0, len(scored))
	for _, sc := range scored {
		raw, err := json.Marshal(sc.Vector)
		if err != nil {
			return err
		}
		snapshots = append(snapshots, incidentstore.FeatureSnapshot{IncidentID: sc.IncidentID, Cluster: cluster, Namespace: namespace, FeatureSet: FeatureSet, Features: raw, ModelVersion: model.Version, Score: sc.Score, ScoredAt: now})
	}
	return s.Store.SaveFeatureSnapshots(ctx, snapshots)
}

// DecisionVector returns the vector an incident was last scored with, or
// one rebuilt from its stored record when it was never scored.
func (s *Service) DecisionVector(ctx context.Context, incidentID string) (Vector, string, error) {
	snap, ok, err := s.Store.GetFeatureSnapshot(ctx, incidentID)
	if err != nil {
		return Vector{}, "", err
	}
	if v, ok := snapshotVector(snap, ok); ok {
		return v, featureOriginSnapshot, nil
	}
	return s.reconstructAt(ctx, incidentID, s.Now(), time.Time{})
}

// DecisionVectorAt returns the vector an incident had before the event at
// that produced an implicit label: the newest snapshot scored strictly
// before at, or one rebuilt from the stored record with remediation history
// strictly before at and age measured at at. The label's features therefore
// never include the remediation or resolution that produced it.
func (s *Service) DecisionVectorAt(ctx context.Context, incidentID string, at time.Time) (Vector, string, error) {
	snap, ok, err := s.Store.FeatureSnapshotBefore(ctx, incidentID, at)
	if err != nil {
		return Vector{}, "", err
	}
	if v, ok := snapshotVector(snap, ok); ok {
		return v, featureOriginSnapshot, nil
	}
	return s.reconstructAt(ctx, incidentID, at, at)
}

func snapshotVector(snap incidentstore.FeatureSnapshot, ok bool) (Vector, bool) {
	if !ok || snap.FeatureSet != FeatureSet {
		return Vector{}, false
	}
	var v Vector
	if err := json.Unmarshal(snap.Features, &v); err != nil {
		return Vector{}, false
	}
	return v, true
}

// reconstructAt rebuilds incidentID's vector at now from its stored record,
// counting remediations started before before (all when zero).
func (s *Service) reconstructAt(ctx context.Context, incidentID string, now, before time.Time) (Vector, string, error) {
	rec, err := s.Store.Get(ctx, incidentID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Vector{}, "", fmt.Errorf("%w: %s", ErrIncidentNotFound, incidentID)
		}
		return Vector{}, "", err
	}
	h, err := s.historyBefore(ctx, rec.ID, rec.Incident.Resource, before)
	if err != nil {
		return Vector{}, "", err
	}
	return ReconstructVector(rec, h, now), featureOriginReconstructed, nil
}

// ReconstructVector rebuilds an incident's features from its stored record.
// Finding-level detail (confidence, anomaly signals, GitOps labels) and the
// topology are not stored, so those features are zero.
func ReconstructVector(rec incidentstore.Record, h History, now time.Time) Vector {
	in := Input{Severity: rec.Incident.Severity, Completeness: rec.Incident.Status, Resource: rec.Incident.Resource, History: h, IncidentFindings: len(rec.Incident.FindingRefs)}
	if in.Severity == "" {
		in.Severity = rec.Severity
	}
	if len(rec.Incident.Rules) > 0 {
		in.Analyzer = rec.Incident.Rules[0]
	}
	return Extract(in, now)
}

// RecordOperatorFeedback stores an explicit label for incidentID with the
// incident's decision-time vector.
func (s *Service) RecordOperatorFeedback(ctx context.Context, incidentID, label, actor, note string) (incidentstore.FeedbackRecord, error) {
	if label != LabelActionable && label != LabelNoise {
		return incidentstore.FeedbackRecord{}, errors.New("label must be actionable or noise")
	}
	actor = SanitizeActor(actor)
	if err := ValidateActor(actor); err != nil {
		return incidentstore.FeedbackRecord{}, err
	}
	v, origin, err := s.DecisionVector(ctx, incidentID)
	if err != nil {
		return incidentstore.FeedbackRecord{}, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return incidentstore.FeedbackRecord{}, err
	}
	rec := incidentstore.FeedbackRecord{IncidentID: incidentID, Label: label, Source: SourceOperator, Weight: WeightOperator, Actor: actor, Note: SanitizeNote(note), FeatureSet: FeatureSet, Features: raw, FeaturesOrigin: origin, CreatedAt: s.Now()}
	rec.ID, err = s.Store.RecordFeedback(ctx, rec)
	return rec, err
}

// IngestImplicit records implicit labels that have become available since
// the last call and returns how many were added:
//
//   - a verified remediation linked to an incident: actionable, weight 0.5;
//   - an incident resolved within QuickResolveWindow of first being seen,
//     after at most QuickResolveMaxOccurrences observations, with no
//     remediation and no other label: noise, weight 0.2.
//
// Each label carries the incident's vector as of the event (the start of the
// earliest verified remediation, the resolution); see DecisionVectorAt.
func (s *Service) IngestImplicit(ctx context.Context) (int, error) {
	added := 0
	verified, err := s.Store.VerifiedRemediationIncidents(ctx, SourceRemediationVerified, implicitBatch)
	if err != nil {
		return added, err
	}
	for _, ev := range verified {
		ok, err := s.recordImplicit(ctx, ev.IncidentID, ev.At, LabelActionable, SourceRemediationVerified, WeightRemediationVerified, ActorRemediation)
		if err != nil {
			return added, err
		}
		if ok {
			added++
		}
	}
	quiet, err := s.Store.QuietlyResolvedIncidents(ctx, QuickResolveMaxOccurrences, QuickResolveWindow, implicitBatch)
	if err != nil {
		return added, err
	}
	for _, rec := range quiet {
		if rec.ResolvedAt == nil {
			continue
		}
		ok, err := s.recordImplicit(ctx, rec.ID, *rec.ResolvedAt, LabelNoise, SourceQuickResolve, WeightQuickResolve, ActorLifecycle)
		if err != nil {
			return added, err
		}
		if ok {
			added++
		}
	}
	return added, nil
}

func (s *Service) recordImplicit(ctx context.Context, incidentID string, at time.Time, label, source string, weight float64, actor string) (bool, error) {
	v, origin, err := s.DecisionVectorAt(ctx, incidentID, at)
	if errors.Is(err, ErrIncidentNotFound) {
		// A remediation may reference an incident that was never persisted
		// or has been pruned; there is nothing to learn from it.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return false, err
	}
	_, err = s.Store.RecordFeedback(ctx, incidentstore.FeedbackRecord{IncidentID: incidentID, Label: label, Source: source, Weight: weight, Actor: actor, FeatureSet: FeatureSet, Features: raw, FeaturesOrigin: origin, CreatedAt: s.Now()})
	return err == nil, err
}

// TrainingExamples loads the newest MaxTrainingLabels labels, keeps those
// the ranking event log recorded with the same content, and applies the
// guards. A ranking state that does not verify is an error.
func (s *Service) TrainingExamples(ctx context.Context) ([]Example, GuardReport, error) {
	records, err := s.Store.RecentFeedback(ctx, MaxTrainingLabels)
	if err != nil {
		return nil, GuardReport{}, err
	}
	kept, unrecorded, altered, err := s.Store.FilterRecordedFeedback(ctx, records)
	if err != nil {
		return nil, GuardReport{}, err
	}
	examples, report := BuildExamples(kept, s.Guards)
	report.Unrecorded, report.Altered = unrecorded, altered
	if unrecorded+altered > 0 {
		logx.From(ctx).Named("ranking").Warnf("%d stored label(s) have no event in the ranking event log and %d differ from theirs; they were left out of training. Run 'k8g ranking status' for details", unrecorded, altered)
	}
	return examples, report, nil
}

// TrainOutcome is the result of one training run.
type TrainOutcome struct {
	Version    int         `json:"version"`
	Status     string      `json:"status"`
	Promoted   bool        `json:"promoted"`
	Evaluation Evaluation  `json:"evaluation"`
	Guards     GuardReport `json:"guards"`
	// Held explains why a candidate that passed the gates was not promoted
	// automatically (a label burst); it can be promoted by hand.
	Held string `json:"held,omitempty"`
}

type storedMetrics struct {
	Evaluation Evaluation  `json:"evaluation"`
	Guards     GuardReport `json:"guards"`
	Train      TrainConfig `json:"train"`
	Gates      Gates       `json:"gates"`
}

// TrainAndGate trains a candidate from every label, evaluates it against
// the active model (or the prior) and stores it. A candidate that passes the
// gates is promoted when autoPromote is set and otherwise left as a
// candidate; one that fails is stored as rejected. When no candidate was
// trained (too few labels, a split without both classes) nothing is stored
// and Version is 0.
func (s *Service) TrainAndGate(ctx context.Context, autoPromote bool) (TrainOutcome, error) {
	if err := s.Train.Validate(); err != nil {
		return TrainOutcome{}, err
	}
	if err := s.Gates.Validate(); err != nil {
		return TrainOutcome{}, err
	}
	if err := s.Guards.Validate(); err != nil {
		return TrainOutcome{}, err
	}
	champion, err := s.ActiveModel(ctx)
	if err != nil {
		return TrainOutcome{}, err
	}
	examples, guards, err := s.TrainingExamples(ctx)
	if err != nil {
		return TrainOutcome{}, err
	}
	ev := EvaluateCandidate(examples, champion, s.Train, s.Gates)
	if ev.Promote {
		if why := s.Gates.provenance(guards); why != "" {
			ev.Promote = false
			ev.Reason = why + "; " + ev.Reason
		}
	}
	out := TrainOutcome{Evaluation: ev, Guards: guards}
	if !ev.trained {
		return out, nil
	}
	weights, err := ev.Candidate.MarshalWeights()
	if err != nil {
		return out, err
	}
	metrics, err := json.Marshal(storedMetrics{Evaluation: ev, Guards: guards, Train: s.Train, Gates: s.Gates})
	if err != nil {
		return out, err
	}
	status := incidentstore.ModelRejected
	if ev.Promote {
		status = incidentstore.ModelCandidate
	}
	out.Version, err = s.Store.SaveRankingModel(ctx, incidentstore.RankingModelRecord{Status: status, FeatureSet: FeatureSet, Weights: weights, Metrics: metrics, Labels: ev.Labels, Reason: ev.Reason, CreatedAt: s.Now()}, s.Actor)
	if err != nil {
		return out, err
	}
	out.Status = status
	if ev.Promote && autoPromote && guards.Burst != "" {
		out.Held = "label burst: " + guards.Burst
		return out, nil
	}
	if ev.Promote && autoPromote {
		if err := s.Store.PromoteRankingModel(ctx, incidentstore.RankingChange{Version: out.Version, Actor: s.Actor, Reason: "promoted by gates: " + ev.Reason, At: s.Now()}); err != nil {
			return out, err
		}
		out.Promoted = true
		out.Status = incidentstore.ModelActive
	}
	return out, nil
}

// Online is the continuously updated working model of a watch process. It
// starts from the active model and takes one AdaGrad step per new label.
// It never scores output: only promoted models do. Its prequential log loss
// (each label scored before the model learns it) is a drift indicator.
type Online struct {
	service   *Service
	learner   *Learner
	lastID    int64
	sinceGate int
	seen      int
	lossSum   float64
}

// NewOnline starts a working model at active, reading only labels recorded
// after this call.
func (s *Service) NewOnline(ctx context.Context, active Model) (*Online, error) {
	last, err := s.Store.MaxFeedbackID(ctx)
	if err != nil {
		return nil, err
	}
	return &Online{service: s, learner: NewLearner(active, s.Train), lastID: last}, nil
}

// onlineBatch bounds labels read per Step.
const onlineBatch = 500

// Step reads labels recorded since the previous Step, applies the guards
// that need no history (feature set, explicit-over-implicit within the
// database) and updates the working model. It returns the number of labels
// learned.
func (o *Online) Step(ctx context.Context) (int, error) {
	records, err := o.service.Store.FeedbackAfter(ctx, o.lastID, onlineBatch)
	if err != nil {
		return 0, err
	}
	if len(records) == 0 {
		return 0, nil
	}
	o.lastID = records[len(records)-1].ID
	var usable []incidentstore.FeedbackRecord
	for _, r := range records {
		if r.Source != SourceOperator {
			labels, err := o.service.Store.IncidentFeedback(ctx, r.IncidentID)
			if err != nil {
				return 0, err
			}
			if hasOperatorLabel(labels) {
				continue
			}
		}
		usable = append(usable, r)
	}
	examples, _ := BuildExamples(usable, o.service.Guards)
	for _, e := range examples {
		p := o.learner.Update(e)
		p = math.Min(math.Max(p, 1e-12), 1-1e-12)
		o.lossSum -= e.Y*math.Log(p) + (1-e.Y)*math.Log(1-p)
		o.seen++
	}
	o.sinceGate += len(examples)
	return len(examples), nil
}

// PrequentialLogLoss is the mean log loss of the working model's
// predictions on labels before learning each one, and how many labels it
// covers.
func (o *Online) PrequentialLogLoss() (float64, int) {
	if o.seen == 0 {
		return 0, 0
	}
	return o.lossSum / float64(o.seen), o.seen
}

// Due reports whether at least every labels arrived since the last Reset.
func (o *Online) Due(every int) bool { return o.sinceGate >= every }

// Reset restarts the working model at active after a training run.
func (o *Online) Reset(active Model) {
	o.learner = NewLearner(active, o.service.Train)
	o.sinceGate = 0
}

func hasOperatorLabel(labels []incidentstore.FeedbackRecord) bool {
	for _, l := range labels {
		if l.Source == SourceOperator {
			return true
		}
	}
	return false
}
