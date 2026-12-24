package cli

import (
	"context"
	"fmt"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/monitor"
	"github.com/luiscorreiaOps/K8G/internal/ranking"
)

// watchRanking is the continuous-training loop of 'watch --ranking'. Each
// sample it ingests implicit labels, updates the working model online,
// trains and gates a candidate once retrainEvery new labels arrived, and
// scores the sample with the active model. Ranking failures are logged and
// never fail the watch.
type watchRanking struct {
	service      *ranking.Service
	online       *ranking.Online
	scope        string
	retrainEvery int
	log          *logx.Logger
}

func newWatchRanking(ctx context.Context, store *incidentstore.Store, scope string, retrainEvery int, guards ranking.GuardConfig, gates ranking.Gates, log *logx.Logger) (*watchRanking, error) {
	service := ranking.NewService(store)
	service.Guards, service.Gates = guards, gates
	active, err := service.ScoringModel(ctx)
	if err != nil {
		return nil, err
	}
	online, err := service.NewOnline(ctx, active)
	if err != nil {
		return nil, err
	}
	log.Infof("ranking: active model %s", modelLabel(active))
	return &watchRanking{service: service, online: online, scope: scope, retrainEvery: retrainEvery, log: log}, nil
}

// modelLabel names a ranking model for logs: its version, or the
// cold-start prior.
func modelLabel(m ranking.Model) string {
	if m.Version == 0 {
		return "prior: severity order (no trained version yet)"
	}
	return fmt.Sprintf("version %d", m.Version)
}

func rankingSummary(rf *rankingFlags, retrainEvery int) string {
	if !rf.enabled {
		return "off"
	}
	return fmt.Sprintf("%s (retrain every %d labels)", rf.scope, retrainEvery)
}

func (w *watchRanking) sample(ctx context.Context, s *monitor.Sample) {
	if added, err := w.service.IngestImplicit(ctx); err != nil {
		w.log.WarnEvery("ranking-ingest", "cannot ingest implicit ranking labels: %s", err)
	} else if added > 0 {
		w.log.Debugf("ranking: %d implicit label(s) recorded", added)
	}
	if learned, err := w.online.Step(ctx); err != nil {
		w.log.WarnEvery("ranking-online", "cannot update the working ranking model: %s", err)
	} else if learned > 0 {
		loss, n := w.online.PrequentialLogLoss()
		w.log.Debugf("ranking: working model learned %d label(s); prequential log loss %.4f over %d", learned, loss, n)
	}
	if w.online.Due(w.retrainEvery) {
		w.train(ctx)
	}
	model, err := w.service.ScoringModel(ctx)
	if err != nil {
		w.log.WarnEvery("ranking-model", "cannot load the active ranking model, sample left unranked: %s", err)
		return
	}
	ranker := ranking.Ranker{Model: model, Scope: w.scope, Now: w.service.Now(), History: w.service.History}
	scored, err := ranker.Apply(ctx, &s.Report, s.AnomalySignals)
	if err != nil {
		w.log.WarnEvery("ranking-apply", "cannot rank sample %d: %s", s.Sequence, err)
		return
	}
	if err := w.service.SaveSnapshots(ctx, s.Report.Cluster, s.Report.Namespace, model, scored); err != nil {
		w.log.WarnEvery("ranking-snapshot", "cannot store ranking feature snapshots: %s", err)
	}
}

func (w *watchRanking) train(ctx context.Context) {
	outcome, err := w.service.TrainAndGate(ctx, true)
	if err != nil {
		w.log.WarnEvery("ranking-train", "ranking training failed: %s", err)
		return
	}
	ev := outcome.Evaluation
	switch {
	case outcome.Version == 0:
		w.log.Infof("ranking: no candidate trained: %s", ev.Reason)
	case outcome.Promoted:
		w.log.Infof("ranking: version %d promoted (%d labels): %s", outcome.Version, ev.Labels, ev.Reason)
	case outcome.Held != "":
		w.log.Warnf("ranking: version %d passed the gates but was not promoted (%s); review the labels, then promote it with 'k8g ranking promote --version %d'", outcome.Version, outcome.Held, outcome.Version)
	default:
		w.log.Infof("ranking: version %d %s (%d labels): %s", outcome.Version, outcome.Status, ev.Labels, ev.Reason)
	}
	if pruned, err := w.service.Store.PruneFeatureSnapshots(ctx); err != nil {
		w.log.WarnEvery("ranking-prune", "cannot prune ranking feature snapshots: %s", err)
	} else if pruned > 0 {
		w.log.Debugf("ranking: pruned %d old feature snapshot(s)", pruned)
	}
	active, err := w.service.ScoringModel(ctx)
	if err != nil {
		w.log.WarnEvery("ranking-model", "cannot load the active ranking model: %s", err)
		return
	}
	w.online.Reset(active)
}
