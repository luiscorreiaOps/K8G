// Package telemetryprobes builds the operator-configured Loki, Prometheus and
// Tempo probes for one investigation target, the same queries 'k8g
// investigate --adaptive' and the MCP investigate tool run.
package telemetryprobes

import (
	"context"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/observability/loki"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/observability/tempo"
	"github.com/luiscorreiaOps/K8G/internal/planner"
)

// Set holds the configured backends; nil clients are skipped.
type Set struct {
	Loki       *loki.Client
	Prometheus *prometheus.Client
	Tempo      *tempo.Client
	LogLimit   int
	TraceLimit int
}

// Empty reports whether no backend is configured.
func (s Set) Empty() bool { return s.Loki == nil && s.Prometheus == nil && s.Tempo == nil }

// For returns the probes for target, in a fixed order: logs, metrics, traces.
func (s Set) For(ctx context.Context, target domain.ResourceRef) []planner.NamedProbe {
	var probes []planner.NamedProbe
	if s.Loki != nil {
		query := loki.TargetQuery(ctx, s.Loki, target.Kind, target.Namespace, target.Name)
		probes = append(probes, planner.NamedProbe{Name: "logs", Probe: loki.Probe{Client: s.Loki}, Query: query, Limit: s.LogLimit})
	}
	if s.Prometheus != nil {
		query := prometheus.TargetQuery(target.Kind, target.Namespace, target.Name)
		probes = append(probes, planner.NamedProbe{Name: "metrics", Probe: prometheus.Probe{Client: s.Prometheus}, Query: query})
	}
	if s.Tempo != nil {
		query := tempo.TargetQuery(target.Kind, target.Name)
		probes = append(probes, planner.NamedProbe{Name: "traces", Probe: tempo.Probe{Client: s.Tempo}, Query: query, Limit: s.TraceLimit})
	}
	return probes
}
