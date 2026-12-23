// Package telemetryprobes builds the operator-configured Loki, Prometheus and
// Tempo probes for one investigation target, the same queries 'k8g
// investigate --adaptive' and the MCP investigate tool run.
package telemetryprobes

import (
	"context"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/observability/httpheaders"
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

// Endpoint is one backend's base URL and the extra request headers sent
// only to it: inline "Key: Value" entries and an optional header file (see
// httpheaders.ReadFile).
type Endpoint struct {
	URL        string
	Header     []string
	HeaderFile string
}

// Config configures Build.
type Config struct {
	Loki, Prometheus, Tempo Endpoint
	LogLimit, TraceLimit    int
}

// Build validates every configured endpoint and its headers. Headers for a
// backend without a URL are refused. An error names a flag and header, never
// a header value.
func Build(c Config) (Set, error) {
	s := Set{LogLimit: c.LogLimit, TraceLimit: c.TraceLimit}
	backends := []struct {
		name string
		e    Endpoint
		set  func(map[string]string) error
	}{
		{"loki", c.Loki, func(h map[string]string) (err error) {
			if s.Loki, err = loki.New(c.Loki.URL, 15*time.Second); err == nil {
				s.Loki.Headers = h
			}
			return err
		}},
		{"prometheus", c.Prometheus, func(h map[string]string) (err error) {
			if s.Prometheus, err = prometheus.New(c.Prometheus.URL, 15*time.Second); err == nil {
				s.Prometheus.Headers = h
			}
			return err
		}},
		{"tempo", c.Tempo, func(h map[string]string) (err error) {
			if s.Tempo, err = tempo.New(c.Tempo.URL, 15*time.Second); err == nil {
				s.Tempo.Headers = h
			}
			return err
		}},
	}
	for _, b := range backends {
		hasHeaders := len(b.e.Header) > 0 || b.e.HeaderFile != ""
		if b.e.URL == "" {
			if hasHeaders {
				return Set{}, fmt.Errorf("--%s-header and --%s-header-file require --%s-endpoint", b.name, b.name, b.name)
			}
			continue
		}
		var headers map[string]string
		if hasHeaders {
			var err error
			if headers, err = httpheaders.Load("--"+b.name+"-header", b.e.Header, b.e.HeaderFile); err != nil {
				return Set{}, err
			}
		}
		if err := b.set(headers); err != nil {
			return Set{}, fmt.Errorf("invalid --%s-endpoint: %w", b.name, err)
		}
	}
	return s, nil
}

// HeaderNames returns the extra header names per configured backend, the
// only part of them that may be logged.
func (s Set) HeaderNames() map[string][]string {
	names := map[string][]string{}
	if s.Loki != nil && len(s.Loki.Headers) > 0 {
		names["loki"] = httpheaders.Names(s.Loki.Headers)
	}
	if s.Prometheus != nil && len(s.Prometheus.Headers) > 0 {
		names["prometheus"] = httpheaders.Names(s.Prometheus.Headers)
	}
	if s.Tempo != nil && len(s.Tempo.Headers) > 0 {
		names["tempo"] = httpheaders.Names(s.Tempo.Headers)
	}
	return names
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
