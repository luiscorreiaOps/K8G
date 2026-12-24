package extanalyzer

import (
	"context"
	"sync"
)

// Health is one configured analyzer's answer to Describe: what a health
// check (k8g doctor) reports without sending any evidence.
type Health struct {
	Name      string
	Transport string
	// Version and Kinds come from a successful Describe.
	Version string
	Kinds   int
	// Capabilities are the optional capabilities K8G honors for this
	// analyzer; Ignored are those it declared but K8G does not honor,
	// because only the analyzer named learned may add routine context.
	Capabilities []string
	Ignored      []string
	// Reason is the coverage reason a failed Describe would give a scan
	// (external-analyzer-<reason>), and Err the failure; both empty when
	// the analyzer answered.
	Reason string
	Err    error
}

// Probe describes every analyzer, at most Options.Concurrency at a time,
// through the same transport, peer and protocol checks as a scan. It sends
// no evidence and returns one Health per analyzer in configuration order.
func (r *Runner) Probe(ctx context.Context) []Health {
	if r == nil {
		return nil
	}
	out := make([]Health, len(r.analyzers))
	slots := make(chan struct{}, r.opts.Concurrency)
	var wg sync.WaitGroup
	for i, a := range r.analyzers {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			h := Health{Name: a.spec.Name, Transport: a.spec.Transport}
			d, err := a.describe(ctx, r.opts)
			if err != nil {
				h.Reason, h.Err = "external-analyzer-"+reasonOf(err), err
				out[i] = h
				return
			}
			h.Version, h.Kinds = d.version, len(d.kinds)
			for _, c := range []struct {
				on   bool
				name string
			}{{d.routines, CapabilityRoutines}, {d.learned, CapabilityLearnedPack}} {
				switch {
				case !c.on:
				case a.spec.Name == LearnedAnalyzerName:
					h.Capabilities = append(h.Capabilities, c.name)
				default:
					h.Ignored = append(h.Ignored, c.name)
				}
			}
			out[i] = h
		})
	}
	wg.Wait()
	return out
}
