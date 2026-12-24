package config

import (
	"fmt"

	"github.com/luiscorreiaOps/K8G/internal/sre/rightsize"
	"github.com/luiscorreiaOps/K8G/internal/usagehistory"
)

// Rightsize is the 'k8g rightsize' section of a config file: the metric
// and label names of the Prometheus it reads, when they differ from
// cAdvisor's and kube-state-metrics' defaults, and the percentiles and
// margins of its recommendations (docs/sre.md).
type Rightsize struct {
	// Metrics and Labels override names by key (usagehistory.MetricKeys,
	// usagehistory.LabelKeys).
	Metrics map[string]string `json:"metrics,omitempty"`
	Labels  map[string]string `json:"labels,omitempty"`
	// Policy fields left out (or zero) keep their defaults.
	Policy *rightsize.Policy `json:"policy,omitempty"`
}

// Names are the Prometheus names the section declares.
func (r *Rightsize) Names() (usagehistory.Names, error) {
	if r == nil {
		return usagehistory.DefaultNames(), nil
	}
	return usagehistory.DefaultNames().Override(r.Metrics, r.Labels)
}

// Validate checks the declared names and policy.
func (r *Rightsize) Validate() error {
	if r == nil {
		return nil
	}
	if _, err := r.Names(); err != nil {
		return fmt.Errorf("rightsize: %w", err)
	}
	if r.Policy != nil {
		if err := r.Policy.Validate(); err != nil {
			return fmt.Errorf("rightsize.policy: %w", err)
		}
	}
	return nil
}
