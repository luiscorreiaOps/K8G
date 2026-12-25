package rightsize

import (
	"context"
	"errors"
	"time"
)

// SchemaVersion is the schema of a Report (schemas/rightsize.v1alpha1.json).
const SchemaVersion = "k8g.io/v1alpha1"

// Window bounds.
const (
	// DefaultWindow is the usage window read when none is declared.
	DefaultWindow = 14 * 24 * time.Hour
	// MinWindow is the least window, and the least span of data a
	// recommendation needs.
	MinWindow = 24 * time.Hour
	// MaxWindow is the longest window read (the routine learner's bound).
	MaxWindow = 90 * 24 * time.Hour
	// MinCoverage is the least share of the steps between a container's
	// first and last sample that must hold data.
	MinCoverage = 0.6
)

// Kinds of workload rightsize reads.
const (
	KindDeployment  = "Deployment"
	KindStatefulSet = "StatefulSet"
	KindDaemonSet   = "DaemonSet"
)

// Confidence levels.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Statuses of a container or workload result.
const (
	// StatusOK: usage was read and recommendations were made.
	StatusOK = "ok"
	// StatusInsufficient: some usage was read, too little to recommend.
	StatusInsufficient = "insufficient-data"
	// StatusNoUsage: no usage history (no metrics backend, or none for
	// this workload); only the snapshot's facts are reported.
	StatusNoUsage = "usage-missing"
)

// ErrNoHistory is what a HistoryReader returns when it has no metrics
// backend; the report then holds the snapshot's facts only.
var ErrNoHistory = errors.New("no usage history source")

// Point is one sample of a series.
type Point struct {
	At    time.Time
	Value float64
}

// PodSeries is one pod's series for one container.
type PodSeries struct {
	Pod    string
	Points []Point
}

// Resources are CPU (cores) and memory (bytes) amounts; nil is unset.
type Resources struct {
	CPU    *float64
	Memory *float64
}

// ContainerSpec is one container of a workload's pod template.
type ContainerSpec struct {
	Name     string
	Requests Resources
	Limits   Resources
}

// PodState is one current pod of a workload, from a snapshot.
type PodState struct {
	Name       string
	Containers []PodContainerState
}

// PodContainerState is a container's restart count and termination
// reasons in a snapshot.
type PodContainerState struct {
	Name     string
	Restarts int
	// LastTermination and Terminated are the reasons, e.g. OOMKilled.
	LastTermination string
	Terminated      string
}

// HPA is a HorizontalPodAutoscaler targeting a workload.
type HPA struct {
	Name        string `json:"name"`
	MinReplicas int    `json:"minReplicas"`
	MaxReplicas int    `json:"maxReplicas"`
	// TargetCPUUtilization is the CPU utilization target, a percentage of
	// the pods' CPU requests, when the HPA scales on it.
	TargetCPUUtilization    *int `json:"targetCpuUtilization,omitempty"`
	TargetMemoryUtilization *int `json:"targetMemoryUtilization,omitempty"`
	CurrentReplicas         *int `json:"currentReplicas,omitempty"`
	// OtherMetrics is true when it also scales on metrics rightsize does
	// not read (Pods, Object, External).
	OtherMetrics bool `json:"otherMetrics,omitempty"`
}

// Workload is one Deployment, StatefulSet or DaemonSet and what is known
// of it without usage history.
type Workload struct {
	Cluster    string
	Kind       string
	Namespace  string
	Name       string
	Containers []ContainerSpec
	// Replicas is the desired replica count, when known.
	Replicas *int
	HPA      *HPA
	Pods     []PodState
	// Labels are the workload's labels as the snapshot keeps them
	// (hashed keys and values), for selectors.
	Labels map[string]string
}

// ContainerHistory is one container's series over the window, one
// PodSeries per pod that ran it.
type ContainerHistory struct {
	Name string
	// CPU is usage in cores, averaged over each step.
	CPU []PodSeries
	// Memory is the working set in bytes, the highest in each step.
	Memory []PodSeries
	// ThrottledPeriods and Periods are CFS counters (cumulative).
	ThrottledPeriods []PodSeries
	Periods          []PodSeries
	// Restarts is the restart counter (cumulative).
	Restarts []PodSeries
	// OOM is 1 while the container's last termination reason is
	// OOMKilled, per pod.
	OOM []PodSeries
	// Requests and Limits are what the metrics backend reports now.
	Requests Resources
	Limits   Resources
}

// History is a workload's usage over [From, To), read every Step.
type History struct {
	From, To   time.Time
	Step       time.Duration
	Containers []ContainerHistory
	// HPA is what the metrics backend reports, when it has one.
	HPA *HPA
	// Notes are limits of the read itself (series cut to a bound, a
	// metric with no data).
	Notes []string
}

// HistoryReader reads one workload's usage history. A reader without a
// metrics backend returns ErrNoHistory.
type HistoryReader interface {
	// History must be safe for concurrent use: a namespace-wide Run
	// reads several workloads at once.
	History(ctx context.Context, w Workload, from, to time.Time) (History, error)
}

// Source is where Run reads workloads and their history.
type Source interface {
	Workloads(ctx context.Context, scope Scope) ([]Workload, error)
	HistoryReader
}

// Scope is what one run covers.
type Scope struct {
	// Namespace is required; Kind and Name narrow it to one workload.
	Namespace string
	Kind      string
	Name      string
	// Selector is an equality label selector (a=b,c!=d,e) matched
	// against the workloads' labels.
	Selector string
	// Window is how far back usage is read; Now is when it ends.
	Window time.Duration
	Now    time.Time
	// Location is the time zone of the hourly profile and routines; nil
	// is UTC.
	Location *time.Location
	Policy   Policy
	// Patch asks for a YAML patch preview per workload.
	Patch bool
	// MaxWorkloads bounds a namespace-wide run (default 200).
	MaxWorkloads int
}

// Policy holds the percentiles and margins recommendations use. Zero
// fields take the defaults (DefaultPolicy).
type Policy struct {
	// CPUPercentile (90, 95 or 99) and CPUHeadroom (a fraction, 0.15 is
	// 15%) give the CPU request.
	CPUPercentile int     `json:"cpuPercentile"`
	CPUHeadroom   float64 `json:"cpuHeadroom"`
	// MemoryPercentile (95 or 99) and MemoryHeadroom give the memory
	// request.
	MemoryPercentile int     `json:"memoryPercentile"`
	MemoryHeadroom   float64 `json:"memoryHeadroom"`
	// MemoryLimitMargin is added to the observed maximum for the memory
	// limit; OOMMargin to the memory level of a recent OOM kill.
	MemoryLimitMargin float64 `json:"memoryLimitMargin"`
	OOMMargin         float64 `json:"oomMargin"`
	// CPULimitFactor times the CPU request, or CPULimitMargin over the
	// observed maximum, whichever is higher, is the generous CPU limit.
	CPULimitFactor float64 `json:"cpuLimitFactor"`
	CPULimitMargin float64 `json:"cpuLimitMargin"`
	// HPAPeakMargin is added to the hourly peak for maxReplicas.
	HPAPeakMargin float64 `json:"hpaPeakMargin"`
}

// DefaultPolicy is the policy of a zero Policy.
func DefaultPolicy() Policy {
	return Policy{CPUPercentile: 95, CPUHeadroom: 0.15, MemoryPercentile: 99, MemoryHeadroom: 0.15, MemoryLimitMargin: 0.20, OOMMargin: 0.25, CPULimitFactor: 2, CPULimitMargin: 0.20, HPAPeakMargin: 0.20}
}

// withDefaults fills the zero fields of p.
func (p Policy) withDefaults() Policy {
	d := DefaultPolicy()
	if p.CPUPercentile == 0 {
		p.CPUPercentile = d.CPUPercentile
	}
	if p.CPUHeadroom == 0 {
		p.CPUHeadroom = d.CPUHeadroom
	}
	if p.MemoryPercentile == 0 {
		p.MemoryPercentile = d.MemoryPercentile
	}
	if p.MemoryHeadroom == 0 {
		p.MemoryHeadroom = d.MemoryHeadroom
	}
	if p.MemoryLimitMargin == 0 {
		p.MemoryLimitMargin = d.MemoryLimitMargin
	}
	if p.OOMMargin == 0 {
		p.OOMMargin = d.OOMMargin
	}
	if p.CPULimitFactor == 0 {
		p.CPULimitFactor = d.CPULimitFactor
	}
	if p.CPULimitMargin == 0 {
		p.CPULimitMargin = d.CPULimitMargin
	}
	if p.HPAPeakMargin == 0 {
		p.HPAPeakMargin = d.HPAPeakMargin
	}
	return p
}

// Validate checks a policy (after defaults).
func (p Policy) Validate() error {
	p = p.withDefaults()
	switch p.CPUPercentile {
	case 90, 95, 99:
	default:
		return errors.New("the CPU percentile must be 90, 95 or 99")
	}
	switch p.MemoryPercentile {
	case 95, 99:
	default:
		return errors.New("the memory percentile must be 95 or 99")
	}
	for _, f := range []float64{p.CPUHeadroom, p.MemoryHeadroom, p.MemoryLimitMargin, p.OOMMargin, p.CPULimitMargin, p.HPAPeakMargin} {
		if f < 0 || f > 2 {
			return errors.New("headroom and margins must be between 0 and 2 (0% to 200%)")
		}
	}
	if p.CPULimitFactor < 1 || p.CPULimitFactor > 10 {
		return errors.New("the CPU limit factor must be between 1 and 10")
	}
	return nil
}
