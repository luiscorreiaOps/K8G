package rightsize

import "time"

// Report is the result of one run. Its JSON form is
// schemas/rightsize.v1alpha1.json.
type Report struct {
	SchemaVersion string    `json:"schemaVersion"`
	Cluster       string    `json:"cluster,omitempty"`
	Namespace     string    `json:"namespace"`
	GeneratedAt   time.Time `json:"generatedAt"`
	From          time.Time `json:"from"`
	To            time.Time `json:"to"`
	Window        string    `json:"window"`
	TimeZone      string    `json:"timeZone"`
	// Usage says whether usage history was read: "prometheus" or "none"
	// (snapshot facts only).
	Usage     string           `json:"usage"`
	Policy    Policy           `json:"policy"`
	Workloads []WorkloadReport `json:"workloads"`
	// ByWaste and ByRisk rank the workloads (kind/name), most first.
	ByWaste []string `json:"byWaste"`
	ByRisk  []string `json:"byRisk"`
	// Limitations apply to every workload of the report.
	Limitations []string `json:"limitations"`
	// Applied is always false: rightsize never changes a cluster.
	Applied bool `json:"applied"`
}

// Ref names a workload.
type Ref struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// Key is kind/name.
func (r Ref) Key() string { return r.Kind + "/" + r.Name }

// WorkloadReport is one workload's analysis.
type WorkloadReport struct {
	Workload   Ref               `json:"workload"`
	Status     string            `json:"status"`
	Replicas   ReplicaFacts      `json:"replicas"`
	HPA        *HPA              `json:"hpa,omitempty"`
	Containers []ContainerReport `json:"containers"`
	// Autoscaling is the HPA advice; nil without usage.
	Autoscaling *AutoscalingAdvice `json:"autoscaling,omitempty"`
	// Routine is set when the workload's CPU follows a routine.
	Routine *RoutineAdvice `json:"routine,omitempty"`
	Savings Savings        `json:"savings"`
	// Risk is the risk as configured now (current), for ranking.
	Risk RiskSummary `json:"risk"`
	// WasteScore is cores plus GiB/4 released by the recommendations.
	WasteScore float64  `json:"wasteScore"`
	Notes      []string `json:"notes,omitempty"`
	// Patch is the YAML patch preview, when asked; never applied.
	Patch string `json:"patch,omitempty"`
}

// ReplicaFacts are the replica counts known for a workload.
type ReplicaFacts struct {
	Desired *int `json:"desired,omitempty"`
	// Observed* are counted from the usage series: pods reporting usage
	// at each step.
	ObservedMin  *int     `json:"observedMin,omitempty"`
	ObservedMax  *int     `json:"observedMax,omitempty"`
	ObservedMean *float64 `json:"observedMean,omitempty"`
}

// Amount is a CPU (cores) or memory (bytes) amount, with its Kubernetes
// quantity text.
type Amount struct {
	Value float64 `json:"value"`
	Text  string  `json:"text"`
}

// ContainerReport is one container's analysis.
type ContainerReport struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	// Missing says what data a recommendation lacks.
	Missing  []string    `json:"missing,omitempty"`
	Current  CurrentSpec `json:"current"`
	Coverage Coverage    `json:"coverage"`
	CPU      *CPUStats   `json:"cpu,omitempty"`
	Memory   *MemStats   `json:"memory,omitempty"`
	// Profile is the hourly profile: one entry per hour of a workday and
	// of a weekend day that has data.
	Profile []HourStats `json:"profile,omitempty"`
	Leak    *Leak       `json:"leak,omitempty"`
	OOM     OOMFacts    `json:"oom"`
	// Restarts counted in the window (usage history) or now (snapshot).
	Restarts        int              `json:"restarts"`
	Recommendations []Recommendation `json:"recommendations"`
	// Risk is the risk under the recommended values.
	Risk *RecommendedRisk `json:"risk,omitempty"`
	// Savings is current requests minus recommended ones, per replica
	// times the mean replica count.
	Savings Savings `json:"savings"`
}

// CurrentSpec is a container's current requests and limits.
type CurrentSpec struct {
	CPURequest    *Amount `json:"cpuRequest,omitempty"`
	CPULimit      *Amount `json:"cpuLimit,omitempty"`
	MemoryRequest *Amount `json:"memoryRequest,omitempty"`
	MemoryLimit   *Amount `json:"memoryLimit,omitempty"`
}

// Coverage is how much data backs a container's analysis.
type Coverage struct {
	// Points is the number of valid samples (all pods); Steps the steps
	// between the first and last sample, and Present those with data.
	Points  int     `json:"points"`
	Steps   int     `json:"steps"`
	Present int     `json:"present"`
	Ratio   float64 `json:"ratio"`
	// Span is the time from the first to the last sample.
	Span string `json:"span"`
	// Gaps counts runs of three or more steps without data; LongestGap
	// is the longest.
	Gaps       int    `json:"gaps"`
	LongestGap string `json:"longestGap,omitempty"`
	Pods       int    `json:"pods"`
	// Dropped counts samples refused as invalid (NaN, infinite, negative,
	// implausibly large).
	Dropped int `json:"dropped"`
}

// CPUStats are CPU usage statistics in cores, per pod and step.
type CPUStats struct {
	P50 float64 `json:"p50"`
	P90 float64 `json:"p90"`
	P95 float64 `json:"p95"`
	P99 float64 `json:"p99"`
	Max float64 `json:"max"`
	// Anomalies are the spikes found; when Excluded, the percentiles
	// above leave them out (Max never does).
	Anomalies Anomalies `json:"anomalies"`
	// ThrottledRatio is throttled CFS periods over all periods, nil when
	// there is no CPU limit or no data.
	ThrottledRatio   *float64 `json:"throttledRatio,omitempty"`
	ThrottledPeriods float64  `json:"throttledPeriods"`
	Periods          float64  `json:"periods"`
}

// MemStats are memory working set statistics in bytes.
type MemStats struct {
	P50       float64   `json:"p50"`
	P95       float64   `json:"p95"`
	P99       float64   `json:"p99"`
	Max       float64   `json:"max"`
	Anomalies Anomalies `json:"anomalies"`
}

// Anomalies are samples far above the usual level of their hour.
type Anomalies struct {
	Count int     `json:"count"`
	Share float64 `json:"share"`
	// Excluded says the request percentiles leave them out; they are
	// kept when they are not rare (more than MaxExcludedShare).
	Excluded bool `json:"excluded"`
	// P99WithAnomalies is the 99th percentile with them, to show how much
	// they inflate it.
	P99WithAnomalies float64 `json:"p99WithAnomalies"`
}

// HourStats is one hour of a day class (workday or weekend).
type HourStats struct {
	Class     string  `json:"class"`
	Hour      int     `json:"hour"`
	Points    int     `json:"points"`
	CPUP95    float64 `json:"cpuP95"`
	MemoryP95 float64 `json:"memoryP95"`
}

// Leak is a probable memory leak.
type Leak struct {
	Suspected bool `json:"suspected"`
	// GrowthPerDay is the median growth of the pods that show it, in
	// bytes per day; Pods how many of the pods long enough to judge.
	GrowthPerDay float64 `json:"growthPerDay"`
	R2           float64 `json:"r2"`
	Pods         int     `json:"pods"`
	Judged       int     `json:"judged"`
	// Baseline is the 99th percentile of memory in the first day of the
	// pods' lives, what the request is sized from instead.
	Baseline float64 `json:"baseline"`
	// BaselineMax is the highest memory in those first days.
	BaselineMax float64 `json:"baselineMax"`
}

// OOMFacts are the OOM kills seen.
type OOMFacts struct {
	Kills int `json:"kills"`
	// Pods is how many pods had one; Source is "usage" (metrics backend)
	// or "snapshot" (last termination reason now).
	Pods   int    `json:"pods"`
	Source string `json:"source,omitempty"`
	// Point is the memory level at the kills: the higher of the memory
	// limit and the highest working set read near them.
	Point *Amount `json:"point,omitempty"`
}

// Recommendation is one recommended setting.
type Recommendation struct {
	// Resource is cpu or memory; Setting is request or limit.
	Resource string `json:"resource"`
	Setting  string `json:"setting"`
	// Action is set (use Recommended), none (no limit), keep (leave the
	// current value) or insufficient-data.
	Action      string  `json:"action"`
	Current     *Amount `json:"current,omitempty"`
	Recommended *Amount `json:"recommended,omitempty"`
	// Alternative is the other side of a trade-off (the generous CPU
	// limit when none is recommended).
	Alternative *Amount  `json:"alternative,omitempty"`
	Formula     string   `json:"formula"`
	Facts       []string `json:"facts"`
	Confidence  string   `json:"confidence"`
	Reason      string   `json:"reason"`
}

// RecommendedRisk is the share of observed samples that would exceed the
// recommended values.
type RecommendedRisk struct {
	CPUAboveRequest    float64 `json:"cpuAboveRequest"`
	CPUAboveLimit      float64 `json:"cpuAboveLimit"`
	MemoryAboveRequest float64 `json:"memoryAboveRequest"`
	MemoryAboveLimit   float64 `json:"memoryAboveLimit"`
	// OOM and Throttling are low, medium or high.
	OOM        string `json:"oom"`
	Throttling string `json:"throttling"`
}

// Savings are cores and GiB released (positive) or needed (negative).
type Savings struct {
	CPUCores  float64 `json:"cpuCores"`
	MemoryGiB float64 `json:"memoryGiB"`
}

// RiskSummary is the current risk of a workload, for ranking.
type RiskSummary struct {
	Level   string   `json:"level"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons,omitempty"`
}

// AutoscalingAdvice is the HPA advice for a workload.
type AutoscalingAdvice struct {
	// Advice is one of: keep-fixed, add-hpa, tune-hpa, hpa-fits,
	// not-applicable.
	Advice string `json:"advice"`
	// PeakToTrough is the hourly peak of total CPU over its hourly low.
	PeakToTrough float64 `json:"peakToTrough"`
	// TracksLoad is the correlation of replicas with total CPU, when
	// replicas changed.
	TracksLoad        *float64 `json:"tracksLoad,omitempty"`
	TargetUtilization int      `json:"targetUtilization"`
	MinReplicas       int      `json:"minReplicas"`
	MaxReplicas       int      `json:"maxReplicas"`
	// AtMaxShare is the share of steps at the HPA's maxReplicas.
	AtMaxShare *float64 `json:"atMaxShare,omitempty"`
	Formula    string   `json:"formula"`
	Facts      []string `json:"facts"`
	Confidence string   `json:"confidence"`
	Reason     string   `json:"reason"`
}

// RoutineAdvice is the routine the workload's total CPU follows.
type RoutineAdvice struct {
	// Periodic is true when a routine was learned and held on the
	// held-out days, and its hours run at least twice the others.
	Periodic bool `json:"periodic"`
	// Hours lists the routine hours ("workday 09:00").
	Hours []string `json:"hours,omitempty"`
	// PeakCores and OffPeakCores are the total CPU in and out of them.
	PeakCores    float64 `json:"peakCores"`
	OffPeakCores float64 `json:"offPeakCores"`
	// HeldOut summarizes the held-out check.
	HeldOut string `json:"heldOut"`
	// PeakReplicas and OffPeakReplicas are the replicas each needs at the
	// suggested target utilization.
	PeakReplicas    int      `json:"peakReplicas,omitempty"`
	OffPeakReplicas int      `json:"offPeakReplicas,omitempty"`
	Advice          string   `json:"advice"`
	Facts           []string `json:"facts"`
}
