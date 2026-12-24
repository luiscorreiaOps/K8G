// Package rightsize recommends CPU and memory requests, limits and
// autoscaling settings for a workload's containers from their observed
// usage, and says which facts each recommendation rests on, how much data
// backs it and how far to trust it.
//
// It is part of K8G's SRE logic (see internal/sre) and, like the rest of
// it, pure: no I/O, no clock and no cluster access. Callers pass the
// workloads (WorkloadsFromBundle reads them from a snapshot), a
// HistoryReader that reads usage series (internal/usagehistory reads them
// from Prometheus) and the time the window ends. A recommendation is text
// and an optional patch preview; nothing here ever writes to a cluster.
//
// # API
//
//	report, err := rightsize.Run(ctx, src, scope)
//
// Run lists the workloads of scope from src, reads each one's history
// over [scope.Now-scope.Window, scope.Now), and analyses every container:
//
//   - usage percentiles (CPU p50/p90/p95/p99/max in cores, memory working
//     set p50/p95/p99/max in bytes), overall and per hour of a workday
//     and of a weekend day;
//   - coverage: data points, gaps, invalid points dropped; less than
//     MinWindow of data, or a coverage under MinCoverage, gives
//     "insufficient-data" and no recommendation;
//   - spikes far above the usual level of their hour (median plus
//     AnomalyZ robust deviations): excluded from the request percentiles
//     when rare, kept and stated otherwise; limits always see them;
//   - a probable memory leak (steady growth within each pod's life),
//     which is flagged and not sized for;
//   - OOM kills, restarts and the CPU throttling ratio;
//   - recommendations with their formula, facts and confidence (high,
//     medium or low, with the reason), the savings against the current
//     requests and the risk of OOM or throttling under the new values;
//   - for the workload: replicas over time, whether replicas track load,
//     a suggested HPA target and min/max from the hourly peaks, and
//     scheduled scaling when usage follows a routine that holds on
//     held-out days (internal/routine).
//
// Analyze does the same for one workload and its history, for callers
// that already hold both. AI questions read a WorkloadReport through
// internal/sre/ask.FromRightsize; a read-only tool can expose Run as is.
package rightsize
