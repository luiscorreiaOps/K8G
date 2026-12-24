// Package correlate selects a set of resources from one snapshot, sums it
// up, compares it with the rest of its workload or namespace, and relates
// it to one other resource. It answers questions such as "these 50 of the
// app's 500 Pods: what do they have in common, how do they differ from
// the other 450, and what ties them to this Node, Service, ConfigMap,
// PVC or database Deployment?".
//
// The API is four functions over a collected bundle and the report built
// from it (analyzers.Analyze, or console.Analyze):
//
//   - Select turns a Query (namespace, kinds, label selector, owner,
//     node, name words, status, explicit refs, limit) into a Selection;
//   - Summarize describes a Selection: statuses, phases, restarts, nodes,
//     zones, findings, Events, ages, versions and images, concentrations
//     and outliers;
//   - Compare sets a Selection against the rest of the same owners (or of
//     the same namespaces when the members have no owner);
//   - Correlate relates a Selection to one other resource: structural
//     relations (same node, Service selector, mounted ConfigMap, Secret or
//     PVC, ownership, NetworkPolicy reachability, shared image or
//     version) and timing (the other resource's changes and Events before
//     or around the members' failures). It reports relations and timing,
//     never a cause; when nothing relates, it says what was checked and
//     what the evidence cannot show.
//
// Everything is read from the snapshot: no I/O, no clock, no cluster
// access, nothing executed. Cluster text in every result is sanitized
// (evidence.Safe) and Secrets appear by name only: the snapshot holds no
// Secret data. Labels are collected hashed, so a label selector is matched
// by hashing its keys and values; set-based "in", "notin", "exists" and
// "!" work, numeric "gt" and "lt" cannot and are refused.
//
// Bounds: a Selection keeps at most Query.Limit members (DefaultLimit,
// at most MaxLimit), explicit refs are capped at MaxRefs, every sample at
// MaxSample, and timing looks back DefaultWindow (changes.DefaultWindow)
// unless CorrelateWithin is given another window. A 10,000-Pod snapshot
// is selected, summarized and correlated in well under a second.
//
// internal/console calls this API for its multi-select; internal/cli
// renders it as 'k8g select' and 'k8g correlate'; internal/sre/ask builds
// the "selection/correlation" question from a Correlation only.
package correlate
