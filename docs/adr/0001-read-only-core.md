# ADR 0001: Ship the read-only vertical slice first

Accepted 2026-12-07. The repository remote is github.com/luiscorreiaOps/K8G;
the module preserves its case. Use Go 1.26 (installed supported toolchain),
client-go/api/apimachinery v0.37.3, Cobra v1.10.2, and sigs.k8s.io/yaml v1.6.0.
Versions were checked against upstream Go downloads, client-go documentation,
and the Go module proxy on the implementation date.

Separate collection, minimized evidence, graph, analysis, and CLI. No mutation,
model, telemetry, shell probe, Secret, or notification path exists in this slice.
Discovery and lists use client-go with deadlines, pages and total object budgets.
A transport additionally rejects methods other than GET. Exec authentication
requires explicit opt-in; insecure TLS and legacy auth plugins are rejected.

Cluster identity is a hash of API server endpoint and CA trust configuration,
not a verified immutable cluster UID; report that limitation. Namespace scope is
explicit (default: default). Node references are declared and unobserved; do not
list cluster-wide Nodes implicitly. Resource absence is only meaningful with
complete scoped collection. Store only normalized status fields and references,
never full manifests, environment, commands, log text or raw Event messages.

Offline evidence uses SHA-256 integrity checks, bounded input, strict JSON and
0600 exclusive-create exports. Integrity is not authenticity. Later phases remain
tracked separately; no placeholder commands advertise unsupported features.

Apache-2.0 remains proposed, pending the maintainer's license selection.
