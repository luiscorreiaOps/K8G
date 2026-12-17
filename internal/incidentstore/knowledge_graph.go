package incidentstore

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

const (
	maxKnowledgeGraphNodes = 20000
	maxKnowledgeGraphEdges = 100000
	maxKnowledgeEdgeRefs   = 256
	maxKnowledgeRoots      = 32
	maxKnowledgeDepth      = 3
	// Keep the two ID lists in the edge query below SQLite's historic
	// 999-parameter limit, including fixed scope and limit parameters.
	maxKnowledgeQueryNodes  = 400
	maxKnowledgeQueryEdges  = 2000
	maxStoredGraphNodes     = 100000
	maxStoredGraphEdges     = 500000
	knowledgeGraphRetention = 90 * 24 * time.Hour
)

// The per-snapshot limits prevent one unexpectedly dense cluster graph from
// monopolizing the optional incident database. The database-wide row caps
// and 90-day retention bound historical growth across repeated CLI runs.

// SaveKnowledgeGraph stores a bounded, normalized topology snapshot. It
// persists ResourceRef values and edge provenance only; observations,
// manifests, labels, annotations, logs and credentials are not copied into
// the knowledge graph. Edges retain their observation time so a caller can
// distinguish a repeated relationship from a current one. The operation is
// opt-in through --incidents-db, sharing the existing local SQLite lifecycle
// rather than creating a second persistence service.
func (s *Store) SaveKnowledgeGraph(ctx context.Context, cluster, namespace string, g domain.Graph, observedAt time.Time) error {
	if cluster == "" {
		return errors.New("incidentstore: graph cluster must not be empty")
	}
	if len(g.Nodes) > maxKnowledgeGraphNodes || len(g.Edges) > maxKnowledgeGraphEdges {
		return fmt.Errorf("incidentstore: graph exceeds per-snapshot bounds (%d nodes, %d edges)", maxKnowledgeGraphNodes, maxKnowledgeGraphEdges)
	}
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	} else {
		observedAt = observedAt.UTC()
	}
	ingestedAt := time.Now().UTC()
	if observedAt.After(ingestedAt) {
		observedAt = ingestedAt
	}

	nodes := make(map[string]domain.Node, len(g.Nodes))
	for _, n := range g.Nodes {
		if n.ID == "" || n.ID != n.Resource.Key() || n.Resource.Cluster != cluster {
			return fmt.Errorf("incidentstore: invalid graph node identity %q", n.ID)
		}
		if len(n.Resource.Cluster) > 256 || len(n.Resource.APIVersion) > 256 || len(n.Resource.Kind) > 256 || len(n.Resource.Namespace) > 1024 || len(n.Resource.Name) > 1024 || len(n.Resource.UID) > 1024 {
			return fmt.Errorf("incidentstore: graph node %q exceeds field bounds", n.ID)
		}
		if _, exists := nodes[n.ID]; exists {
			return fmt.Errorf("incidentstore: duplicate graph node %q", n.ID)
		}
		nodes[n.ID] = n
	}
	for _, e := range g.Edges {
		if _, ok := nodes[e.From]; !ok {
			return fmt.Errorf("incidentstore: graph edge references unknown source node %q", e.From)
		}
		if _, ok := nodes[e.To]; !ok {
			return fmt.Errorf("incidentstore: graph edge references unknown target node %q", e.To)
		}
		if e.Relation == "" || len(e.Relation) > 128 || len(e.EvidenceRefs) > maxKnowledgeEdgeRefs {
			return fmt.Errorf("incidentstore: invalid graph edge %q", e.Relation)
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stamp := formatKnowledgeTime(observedAt)
	for _, n := range g.Nodes {
		data, err := json.Marshal(n.Resource)
		if err != nil {
			return err
		}
		observed := 0
		if n.Observed {
			observed = 1
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO knowledge_nodes (cluster, node_id, schema_version, resource_data, observed, first_seen, last_seen, resource_namespace)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cluster, node_id) DO UPDATE SET schema_version=excluded.schema_version, resource_data=excluded.resource_data, observed=MAX(knowledge_nodes.observed, excluded.observed), last_seen=MAX(knowledge_nodes.last_seen, excluded.last_seen), resource_namespace=excluded.resource_namespace`,
			cluster, n.ID, domain.Version, string(data), observed, stamp, stamp, n.Resource.Namespace)
		if err != nil {
			return err
		}
	}
	for _, e := range g.Edges {
		edgeTime := e.ObservedAt.UTC()
		if e.ObservedAt.IsZero() || edgeTime.After(ingestedAt) {
			edgeTime = observedAt
		}
		refs, err := json.Marshal(e.EvidenceRefs)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO knowledge_edges (cluster, namespace, from_id, to_id, relation, schema_version, observed_at, confidence, evidence_refs)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cluster, namespace, from_id, to_id, relation, observed_at) DO UPDATE SET schema_version=excluded.schema_version, confidence=excluded.confidence, evidence_refs=excluded.evidence_refs`,
			cluster, namespace, e.From, e.To, e.Relation, domain.Version, formatKnowledgeTime(edgeTime), e.Confidence, string(refs))
		if err != nil {
			return err
		}
	}
	if err := pruneKnowledgeGraph(ctx, tx, ingestedAt); err != nil {
		return err
	}
	return tx.Commit()
}

func pruneKnowledgeGraph(ctx context.Context, tx *sql.Tx, now time.Time) error {
	// Expired relationships are removed first; orphaned nodes are removed
	// afterward so a retained edge never points at an absent graph node.
	cutoff := formatKnowledgeTime(now.Add(-knowledgeGraphRetention))
	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_edges WHERE observed_at < ?`, cutoff); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_edges WHERE rowid IN (
	SELECT rowid FROM knowledge_edges ORDER BY observed_at ASC LIMIT
	MAX(0, (SELECT COUNT(*) FROM knowledge_edges) - ?)
)`, maxStoredGraphEdges); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_nodes
	WHERE last_seen < ? AND NOT EXISTS (
		SELECT 1 FROM knowledge_edges e WHERE e.cluster=knowledge_nodes.cluster
		AND (e.from_id=knowledge_nodes.node_id OR e.to_id=knowledge_nodes.node_id)
	)`, cutoff); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_nodes WHERE rowid IN (
	SELECT rowid FROM knowledge_nodes ORDER BY last_seen ASC LIMIT
	MAX(0, (SELECT COUNT(*) FROM knowledge_nodes) - ?)
)`, maxStoredGraphNodes); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM knowledge_edges WHERE
	NOT EXISTS (SELECT 1 FROM knowledge_nodes n WHERE n.cluster=knowledge_edges.cluster AND n.node_id=knowledge_edges.from_id)
	OR NOT EXISTS (SELECT 1 FROM knowledge_nodes n WHERE n.cluster=knowledge_edges.cluster AND n.node_id=knowledge_edges.to_id)`); err != nil {
		return err
	}
	return nil
}

// Fixed-width UTC timestamps keep SQLite's text comparisons chronological;
// RFC3339Nano's optional fractional part is not lexicographically sortable.
func formatKnowledgeTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
}

// KnowledgeSubgraph returns the undirected neighborhood of roots in one
// cluster. The caller chooses a namespace, depth and freshness window;
// bounds prevent graph history from turning one investigation into an
// unbounded SQLite traversal or response. Expansion is breadth-first and
// stops as soon as the visited-node or distinct-neighbor-pair cap is hit;
// each hop's SQL also has a row limit. For a namespaced request, only
// same-namespace and cluster-scoped resources may participate, including
// edges saved by a previous all-namespaces collection. Associations remain
// topology evidence, not causal claims.
func (s *Store) KnowledgeSubgraph(ctx context.Context, cluster, namespace string, roots []string, maxDepth int, since time.Time, limit int) (domain.Graph, error) {
	if cluster == "" {
		return domain.Graph{}, errors.New("incidentstore: graph cluster must not be empty")
	}
	if len(roots) == 0 || len(roots) > maxKnowledgeRoots {
		return domain.Graph{}, fmt.Errorf("incidentstore: graph roots must contain 1..%d node IDs", maxKnowledgeRoots)
	}
	if maxDepth < 1 || maxDepth > maxKnowledgeDepth {
		return domain.Graph{}, fmt.Errorf("incidentstore: graph depth must be between 1 and %d", maxKnowledgeDepth)
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > maxKnowledgeQueryNodes {
		return domain.Graph{}, fmt.Errorf("incidentstore: graph node limit must not exceed %d", maxKnowledgeQueryNodes)
	}
	rootSet := make(map[string]bool, len(roots))
	for _, id := range roots {
		if len(id) != 64 {
			return domain.Graph{}, fmt.Errorf("incidentstore: invalid graph root ID %q", id)
		}
		if _, err := hex.DecodeString(id); err != nil {
			return domain.Graph{}, fmt.Errorf("incidentstore: invalid graph root ID %q", id)
		}
		if !rootSet[id] {
			rootSet[id] = true
		}
	}
	uniqueRoots := make([]string, 0, len(rootSet))
	for id := range rootSet {
		uniqueRoots = append(uniqueRoots, id)
	}
	roots = uniqueRoots
	sort.Strings(roots)
	now := time.Now().UTC()
	if since.IsZero() || since.After(now) {
		since = now.Add(-30 * 24 * time.Hour)
	}
	if since.Before(now.Add(-knowledgeGraphRetention)) {
		since = now.Add(-knowledgeGraphRetention)
	}
	cutoff := formatKnowledgeTime(since)

	marks := strings.TrimSuffix(strings.Repeat("?,", len(roots)), ",")
	rootQuery := `SELECT node_id FROM knowledge_nodes WHERE cluster=? AND node_id IN (` + marks + `) AND (?='' OR resource_namespace='' OR resource_namespace=?)`
	rootArgs := []any{cluster}
	for _, id := range roots {
		rootArgs = append(rootArgs, id)
	}
	rootArgs = append(rootArgs, namespace, namespace)
	rootRows, err := s.db.QueryContext(ctx, rootQuery, rootArgs...)
	if err != nil {
		return domain.Graph{}, err
	}
	visited := make(map[string]bool, limit)
	frontier := make([]string, 0, len(roots))
	for rootRows.Next() {
		var id string
		if err := rootRows.Scan(&id); err != nil {
			rootRows.Close()
			return domain.Graph{}, err
		}
		if !visited[id] {
			visited[id] = true
			frontier = append(frontier, id)
		}
	}
	if err := rootRows.Err(); err != nil {
		rootRows.Close()
		return domain.Graph{}, err
	}
	if err := rootRows.Close(); err != nil {
		return domain.Graph{}, err
	}
	if len(visited) > limit {
		return domain.Graph{}, fmt.Errorf("incidentstore: graph neighborhood exceeds node limit %d", limit)
	}
	if len(frontier) == 0 {
		return domain.Graph{Nodes: []domain.Node{}, Edges: []domain.Edge{}}, nil
	}
	sort.Strings(frontier)
	seenPairs := make(map[string]bool)
	for depth := 0; depth < maxDepth && len(frontier) > 0; depth++ {
		frontierMarks := strings.TrimSuffix(strings.Repeat("?,", len(frontier)), ",")
		query := `SELECT DISTINCT e.from_id, e.to_id
FROM knowledge_edges e
JOIN knowledge_nodes nf ON nf.cluster=e.cluster AND nf.node_id=e.from_id
JOIN knowledge_nodes nt ON nt.cluster=e.cluster AND nt.node_id=e.to_id
WHERE e.cluster=? AND (?='' OR e.namespace='' OR e.namespace=?) AND e.observed_at>=?
  AND (?='' OR nf.resource_namespace='' OR nf.resource_namespace=?)
  AND (?='' OR nt.resource_namespace='' OR nt.resource_namespace=?)
  AND (e.from_id IN (` + frontierMarks + `) OR e.to_id IN (` + frontierMarks + `))
ORDER BY e.from_id, e.to_id LIMIT ?`
		args := []any{cluster, namespace, namespace, cutoff, namespace, namespace, namespace, namespace}
		for _, id := range frontier {
			args = append(args, id)
		}
		for _, id := range frontier {
			args = append(args, id)
		}
		args = append(args, maxKnowledgeQueryEdges+1)
		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return domain.Graph{}, err
		}
		nextSet := make(map[string]bool)
		rowCount := 0
		for rows.Next() {
			var from, to string
			if err := rows.Scan(&from, &to); err != nil {
				rows.Close()
				return domain.Graph{}, err
			}
			rowCount++
			if rowCount > maxKnowledgeQueryEdges {
				rows.Close()
				return domain.Graph{}, fmt.Errorf("incidentstore: graph neighborhood exceeds edge limit %d", maxKnowledgeQueryEdges)
			}
			pair := from + "\x00" + to
			seenPairs[pair] = true
			if len(seenPairs) > maxKnowledgeQueryEdges {
				rows.Close()
				return domain.Graph{}, fmt.Errorf("incidentstore: graph neighborhood exceeds edge limit %d", maxKnowledgeQueryEdges)
			}
			candidate := ""
			if visited[from] && !visited[to] {
				candidate = to
			} else if visited[to] && !visited[from] {
				candidate = from
			}
			if candidate != "" && !nextSet[candidate] {
				if len(visited) >= limit {
					rows.Close()
					return domain.Graph{}, fmt.Errorf("incidentstore: graph neighborhood exceeds node limit %d", limit)
				}
				visited[candidate] = true
				nextSet[candidate] = true
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return domain.Graph{}, err
		}
		if err := rows.Close(); err != nil {
			return domain.Graph{}, err
		}
		frontier = frontier[:0]
		for id := range nextSet {
			frontier = append(frontier, id)
		}
		sort.Strings(frontier)
	}
	ids := make([]string, 0, len(visited))
	for id := range visited {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	idMarks := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	nodeQuery := `SELECT node_id, schema_version, resource_data, observed FROM knowledge_nodes WHERE cluster=? AND node_id IN (` + idMarks + `)`
	nodeArgs := []any{cluster}
	for _, id := range ids {
		nodeArgs = append(nodeArgs, id)
	}
	nodeRows, err := s.db.QueryContext(ctx, nodeQuery, nodeArgs...)
	if err != nil {
		return domain.Graph{}, err
	}
	result := domain.Graph{Nodes: make([]domain.Node, 0, len(ids)), Edges: []domain.Edge{}}
	for nodeRows.Next() {
		var id, schemaVersion, data string
		var observed int
		if err := nodeRows.Scan(&id, &schemaVersion, &data, &observed); err != nil {
			nodeRows.Close()
			return domain.Graph{}, err
		}
		if schemaVersion != domain.Version {
			nodeRows.Close()
			return domain.Graph{}, fmt.Errorf("incidentstore: unsupported graph node schema %q", schemaVersion)
		}
		var ref domain.ResourceRef
		if err := json.Unmarshal([]byte(data), &ref); err != nil {
			nodeRows.Close()
			return domain.Graph{}, err
		}
		if ref.Key() != id {
			nodeRows.Close()
			return domain.Graph{}, fmt.Errorf("incidentstore: graph node identity mismatch %q", id)
		}
		result.Nodes = append(result.Nodes, domain.Node{ID: id, Resource: ref, Observed: observed != 0})
	}
	if err := nodeRows.Err(); err != nil {
		nodeRows.Close()
		return domain.Graph{}, err
	}
	if err := nodeRows.Close(); err != nil {
		return domain.Graph{}, err
	}

	edgeQuery := `SELECT from_id, to_id, relation, schema_version, observed_at, confidence, evidence_refs FROM knowledge_edges
WHERE cluster=? AND (?='' OR namespace='' OR namespace=?) AND observed_at>=?
AND from_id IN (` + idMarks + `) AND to_id IN (` + idMarks + `)
ORDER BY observed_at DESC LIMIT ?`
	edgeArgs := []any{cluster, namespace, namespace, cutoff}
	for _, id := range ids {
		edgeArgs = append(edgeArgs, id)
	}
	for _, id := range ids {
		edgeArgs = append(edgeArgs, id)
	}
	edgeArgs = append(edgeArgs, maxKnowledgeQueryEdges+1)
	edgeRows, err := s.db.QueryContext(ctx, edgeQuery, edgeArgs...)
	if err != nil {
		return domain.Graph{}, err
	}
	for edgeRows.Next() {
		var e domain.Edge
		var schemaVersion, observedAt, refs string
		if err := edgeRows.Scan(&e.From, &e.To, &e.Relation, &schemaVersion, &observedAt, &e.Confidence, &refs); err != nil {
			edgeRows.Close()
			return domain.Graph{}, err
		}
		if len(result.Edges) == maxKnowledgeQueryEdges {
			edgeRows.Close()
			return domain.Graph{}, fmt.Errorf("incidentstore: graph neighborhood exceeds edge limit %d", maxKnowledgeQueryEdges)
		}
		if schemaVersion != domain.Version {
			edgeRows.Close()
			return domain.Graph{}, fmt.Errorf("incidentstore: unsupported graph edge schema %q", schemaVersion)
		}
		if e.ObservedAt, err = time.Parse(time.RFC3339Nano, observedAt); err != nil {
			edgeRows.Close()
			return domain.Graph{}, err
		}
		if err := json.Unmarshal([]byte(refs), &e.EvidenceRefs); err != nil {
			edgeRows.Close()
			return domain.Graph{}, err
		}
		result.Edges = append(result.Edges, e)
	}
	if err := edgeRows.Err(); err != nil {
		edgeRows.Close()
		return domain.Graph{}, err
	}
	if err := edgeRows.Close(); err != nil {
		return domain.Graph{}, err
	}
	sort.Slice(result.Nodes, func(i, j int) bool { return result.Nodes[i].ID < result.Nodes[j].ID })
	sort.Slice(result.Edges, func(i, j int) bool {
		a, b := result.Edges[i], result.Edges[j]
		return a.From+a.Relation+a.To < b.From+b.Relation+b.To
	})
	return result, nil
}

// GraphRelatedIncidents finds OTHER persisted incidents in the same
// cluster whose own root resource is a real dependency-graph neighbor of
// one of roots -- within maxDepth hops of a persisted topology edge
// (owns/selects/scales/mounts/attaches_to/binds/routes_to/schedules_on,
// see internal/graph.Build), not merely co-occurring in time. Unlike
// ConcurrentIncidents (same cluster AND namespace, temporal overlap
// only), this deliberately crosses NAMESPACES -- a cross-namespace
// Service->Pod routes_to, or two Pods schedules_on the same Node, are
// exactly the "cross-service/cross-dependency" cases ConcurrentIncidents
// cannot see -- but, same as KnowledgeSubgraph, never crosses CLUSTERS.
// window[0] is reused as KnowledgeSubgraph's own edge-freshness bound
// (since): an edge last observed before the correlation window opened is
// exactly as stale as an incident that ended before it, so no separate
// threshold is invented here. A real edge is still not causal proof --
// it records a declared/observed relationship, never that one side
// caused the other's failure. excludeID and roots themselves are always
// omitted from the result.
func (s *Store) GraphRelatedIncidents(ctx context.Context, cluster string, roots []string, excludeID string, window [2]time.Time, maxDepth int, limit int) ([]Record, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	g, err := s.KnowledgeSubgraph(ctx, cluster, "", roots, maxDepth, window[0], maxKnowledgeQueryNodes)
	if err != nil {
		return nil, err
	}
	rootSet := make(map[string]bool, len(roots))
	for _, id := range roots {
		rootSet[id] = true
	}
	type resourceKey struct{ namespace, kind, name string }
	queried := map[resourceKey]bool{}
	var out []Record
	for _, n := range g.Nodes {
		if rootSet[n.ID] || len(out) >= limit {
			continue
		}
		rk := resourceKey{n.Resource.Namespace, n.Resource.Kind, n.Resource.Name}
		if queried[rk] {
			continue
		}
		queried[rk] = true
		if err := func() error {
			rows, err := s.db.QueryContext(ctx, `SELECT id, cluster, namespace, resource_kind, resource_name, severity, lifecycle, first_seen, last_seen, resolved_at, occurrences, data, snapshot_path FROM incidents WHERE cluster = ? AND namespace = ? AND resource_kind = ? AND resource_name = ? AND id != ? AND first_seen <= ? AND last_seen >= ? ORDER BY first_seen DESC`,
				cluster, n.Resource.Namespace, n.Resource.Kind, n.Resource.Name, excludeID, window[1].UTC().Format(time.RFC3339Nano), window[0].UTC().Format(time.RFC3339Nano))
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				r, err := scanRecord(rows)
				if err != nil {
					return err
				}
				out = append(out, r)
			}
			return rows.Err()
		}(); err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.After(out[j].FirstSeen) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// CorrelateIncidents combines ConcurrentIncidents (temporal overlap, same
// cluster/namespace) with GraphRelatedIncidents (real persisted
// dependency-graph edges, crossing namespaces within the same cluster)
// into one deduplicated, already-domain-shaped list ready for a caller's
// Investigation.ConcurrentIncidents field -- the single implementation
// shared by the CLI, MCP and local API investigate paths, so the three
// never drift from each other on how these two signals are combined. An
// incident found by both is reported once, with GraphRelated set.
func (s *Store) CorrelateIncidents(ctx context.Context, cluster, namespace string, root domain.ResourceRef, excludeID string, window [2]time.Time, limit int) ([]domain.ConcurrentIncident, error) {
	temporal, err := s.ConcurrentIncidents(ctx, cluster, namespace, excludeID, window, limit)
	if err != nil {
		return nil, err
	}
	graphRelated, err := s.GraphRelatedIncidents(ctx, cluster, []string{root.Key()}, excludeID, window, 2, limit)
	if err != nil {
		return nil, err
	}
	out := make([]domain.ConcurrentIncident, 0, len(temporal)+len(graphRelated))
	idx := map[string]int{}
	for _, o := range temporal {
		idx[o.ID] = len(out)
		out = append(out, domain.ConcurrentIncident{IncidentID: o.ID, Resource: o.Incident.Resource, Severity: o.Severity, FirstSeen: o.FirstSeen, LastSeen: o.LastSeen})
	}
	for _, o := range graphRelated {
		if i, ok := idx[o.ID]; ok {
			out[i].GraphRelated = true
			continue
		}
		idx[o.ID] = len(out)
		out = append(out, domain.ConcurrentIncident{IncidentID: o.ID, Resource: o.Incident.Resource, Severity: o.Severity, FirstSeen: o.FirstSeen, LastSeen: o.LastSeen, GraphRelated: true})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.After(out[j].FirstSeen) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
