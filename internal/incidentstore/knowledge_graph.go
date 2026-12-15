package incidentstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

const (
	maxKnowledgeGraphNodes  = 20000
	maxKnowledgeGraphEdges  = 100000
	maxKnowledgeEdgeRefs    = 256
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
		_, err = tx.ExecContext(ctx, `INSERT INTO knowledge_nodes (cluster, node_id, schema_version, resource_data, observed, first_seen, last_seen)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(cluster, node_id) DO UPDATE SET schema_version=excluded.schema_version, resource_data=excluded.resource_data, observed=MAX(knowledge_nodes.observed, excluded.observed), last_seen=MAX(knowledge_nodes.last_seen, excluded.last_seen)`,
			cluster, n.ID, domain.Version, string(data), observed, stamp, stamp)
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
