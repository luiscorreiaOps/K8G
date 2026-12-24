package cli

import (
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// 'outbox list' prints sent rows first, as doctor lists working checks,
// then dead and pending ones; within a status the most recently updated
// first.
func TestOutboxRowsOrder(t *testing.T) {
	now := time.Now()
	rows := []incidentstore.OutboxRecord{
		{ID: "sent", Status: incidentstore.OutboxSent, UpdatedAt: now},
		{ID: "pending", Status: incidentstore.OutboxPending, UpdatedAt: now},
		{ID: "dead-old", Status: incidentstore.OutboxDead, UpdatedAt: now.Add(-time.Hour)},
		{ID: "dead-new", Status: incidentstore.OutboxDead, UpdatedAt: now},
	}
	wantOrder(t, "outbox", rowKeys(outboxRows(rows), func(r incidentstore.OutboxRecord) string { return r.ID }), []string{"sent", "dead-new", "dead-old", "pending"})
}
