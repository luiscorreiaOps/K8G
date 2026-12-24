package cli

import (
	"slices"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
)

// rowKeys names the rows of a table in their printed order.
func rowKeys[T any](rows []T, key func(T) string) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = key(r)
	}
	return out
}

func wantOrder(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("%s order %v, want %v", what, got, want)
	}
}

func TestRankOfAndNewestFirst(t *testing.T) {
	if rankOf("b", "a", "b") != 1 || rankOf("z", "a", "b") != 2 {
		t.Fatal("rankOf")
	}
	early, late := time.Unix(10, 0), time.Unix(20, 0)
	if newestFirst(&late, &early) >= 0 || newestFirst(&early, nil) >= 0 || newestFirst(nil, &early) <= 0 || newestFirst(nil, nil) != 0 {
		t.Fatal("newestFirst")
	}
}

// The table order is a copy: what -o json prints keeps the input order.
func TestSortedRowsLeavesInputAlone(t *testing.T) {
	in := []string{"b", "a"}
	if got := sortedRows(in, func(a, b string) int { return len(a) - len(b) + int(a[0]) - int(b[0]) }); !slices.Equal(got, []string{"a", "b"}) || !slices.Equal(in, []string{"b", "a"}) {
		t.Fatalf("sorted %v, input %v", got, in)
	}
}

// 'ranking status' lists the most used label first; 'ranking explain'
// lists an incident's labels newest first.
func TestRankingLabelTablesOrder(t *testing.T) {
	counts := []incidentstore.FeedbackCount{{Source: "operator", Label: "noise", Count: 2}, {Source: "auto", Label: "useful", Count: 2}, {Source: "auto", Label: "noise", Count: 7}}
	wantOrder(t, "label counts", rowKeys(feedbackCountRows(counts), func(c incidentstore.FeedbackCount) string { return c.Source + "/" + c.Label }), []string{"auto/noise", "auto/useful", "operator/noise"})
	now := time.Now()
	labels := []incidentstore.FeedbackRecord{{ID: 1, Label: "first", CreatedAt: now.Add(-time.Hour)}, {ID: 2, Label: "same-a", CreatedAt: now}, {ID: 3, Label: "same-b", CreatedAt: now}}
	wantOrder(t, "labels", rowKeys(labelRows(labels), func(l incidentstore.FeedbackRecord) string { return l.Label }), []string{"same-b", "same-a", "first"})
}
