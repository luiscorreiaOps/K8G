package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// TestInvestigatePersistsHistoryAndInvestigationsCommandReadsItBack covers
// the full round trip item 121 closes: 'investigate --db' appends this
// run's own hypotheses to investigation_history keyed by incident ID, and
// 'investigations history --db --incident-id' reads that back.
func TestInvestigatePersistsHistoryAndInvestigationsCommandReadsItBack(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "incidents.db")
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"investigate", "deployment/checkout", "--file", "../../testdata/replay.json", "--db", dbPath, "-o", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("investigate failed: code=%d stderr=%s", code, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = Execute(context.Background(), []string{"incidents", "--file", "../../testdata/replay.json", "-o", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("incidents failed: code=%d stderr=%s", code, errOut.String())
	}
	var report struct {
		Incidents []domain.Incident `json:"incidents"`
	}
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatalf("cannot parse incidents output: %v: %s", err, out.String())
	}
	var incidentID string
	for _, inc := range report.Incidents {
		if inc.Resource.Kind == "Deployment" && inc.Resource.Name == "checkout" {
			incidentID = inc.ID
		}
	}
	if incidentID == "" {
		t.Fatalf("expected an incident grouped under deployment/checkout, got: %s", out.String())
	}

	out.Reset()
	errOut.Reset()
	code = Execute(context.Background(), []string{"investigations", "history", "--db", dbPath, "--incident-id", incidentID, "-o", "json"}, &out, &errOut)
	if code != 0 {
		t.Fatalf("investigations history failed: code=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), `"IncidentID": "`+incidentID+`"`) {
		t.Fatalf("expected persisted history for incident %q, got: %s", incidentID, out.String())
	}
}

// TestInvestigationsHistoryRequiresDBAndIncidentID guards the flag
// validation on the new 'investigations history' subcommand.
func TestInvestigationsHistoryRequiresDBAndIncidentID(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Execute(context.Background(), []string{"investigations", "history"}, &out, &errOut)
	if code != 2 {
		t.Fatalf("expected missing --db/--incident-id to fail with code 2, got %d (stderr=%s)", code, errOut.String())
	}
}
