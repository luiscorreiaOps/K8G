package cli

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/incidentreport"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/spf13/cobra"
)

// incidentsReportCommand drafts a postmortem for one persisted incident
// from stored records only (internal/incidentreport); no model is used.
func incidentsReportCommand(out io.Writer, output *string) *cobra.Command {
	var dbPath, id string
	cmd := &cobra.Command{Use: "report", Short: "Draft a postmortem for one recorded incident", Long: `Drafts a postmortem for one incident recorded with --db, as Markdown
(or JSON with -o json): summary, timeline, impact, likely cause,
detection, resolution, action items and evidence gaps. Each statement
restates a stored record: the incident, its investigations, operator
labels and remediation records.

It uses only the stored records: no model and no cluster access. Review
and complete the draft before you share it. Find the incident ID with
'k8g incidents list'.`,
		Example: `# Draft a Markdown postmortem
k8g incidents report --db k8g.db --id <incident-id>
# Save it to a file
k8g incidents report --db k8g.db --id <incident-id> > postmortem.md
# As JSON, for another tool
k8g incidents report --db k8g.db --id <incident-id> -o json`, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			format := *output
			if format == "table" {
				format = "markdown"
			}
			if format != "markdown" && format != "json" {
				return fail(2, "incidents report output must be markdown or json")
			}
			if dbPath == "" || id == "" {
				return fail(2, "incidents report requires --db and --id")
			}
			store, err := incidentstore.Open(dbPath)
			if err != nil {
				return fail(1, "cannot open incidents database: "+storageError(err))
			}
			defer store.Close()
			in, err := incidentreport.Load(cmd.Context(), store, id)
			if errors.Is(err, sql.ErrNoRows) {
				return fail(3, "incident not found")
			}
			if err != nil {
				return fail(1, err.Error())
			}
			report := incidentreport.Build(in)
			if format == "json" {
				enc := json.NewEncoder(evidence.JSONWriter(out))
				enc.SetIndent("", "  ")
				return enc.Encode(report)
			}
			return incidentreport.WriteMarkdown(out, report)
		}}
	cmd.Flags().StringVar(&dbPath, "db", "", "SQLite file written by 'incidents --db' or 'watch --db' (required)")
	cmd.Flags().StringVar(&id, "id", "", "Incident ID, from 'incidents list' (required)")
	return cmd
}

// maxTimeBoundAge bounds a --since/--until duration, and maxTimeBoundBytes
// the flag value.
const (
	maxTimeBoundAge   = 3660 * 24 * time.Hour
	maxTimeBoundBytes = 64
)

// parseTimeBound reads an RFC 3339 time or a duration before now (Go
// syntax such as "36h", or whole days such as "7d"). Empty is the zero
// time.
func parseTimeBound(flag, value string, now time.Time) (time.Time, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return time.Time{}, nil
	}
	if len(value) > maxTimeBoundBytes {
		return time.Time{}, fmt.Errorf("--%s is longer than %d bytes", flag, maxTimeBoundBytes)
	}
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t.UTC(), nil
	}
	var d time.Duration
	if days, ok := strings.CutSuffix(value, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil {
			return time.Time{}, fmt.Errorf("--%s must be an RFC 3339 time or a duration such as 36h or 7d", flag)
		}
		if n < 0 || n > int(maxTimeBoundAge/(24*time.Hour)) {
			return time.Time{}, fmt.Errorf("--%s must be between 0 and %d days", flag, int(maxTimeBoundAge/(24*time.Hour)))
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(value); err != nil {
			return time.Time{}, fmt.Errorf("--%s must be an RFC 3339 time or a duration such as 36h or 7d", flag)
		}
	}
	if d < 0 || d > maxTimeBoundAge {
		return time.Time{}, fmt.Errorf("--%s duration must be between 0 and %d days", flag, int(maxTimeBoundAge/(24*time.Hour)))
	}
	return now.Add(-d).UTC(), nil
}

// timeWindow parses --since and --until and checks their order.
func timeWindow(since, until string, now time.Time) (time.Time, time.Time, error) {
	s, err := parseTimeBound("since", since, now)
	if err != nil {
		return s, s, err
	}
	u, err := parseTimeBound("until", until, now)
	if err != nil {
		return s, u, err
	}
	if !s.IsZero() && !u.IsZero() && u.Before(s) {
		return s, u, errors.New("--until is before --since")
	}
	return s, u, nil
}
