package incidentreport

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/sre"
)

// A person's case events put the case timeline and the response times in
// the report; the notes are escaped like every other stored text.
func TestReportIncludesTheCaseResponse(t *testing.T) {
	s := fixtureStore(t)
	ctx := context.Background()
	for _, a := range []sre.Action{
		{Command: "ack", Actor: "alice", At: t0.Add(4 * time.Minute)},
		{Command: "resolve", Actor: "alice", Note: "raised the limit *now* <script>", At: t0.Add(3*time.Hour + time.Minute)},
	} {
		if _, err := s.RecordCaseAction(ctx, "checkout", a); err != nil {
			t.Fatal(err)
		}
	}
	in, err := Load(ctx, s, "checkout")
	if err != nil || in.Case == nil {
		t.Fatalf("%v %+v", err, in.Case)
	}
	r := Build(in)
	var titles []string
	for _, sec := range r.Sections {
		titles = append(titles, sec.Title)
	}
	if strings.Join(titles, ",") != "Summary,Timeline,Impact,Root cause,Detection,Resolution,Case response,Action items,Evidence gaps" {
		t.Fatalf("sections %v", titles)
	}
	var md bytes.Buffer
	if err := WriteMarkdown(&md, r); err != nil {
		t.Fatal(err)
	}
	out := md.String()
	for _, want := range []string{
		"Case acknowledged by alice (unverified; recorded by",
		"Case detected, observed by K8G.",
		"Episode 1 (detected), status resolved: time to acknowledge 4m0s, time to resolve 3h1m0s, time to observed recovery 3h0m0s.",
		`Note: raised the limit \*now\* &lt;script&gt;`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	// A case with only K8G's own events adds nothing (see the goldens).
	if in, err := Load(ctx, s, "bare"); err != nil || in.Case != nil {
		t.Fatalf("bare: %v %+v", err, in.Case)
	}
}
