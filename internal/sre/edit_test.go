package sre

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const editFile = `# Declarations kept by hand.
apiVersion: k8g.sre/v1alpha1
slos:
  # The API answers.
  - name: api
    objective: 99.9
    window: 30d
    sli:
      ratio:
        good: sum(increase(ok[$window]))
        total: sum(increase(all[$window]))
  - name: web
    objective: 99
    window: 7d
    sli:
      ratio: {good: 'sum(increase(web_ok[$window]))', total: 'sum(increase(web_all[$window]))'}
slas:
  # Gold for the customer.
  - name: gold
    party: customer-a
    service: shop
    owner: sre-team
    period: month
    timezone: UTC
    availability:
      - slos: [api]
        target: 99.5
        credits:
          - {below: 99.5, credit: 10}
    maintenance:
      - name: sunday
        weekly: {days: [sun], start: "02:00", duration: 2h}
`

func mustParse(t *testing.T, raw []byte) Declarations {
	t.Helper()
	d, err := ParseDeclarations(raw, "sre.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	return d
}

// changedLines are the lines of b that are not in a, in order.
func changedLines(a, b []byte) []string {
	have := map[string]int{}
	for _, l := range strings.Split(string(a), "\n") {
		have[l]++
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if have[l] > 0 {
			have[l]--
			continue
		}
		out = append(out, l)
	}
	return out
}

func TestApplyEditUpdateTouchesOnlyTheChangedLine(t *testing.T) {
	d := mustParse(t, []byte(editFile))
	s, _ := d.FindSLO("api")
	s.Objective = 99.95
	out, got, res, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != EditUpdated || res.Kind != KindSLO || res.Name != "api" || strings.Join(res.Changed, ",") != "objective" {
		t.Fatalf("result %+v", res)
	}
	if c := changedLines([]byte(editFile), out); len(c) != 1 || strings.TrimSpace(c[0]) != "objective: 99.95" {
		t.Fatalf("changed lines %q\n%s", c, out)
	}
	for _, comment := range []string{"# Declarations kept by hand.", "# The API answers.", "# Gold for the customer."} {
		if !bytes.Contains(out, []byte(comment)) {
			t.Fatalf("comment %q lost:\n%s", comment, out)
		}
	}
	if g, _ := got.FindSLO("api"); g.Objective != 99.95 {
		t.Fatalf("read back %v", g.Objective)
	}
}

func TestApplyEditKeepsFlowStyleOfAChangedMap(t *testing.T) {
	d := mustParse(t, []byte(editFile))
	a, _ := d.FindSLA("gold")
	a.Maintenance[0].Weekly.Start = "03:00"
	out, _, res, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLA: &a})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Changed, ",") != "maintenance" {
		t.Fatalf("changed %v", res.Changed)
	}
	c := changedLines([]byte(editFile), out)
	if len(c) != 1 || !strings.Contains(c[0], `weekly: {days: [sun], start: "03:00", duration: 2h}`) {
		t.Fatalf("changed lines %q\n%s", c, out)
	}
}

func TestApplyEditAddsAfterTheLastOfItsKind(t *testing.T) {
	s := SLO{Name: "worker", Objective: 99.5, Window: "30d", SLI: SLI{Ratio: &RatioSLI{Good: "sum(increase(w_ok[$window]))", Total: "sum(increase(w_all[$window]))"}}}
	out, got, res, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != EditAdded || len(got.SLOs) != 3 || got.SLOs[2].Name != "worker" {
		t.Fatalf("result %+v, slos %v", res, names(got.SLOs, func(s SLO) string { return s.Name }))
	}
	if i, j := bytes.Index(out, []byte("name: worker")), bytes.Index(out, []byte("slas:")); i < 0 || i > j {
		t.Fatalf("worker not before slas:\n%s", out)
	}
	if !bytes.HasPrefix(out, []byte("# Declarations kept by hand.")) {
		t.Fatalf("head comment lost:\n%s", out)
	}
}

func TestApplyEditRenameUpdatesSLAReferences(t *testing.T) {
	d := mustParse(t, []byte(editFile))
	s, _ := d.FindSLO("api")
	s.Name = "api-v2"
	out, got, res, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s, Replaces: "api"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.References, ",") != "gold" || !strings.Contains(strings.Join(res.Changed, ","), "name") {
		t.Fatalf("result %+v", res)
	}
	a, _ := got.FindSLA("gold")
	if a.Availability[0].SLOs[0] != "api-v2" {
		t.Fatalf("reference %v", a.Availability[0].SLOs)
	}
	if _, ok := got.FindSLO("api"); ok {
		t.Fatal("the old name is still declared")
	}
	if !bytes.Contains(out, []byte("# The API answers.")) {
		t.Fatalf("comment lost in a rename:\n%s", out)
	}
}

func TestApplyEditRenameOntoAnExistingNameIsRefused(t *testing.T) {
	d := mustParse(t, []byte(editFile))
	s, _ := d.FindSLO("api")
	s.Name = "web"
	if _, _, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s, Replaces: "api"}); err == nil {
		t.Fatal("a rename onto another SLO's name was accepted")
	}
}

func TestApplyEditRenameOfAMissingDeclarationIsRefused(t *testing.T) {
	s := ratioSLO(99, "7d")
	s.Name = "fresh"
	if _, _, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s, Replaces: "nothing"}); err == nil {
		t.Fatal("a rename of an SLO that is not declared was accepted")
	}
}

func TestApplyEditRemoveOfAUsedSLOIsRefused(t *testing.T) {
	_, _, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{Remove: "api", RemoveKind: KindSLO})
	if err == nil || !strings.Contains(err.Error(), "gold") {
		t.Fatalf("error %v", err)
	}
}

func TestApplyEditRemove(t *testing.T) {
	out, got, res, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{Remove: "web", RemoveKind: KindSLO})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != EditRemoved || len(got.SLOs) != 1 || bytes.Contains(out, []byte("web_ok")) {
		t.Fatalf("result %+v\n%s", res, out)
	}
	out, got, _, err = ApplyEdit(out, "sre.yaml", Edit{Remove: "gold", RemoveKind: KindSLA})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.SLAs) != 0 || bytes.Contains(out, []byte("slas:")) {
		t.Fatalf("an empty slas list stayed:\n%s", out)
	}
	if _, _, _, err := ApplyEdit(out, "sre.yaml", Edit{Remove: "gold", RemoveKind: KindSLA}); err == nil {
		t.Fatal("removing a missing SLA was accepted")
	}
	if _, _, _, err := ApplyEdit(out, "sre.yaml", Edit{Remove: "api", RemoveKind: "dashboard"}); err == nil {
		t.Fatal("an unknown kind was accepted")
	}
}

func TestApplyEditUnchangedReturnsTheFileAsIs(t *testing.T) {
	d := mustParse(t, []byte(editFile))
	s, _ := d.FindSLO("web")
	out, _, res, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s})
	if err != nil || res.Action != EditUnchanged || !bytes.Equal(out, []byte(editFile)) {
		t.Fatalf("action %s, err %v", res.Action, err)
	}
}

func TestApplyEditInvalidResultIsRefused(t *testing.T) {
	d := mustParse(t, []byte(editFile))
	for name, mutate := range map[string]func(s *SLO){
		"objective above 100": func(s *SLO) { s.Objective = 100.5 },
		"empty window":        func(s *SLO) { s.Window = "" },
		"no sli":              func(s *SLO) { s.SLI = SLI{} },
		"two slis":            func(s *SLO) { s.SLI.Latency = &LatencySLI{Query: "x", Threshold: "1s"} },
		"bad name":            func(s *SLO) { s.Name = "Not A Name" },
		"bad subject":         func(s *SLO) { s.Subject = &Subject{Namespace: "Bad_NS", Resource: "Deployment/x"} },
	} {
		s, _ := d.FindSLO("web")
		s = cloneSLO(t, s)
		mutate(&s)
		if _, _, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// cloneSLO copies s through JSON so a test changes no shared slice.
func cloneSLO(t *testing.T, s SLO) SLO {
	t.Helper()
	var out SLO
	if err := jsonRoundTrip(s, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestApplyEditStricterSLATargetIsRefused(t *testing.T) {
	d := mustParse(t, []byte(editFile))
	a, _ := d.FindSLA("gold")
	a.Availability[0].Target = 99.95
	if err := editThenResolve([]byte(editFile), Edit{SLA: &a}); err == nil {
		t.Fatal("an SLA target stricter than its SLO was accepted")
	}
	a.Availability[0].AllowStricterThanSLO = true
	if err := editThenResolve([]byte(editFile), Edit{SLA: &a}); err != nil {
		t.Fatalf("allowed stricter target refused: %v", err)
	}
}

func TestApplyEditSLAOverAnUndeclaredSLOIsRefused(t *testing.T) {
	a := SLA{Name: "silver", Party: "customer-b", Service: "shop", Owner: "sre-team", Period: PeriodMonth, Timezone: "UTC", Availability: []AvailabilityCommitment{{SLOs: []string{"ghost"}, Target: 99}}}
	if err := editThenResolve([]byte(editFile), Edit{SLA: &a}); err == nil {
		t.Fatal("an SLA over an undeclared SLO was accepted")
	}
}

// editThenResolve is what every writer does: ApplyEdit, then Resolve,
// which checks an SLA's references to SLOs.
func editThenResolve(raw []byte, e Edit) error {
	_, d, _, err := ApplyEdit(raw, "sre.yaml", e)
	if err != nil {
		return err
	}
	_, err = Resolve(nil, "", &d, "sre.yaml")
	return err
}

func TestApplyEditNewFile(t *testing.T) {
	s := ratioSLO(99.5, "30d")
	out, got, res, err := ApplyEdit(nil, "sre.yaml", Edit{SLO: &s})
	if err != nil {
		t.Fatal(err)
	}
	if res.Action != EditAdded || got.APIVersion != DeclarationsVersion || !bytes.HasPrefix(out, []byte("apiVersion: ")) {
		t.Fatalf("result %+v\n%s", res, out)
	}
	mustParse(t, out)
}

func TestApplyEditJSONFileStaysJSON(t *testing.T) {
	raw := []byte(`{"apiVersion":"k8g.sre/v1alpha1","slos":[{"name":"api","objective":99,"window":"7d","sli":{"ratio":{"good":"sum(increase(ok[$window]))","total":"sum(increase(all[$window]))"}}}]}`)
	d := mustParse(t, raw)
	s, _ := d.FindSLO("api")
	s.Window = "28d"
	out, _, _, err := ApplyEdit(raw, "sre.json", Edit{SLO: &s})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(bytes.TrimSpace(out), []byte("{")) || !bytes.Contains(out, []byte(`"window": "28d"`)) {
		t.Fatalf("json file:\n%s", out)
	}
}

func TestApplyEditInvalidFileIsNotChanged(t *testing.T) {
	s := ratioSLO(99, "7d")
	for _, raw := range []string{"slos: [", "apiVersion: k8g.sre/v1alpha1\nslos:\n  - name: x\n    unknownField: 1\n", "apiVersion: k8g.io/v9\n"} {
		if _, _, _, err := ApplyEdit([]byte(raw), "sre.yaml", Edit{SLO: &s}); err == nil {
			t.Errorf("an edit of the invalid file %q was accepted", raw)
		}
	}
}

func TestApplyEditBounds(t *testing.T) {
	var raw []byte
	var err error
	for i := 0; i < MaxSLOs; i++ {
		s := ratioSLO(99, "7d")
		s.Name = "slo-" + strings.Repeat("a", 1+i%5) + "-" + itoa(i)
		if raw, _, _, err = ApplyEdit(raw, "sre.yaml", Edit{SLO: &s}); err != nil {
			t.Fatalf("slo %d: %v", i, err)
		}
	}
	s := ratioSLO(99, "7d")
	s.Name = "one-too-many"
	if _, _, _, err := ApplyEdit(raw, "sre.yaml", Edit{SLO: &s}); err == nil {
		t.Fatalf("SLO %d was accepted", MaxSLOs+1)
	}
}

func jsonRoundTrip(in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

func TestApplyEditHostileValuesStayData(t *testing.T) {
	s := ratioSLO(99, "7d")
	s.Name = "hostile"
	s.Description = "line one\nslas: []\n# injected: true"
	_, _, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s})
	if err == nil {
		t.Fatal("a description with line breaks was accepted")
	}
	s.Description = `quoted "value": {not: a map} [nor, a list] &anchor *alias !tag`
	out, got, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &s})
	if err != nil {
		t.Fatal(err)
	}
	g, _ := got.FindSLO("hostile")
	if g.Description != s.Description || len(got.SLAs) != 1 {
		t.Fatalf("description read back as %q:\n%s", g.Description, out)
	}
}

func TestChangedFieldsAreBounded(t *testing.T) {
	_, fields := changed(map[string]any{}, func() map[string]any {
		m := map[string]any{}
		for i := 0; i < 50; i++ {
			m["f"+itoa(i)] = i
		}
		return m
	}())
	if len(fields) != MaxChangedFields+1 || fields[MaxChangedFields] != "and 30 more" {
		t.Fatalf("%d changed fields, last %q", len(fields), fields[len(fields)-1])
	}
}

func TestDeclarationYAMLKeepsFieldOrder(t *testing.T) {
	s := ratioSLO(99.5, "30d")
	s.Description = "the API answers"
	raw, err := DeclarationYAML(s)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !(strings.Index(text, "name:") < strings.Index(text, "description:") && strings.Index(text, "description:") < strings.Index(text, "objective:") && strings.Index(text, "objective:") < strings.Index(text, "sli:")) {
		t.Fatalf("order:\n%s", text)
	}
}

func TestApplyEditRefusesAStaleBase(t *testing.T) {
	d := mustParse(t, []byte(editFile))
	read, _ := d.FindSLO("api")
	was := Fingerprint(read)
	mine := cloneSLO(t, read)
	mine.Objective = 99.95
	if _, _, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &mine, Was: was}); err != nil {
		t.Fatalf("an edit of the declaration as read was refused: %v", err)
	}
	// Someone changed the window meanwhile: my objective must not undo it.
	theirs := strings.Replace(editFile, "    window: 30d", "    window: 7d", 1)
	_, _, _, err := ApplyEdit([]byte(theirs), "sre.yaml", Edit{SLO: &mine, Was: was})
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("a stale edit was accepted: %v", err)
	}
	// Added meanwhile, under the same name.
	fresh := ratioSLO(99, "7d")
	fresh.Name = "api"
	if _, _, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{SLO: &fresh, Was: Fingerprint(nil)}); err == nil || !strings.Contains(err.Error(), "was added") {
		t.Fatalf("an add over a declaration added meanwhile: %v", err)
	}
	// Removed meanwhile.
	if _, _, _, err := ApplyEdit([]byte(editFile), "sre.yaml", Edit{Remove: "web", RemoveKind: KindSLO, Was: Fingerprint(SLO{Name: "web"})}); err == nil {
		t.Fatal("a remove of a changed declaration was accepted")
	}
	// A rename checks the declaration it renames.
	mine.Name = "api-v2"
	if _, _, _, err := ApplyEdit([]byte(theirs), "sre.yaml", Edit{SLO: &mine, Replaces: "api", Was: was}); err == nil {
		t.Fatal("a stale rename was accepted")
	}
}
