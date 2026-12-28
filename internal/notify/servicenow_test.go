package notify

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

type snowRecord struct {
	fields    map[string]string
	workNotes []string
}

// fakeServiceNow serves the incident table: list with an encoded query,
// create and patch by sys_id.
type fakeServiceNow struct {
	mu      sync.Mutex
	records map[string]*snowRecord
	auth    []string
	// legacy404 answers an empty list with 404 "No Record found".
	legacy404 bool
	// ignoreQuery returns every record, as the Table API does when it drops
	// a query term it cannot apply.
	ignoreQuery bool
	// keepState accepts a resolve with 200 but leaves the state unchanged,
	// as a business rule can.
	keepState bool
	// failWith answers every request with this status and an error body
	// that echoes the Authorization header.
	failWith int
	// policyError rejects every PATCH with 403 and this message.
	policyError string
}

func (f *fakeServiceNow) write(w http.ResponseWriter, status int, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"result": result})
}

func (f *fakeServiceNow) fail(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"message": message, "detail": "x"}, "status": "failure"})
}

func (f *fakeServiceNow) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	if f.failWith != 0 {
		f.fail(w, f.failWith, "User Not Authenticated: "+r.Header.Get("Authorization"))
		return
	}
	if r.Header.Get("Accept") != "application/json" {
		f.fail(w, http.StatusNotAcceptable, "Accept")
		return
	}
	switch {
	case r.URL.Path == "/api/now/table/incident" && r.Method == http.MethodGet:
		query := r.URL.Query().Get("sysparm_query")
		var out []map[string]string
		for _, rec := range f.records {
			if !f.ignoreQuery {
				correlation, rest, _ := strings.Cut(strings.TrimPrefix(query, "correlation_id="), "^")
				if rest != "stateNOT IN6,7,8" || rec.fields["correlation_id"] != correlation {
					continue
				}
				if s := rec.fields["state"]; s == "6" || s == "7" || s == "8" {
					continue
				}
			}
			out = append(out, map[string]string{"sys_id": rec.fields["sys_id"], "number": rec.fields["number"], "correlation_id": rec.fields["correlation_id"]})
		}
		if len(out) == 0 && f.legacy404 {
			f.fail(w, http.StatusNotFound, "No Record found")
			return
		}
		if out == nil {
			out = []map[string]string{}
		}
		f.write(w, http.StatusOK, out)
	case r.URL.Path == "/api/now/table/incident" && r.Method == http.MethodPost:
		fields := map[string]string{}
		if err := json.NewDecoder(r.Body).Decode(&fields); err != nil || r.Header.Get("Content-Type") != "application/json" {
			f.fail(w, http.StatusBadRequest, "bad body")
			return
		}
		n := len(f.records) + 1
		fields["sys_id"] = fmt.Sprintf("sys%d", n)
		fields["number"] = fmt.Sprintf("INC%07d", n)
		fields["state"] = "1"
		f.records[fields["sys_id"]] = &snowRecord{fields: fields}
		f.write(w, http.StatusCreated, map[string]string{"sys_id": fields["sys_id"], "number": fields["number"]})
	case strings.HasPrefix(r.URL.Path, "/api/now/table/incident/") && r.Method == http.MethodPatch:
		rec := f.records[strings.TrimPrefix(r.URL.Path, "/api/now/table/incident/")]
		if rec == nil {
			f.fail(w, http.StatusNotFound, "No Record found")
			return
		}
		if f.policyError != "" {
			f.fail(w, http.StatusForbidden, f.policyError)
			return
		}
		var patch map[string]string
		_ = json.NewDecoder(r.Body).Decode(&patch)
		if patch["state"] == "6" && (patch["close_code"] == "" || patch["close_notes"] == "") {
			f.fail(w, http.StatusForbidden, "Data Policy Exception: the following fields are mandatory: Resolution code, Resolution notes")
			return
		}
		for k, v := range patch {
			switch {
			case k == "work_notes":
				rec.workNotes = append(rec.workNotes, v)
			case k == "state" && f.keepState:
			default:
				rec.fields[k] = v
			}
		}
		f.write(w, http.StatusOK, map[string]string{"sys_id": rec.fields["sys_id"], "state": rec.fields["state"]})
	default:
		f.fail(w, http.StatusNotFound, "Invalid URL")
	}
}

func newFakeServiceNow() (*fakeServiceNow, *httptest.Server) {
	fake := &fakeServiceNow{records: map[string]*snowRecord{}}
	return fake, httptest.NewServer(fake)
}

func (f *fakeServiceNow) only(t *testing.T) *snowRecord {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.records) != 1 {
		t.Fatalf("want one incident, got %d", len(f.records))
	}
	for _, rec := range f.records {
		return rec
	}
	return nil
}

var snowIncident = domain.Incident{ID: "0123456789abcdef0123", Severity: "critical", Status: "complete", FindingRefs: []string{"f1", "f2"}, Rules: []string{"crashloop", "probe-failed"},
	Resource: domain.ResourceRef{Kind: "Deployment", Namespace: "shop", Name: "checkout"}}

func TestServiceNowCreatesOneIncidentAndNotesChanges(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		fake, srv := newFakeServiceNow()
		fake.legacy404 = legacy
		s := &ServiceNow{InstanceURL: srv.URL + "/", Credentials: "k8g.integration:s3cret", AssignmentGroup: "grp-sys-id", Caller: "caller-sys-id", Category: "software"}
		ctx := context.Background()
		for i := 0; i < 3; i++ {
			if err := s.SendIncident(ctx, snowIncident); err != nil {
				t.Fatalf("legacy=%v delivery %d: %v", legacy, i, err)
			}
		}
		rec := fake.only(t)
		f := rec.fields
		if f["correlation_id"] != "k8g-incident-0123456789abcdef0123" || f["urgency"] != "1" || f["impact"] != "1" ||
			f["short_description"] != "[k8g] critical incident on Deployment shop/checkout" || f["description"] != incidentDescription(snowIncident) ||
			f["assignment_group"] != "grp-sys-id" || f["caller_id"] != "caller-sys-id" || f["category"] != "software" {
			t.Fatalf("legacy=%v: record %v", legacy, f)
		}
		if !strings.Contains(f["description"], "Findings: 2") || !strings.Contains(f["description"], "Rules: crashloop, probe-failed") {
			t.Fatalf("description %q", f["description"])
		}
		if len(rec.workNotes) != 0 {
			t.Fatalf("unchanged incident must not add work notes: %v", rec.workNotes)
		}
		changed := snowIncident
		changed.FindingRefs = append([]string{"f3"}, snowIncident.FindingRefs...)
		for i := 0; i < 2; i++ {
			if err := s.SendIncident(ctx, changed); err != nil {
				t.Fatal(err)
			}
		}
		if len(fake.records) != 1 || len(rec.workNotes) != 1 || !strings.Contains(rec.workNotes[0], "Findings: 3") {
			t.Fatalf("a changed incident needs exactly one work note: records=%d notes=%v", len(fake.records), rec.workNotes)
		}
		// A new process does not know what was written and notes once.
		restarted := &ServiceNow{InstanceURL: srv.URL, Credentials: "k8g.integration:s3cret"}
		if err := restarted.SendIncident(ctx, changed); err != nil {
			t.Fatal(err)
		}
		if len(fake.records) != 1 || len(rec.workNotes) != 2 || !strings.HasPrefix(rec.workNotes[1], "K8G: incident still active.") {
			t.Fatalf("restart: records=%d notes=%v", len(fake.records), rec.workNotes)
		}
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("k8g.integration:s3cret"))
		if fake.auth[0] != want {
			t.Fatalf("auth %q", fake.auth[0])
		}
		if err := s.SendTest(ctx); err != nil {
			t.Fatal(err)
		}
		srv.Close()
	}
}

func TestServiceNowSeverityLevels(t *testing.T) {
	for severity, want := range map[string]string{"critical": "1", "warning": "2", "error": "2", "info": "3", "": "3"} {
		if got := serviceNowLevel(severity); got != want {
			t.Fatalf("%q: got %s want %s", severity, got, want)
		}
	}
}

func TestServiceNowResolve(t *testing.T) {
	ctx := context.Background()
	for _, closeCode := range []string{"", "Resolved by caller"} {
		fake, srv := newFakeServiceNow()
		s := &ServiceNow{InstanceURL: srv.URL, Credentials: "oauth-access-token", CloseCode: closeCode}
		if err := s.ResolveIncident(ctx, snowIncident); err != nil || len(fake.records) != 0 {
			t.Fatalf("no open incident must be a no-op: err=%v records=%d", err, len(fake.records))
		}
		if err := s.SendIncident(ctx, snowIncident); err != nil {
			t.Fatal(err)
		}
		if err := s.ResolveIncident(ctx, snowIncident); err != nil {
			t.Fatalf("close code %q: %v", closeCode, err)
		}
		rec := fake.only(t)
		if len(rec.workNotes) != 1 || !strings.Contains(rec.workNotes[0], "cleared") {
			t.Fatalf("close code %q: notes %v", closeCode, rec.workNotes)
		}
		if closeCode == "" && rec.fields["state"] != "1" {
			t.Fatalf("without a close code the incident must stay open: %v", rec.fields)
		}
		if closeCode != "" {
			if rec.fields["state"] != "6" || rec.fields["close_code"] != closeCode || !strings.Contains(rec.fields["close_notes"], snowIncident.ID) {
				t.Fatalf("resolution fields %v", rec.fields)
			}
			// A resolved incident is not reused: a recurrence opens a new one.
			if err := s.SendIncident(ctx, snowIncident); err != nil || len(fake.records) != 2 {
				t.Fatalf("recurrence after resolve: err=%v records=%d", err, len(fake.records))
			}
		}
		srv.Close()
	}
	fake, srv := newFakeServiceNow()
	defer srv.Close()
	s := &ServiceNow{InstanceURL: srv.URL, Credentials: "tok", CloseCode: "Solution provided", CloseNotes: "auto-cleared"}
	if err := s.SendIncident(ctx, snowIncident); err != nil {
		t.Fatal(err)
	}
	fake.keepState = true
	if err := s.ResolveIncident(ctx, snowIncident); err == nil || !strings.Contains(err.Error(), `kept incident INC0000001 in state "1"`) {
		t.Fatalf("a resolve the instance ignored must fail: %v", err)
	}
	fake.keepState = false
	if err := s.ResolveIncident(ctx, snowIncident); err != nil || fake.only(t).fields["close_notes"] != "auto-cleared" {
		t.Fatalf("err=%v fields=%v", err, fake.only(t).fields)
	}
}

func TestServiceNowSurfacesDataPolicyErrors(t *testing.T) {
	fake, srv := newFakeServiceNow()
	defer srv.Close()
	s := &ServiceNow{InstanceURL: srv.URL, Credentials: "tok", CloseCode: "Resolved by caller"}
	if err := s.SendIncident(context.Background(), snowIncident); err != nil {
		t.Fatal(err)
	}
	fake.policyError = "Data Policy Exception:\n Resolution code invalid"
	err := s.ResolveIncident(context.Background(), snowIncident)
	if err == nil || !strings.Contains(err.Error(), "status 403: Data Policy Exception:  Resolution code invalid") {
		t.Fatalf("want the instance's reason without control characters, got %v", err)
	}
}

func TestServiceNowAuthModesAndValidation(t *testing.T) {
	fake, srv := newFakeServiceNow()
	defer srv.Close()
	ctx := context.Background()
	if err := (&ServiceNow{InstanceURL: srv.URL, Credentials: " bearer-token\n"}).SendTest(ctx); err != nil || fake.auth[0] != "Bearer bearer-token" {
		t.Fatalf("err=%v auth=%v", err, fake.auth)
	}
	if err := (&ServiceNow{InstanceURL: srv.URL, Credentials: "svc:pa:ss"}).SendTest(ctx); err != nil {
		t.Fatal(err)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("svc:pa:ss")); fake.auth[1] != want {
		t.Fatalf("a password may contain ':': %q", fake.auth[1])
	}
	for _, bad := range []*ServiceNow{
		{InstanceURL: "ftp://x", Credentials: "t"},
		{InstanceURL: "http://acme.service-now.com", Credentials: "t"},
		{InstanceURL: "https://u:p@acme.service-now.com", Credentials: "t"},
		{InstanceURL: "https://acme.service-now.com?x=1", Credentials: "t"},
		{InstanceURL: srv.URL, Credentials: " "},
		{InstanceURL: srv.URL, Credentials: ":password"},
		{InstanceURL: srv.URL, Credentials: "user:"},
	} {
		if err := bad.SendTest(ctx); err == nil {
			t.Fatalf("%+v accepted", bad)
		}
	}
	unsafe := snowIncident
	unsafe.ID = "abc^ORactive=true"
	if err := (&ServiceNow{InstanceURL: srv.URL, Credentials: "t"}).SendIncident(ctx, unsafe); err == nil {
		t.Fatal("an incident ID that could change the encoded query was accepted")
	}
	if len(fake.auth) != 2 {
		t.Fatalf("invalid configurations must not reach the instance: %d requests", len(fake.auth))
	}
}

func TestServiceNowRefusesIgnoredCorrelationFilter(t *testing.T) {
	fake, srv := newFakeServiceNow()
	defer srv.Close()
	s := &ServiceNow{InstanceURL: srv.URL, Credentials: "t", CloseCode: "Resolved by caller"}
	other := snowIncident
	other.ID = "ffff"
	if err := s.SendIncident(context.Background(), other); err != nil {
		t.Fatal(err)
	}
	fake.ignoreQuery = true
	if err := s.ResolveIncident(context.Background(), snowIncident); err == nil || !strings.Contains(err.Error(), "correlation_id filter") {
		t.Fatalf("an unfiltered lookup must not touch another incident: %v", err)
	}
	if rec := fake.only(t); rec.fields["state"] != "1" || len(rec.workNotes) != 0 {
		t.Fatalf("unrelated incident modified: %v %v", rec.fields, rec.workNotes)
	}
}

func TestServiceNowErrorsNeverCarryCredentials(t *testing.T) {
	for _, creds := range []string{"k8g.integration:Sup3rS3cret!", "eyJhbGciOiJSUzI1NiJ9.oauth-token-value"} {
		fake, srv := newFakeServiceNow()
		fake.failWith = http.StatusUnauthorized
		s := &ServiceNow{InstanceURL: srv.URL, Credentials: creds, CloseCode: "Resolved by caller"}
		ctx := context.Background()
		for name, call := range map[string]func() error{
			"send":    func() error { return s.SendIncident(ctx, snowIncident) },
			"resolve": func() error { return s.ResolveIncident(ctx, snowIncident) },
			"test":    func() error { return s.SendTest(ctx) },
		} {
			err := call()
			if err == nil || !strings.Contains(err.Error(), "status 401") || !strings.Contains(err.Error(), "User Not Authenticated") {
				t.Fatalf("%s: %v", name, err)
			}
			msg := err.Error()
			_, password, _ := strings.Cut(creds, ":")
			for _, secret := range []string{creds, password, base64.StdEncoding.EncodeToString([]byte(creds))} {
				if secret != "" && strings.Contains(msg, secret) {
					t.Fatalf("%s: error leaks a credential: %s", name, msg)
				}
			}
		}
		srv.Close()
	}
}

func TestServiceNowRefusesRedirects(t *testing.T) {
	var leaked atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Add(1)
		}
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	if err := (&ServiceNow{InstanceURL: redirector.URL, Credentials: "u:p"}).SendTest(context.Background()); err == nil {
		t.Fatal("a redirect must not count as success")
	}
	if leaked.Load() != 0 {
		t.Fatal("credentials were replayed to the redirect target")
	}
}

func TestServiceNowRemembersABoundedNumberOfNotes(t *testing.T) {
	var s ServiceNow
	for i := range 2 * maxServiceNowNotes {
		s.remember(fmt.Sprintf("k8g-%d", i), "note")
	}
	if n := len(s.noted); n > maxServiceNowNotes {
		t.Fatalf("%d notes remembered, bound is %d", n, maxServiceNowNotes)
	}
}
