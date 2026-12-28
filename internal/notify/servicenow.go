package notify

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// ServiceNowResolvedState is the incident table's Resolved state value.
const ServiceNowResolvedState = "6"

// ServiceNow opens one incident record per K8G incident through the Table
// API. Each record carries correlation_id k8g-incident-<ID>, the key PagerDuty
// deduplicates on; before creating, the instance is searched for an
// unresolved incident with it, and a match gets a work note instead of a
// duplicate. Use a pointer: it remembers what it last wrote per incident so
// repeated deliveries of an unchanged incident add nothing.
type ServiceNow struct {
	// InstanceURL is the instance root, for example
	// https://example.service-now.com.
	InstanceURL string
	// Credentials is "user:password" (basic auth) or an OAuth access token
	// (bearer auth).
	Credentials string
	// AssignmentGroup and Caller are sys_ids (or values the instance's
	// reference fields accept); Category is a category choice value. Empty
	// fields are left to the instance's defaults.
	AssignmentGroup string
	Caller          string
	Category        string
	// CloseCode, when set, resolves the incident (state 6) with this
	// resolution code and CloseNotes once it clears. Empty only adds a work
	// note.
	CloseCode  string
	CloseNotes string
	Client     *http.Client

	mu    sync.Mutex
	noted map[string]string
}

var serviceNowSafeValue = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)

// ServiceNowCorrelationID is the correlation_id that identifies an
// incident's record (at most 100 characters, the field's length).
func ServiceNowCorrelationID(incidentID string) string {
	id := "k8g-incident-" + incidentID
	if len(id) > 100 {
		id = id[:100]
	}
	return id
}

// serviceNowLevel maps a K8G severity to the incident table's urgency and
// impact scale (1 high, 2 medium, 3 low).
func serviceNowLevel(severity string) string {
	switch severity {
	case "critical":
		return "1"
	case "warning", "error":
		return "2"
	default:
		return "3"
	}
}

func (s *ServiceNow) validate() (string, error) {
	base, err := validWebhookURL(strings.TrimRight(s.InstanceURL, "/"))
	if err != nil {
		return "", errors.New("invalid ServiceNow instance URL")
	}
	if !credentialSafeURL(base) {
		return "", errors.New("servicenow instance URL must use https (plain http is accepted only for loopback hosts)")
	}
	if u, _ := url.Parse(base); u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("servicenow instance URL must not carry a query or fragment")
	}
	creds := strings.TrimSpace(s.Credentials)
	if creds == "" {
		return "", errors.New("servicenow credentials are empty")
	}
	if user, password, ok := strings.Cut(creds, ":"); ok && (user == "" || password == "") {
		return "", errors.New("servicenow basic credentials must be user:password")
	}
	return base, nil
}

// redact removes every form of the credentials from upstream text.
func (s *ServiceNow) redact(text string) string {
	creds := strings.TrimSpace(s.Credentials)
	secrets := []string{creds, base64.StdEncoding.EncodeToString([]byte(creds))}
	if user, password, ok := strings.Cut(creds, ":"); ok {
		secrets = append(secrets, user, password)
	}
	for _, secret := range secrets {
		if len(secret) >= 3 {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	return text
}

// detail returns ": <message>" from a Table API error body, cut short and
// with the credentials redacted, or "" when there is none.
func (s *ServiceNow) detail(raw []byte) string {
	var body struct {
		Error struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &body) != nil {
		return ""
	}
	msg := strings.TrimSpace(body.Error.Message)
	if d := strings.TrimSpace(body.Error.Detail); d != "" && d != msg {
		msg = strings.TrimSpace(msg + " (" + d + ")")
	}
	msg = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s.redact(msg))
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if msg == "" {
		return ""
	}
	return ": " + msg
}

func (s *ServiceNow) do(ctx context.Context, method, target string, body any) (int, []byte, error) {
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second, CheckRedirect: refuseRedirect}
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return 0, nil, err
	}
	creds := strings.TrimSpace(s.Credentials)
	if user, password, ok := strings.Cut(creds, ":"); ok {
		req.SetBasicAuth(user, password)
	} else {
		req.Header.Set("Authorization", "Bearer "+creds)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "k8g-notify/1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, transportError(err, client.Timeout)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

// openIncident returns the sys_id and number of an unresolved incident with
// correlation, if any. The Table API drops query terms it cannot apply, so a
// returned record whose correlation_id differs is an error, never a match.
func (s *ServiceNow) openIncident(ctx context.Context, base, correlation string) (string, string, error) {
	q := url.Values{}
	q.Set("sysparm_query", "correlation_id="+correlation+"^stateNOT IN6,7,8")
	q.Set("sysparm_fields", "sys_id,number,correlation_id")
	q.Set("sysparm_limit", "1")
	q.Set("sysparm_exclude_reference_link", "true")
	status, raw, err := s.do(ctx, http.MethodGet, base+"/api/now/table/incident?"+q.Encode(), nil)
	if err != nil {
		return "", "", err
	}
	// Older API versions answer an empty result with 404 "No Record found".
	if status == http.StatusNotFound && strings.Contains(string(raw), "No Record found") {
		return "", "", nil
	}
	if status != http.StatusOK {
		return "", "", fmt.Errorf("servicenow incident lookup failed: status %d%s", status, s.detail(raw))
	}
	var result struct {
		Result []struct {
			SysID         string `json:"sys_id"`
			Number        string `json:"number"`
			CorrelationID string `json:"correlation_id"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", "", errors.New("servicenow incident lookup returned an unexpected body")
	}
	if len(result.Result) == 0 {
		return "", "", nil
	}
	found := result.Result[0]
	if found.CorrelationID != correlation {
		return "", "", errors.New("servicenow ignored the correlation_id filter; check that the incident table has a readable correlation_id field")
	}
	if !serviceNowSafeValue.MatchString(found.SysID) {
		return "", "", errors.New("servicenow incident lookup returned an invalid sys_id")
	}
	return found.SysID, found.Number, nil
}

// maxServiceNowNotes bounds the work notes remembered to skip repeats.
const maxServiceNowNotes = 4096

func (s *ServiceNow) lastNote(correlation string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.noted[correlation]
}

func (s *ServiceNow) remember(correlation, text string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if text == "" {
		delete(s.noted, correlation)
		return
	}
	if s.noted == nil {
		s.noted = map[string]string{}
	}
	// One entry per open incident; past the bound, forgetting a note costs
	// at most one repeated work note, never an unbounded map.
	if _, known := s.noted[correlation]; !known && len(s.noted) >= maxServiceNowNotes {
		for k := range s.noted {
			delete(s.noted, k)
			break
		}
	}
	s.noted[correlation] = text
}

func (s *ServiceNow) prepare(incident domain.Incident) (string, string, error) {
	base, err := s.validate()
	if err != nil {
		return "", "", err
	}
	if !serviceNowSafeValue.MatchString(incident.ID) {
		return "", "", errors.New("incident ID is not safe to use in a ServiceNow query")
	}
	return base, ServiceNowCorrelationID(incident.ID), nil
}

func (s *ServiceNow) update(ctx context.Context, base, sysID string, fields map[string]string) (string, error) {
	target := base + "/api/now/table/incident/" + url.PathEscape(sysID) + "?sysparm_fields=sys_id,state&sysparm_exclude_reference_link=true"
	status, raw, err := s.do(ctx, http.MethodPatch, target, fields)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("servicenow rejected the incident update: status %d%s", status, s.detail(raw))
	}
	var result struct {
		Result struct {
			State string `json:"state"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", errors.New("servicenow incident update returned an unexpected body")
	}
	return result.Result.State, nil
}

// SendIncident creates the incident's record unless an unresolved one exists;
// an existing record gets a work note when the incident changed since K8G
// last wrote about it.
func (s *ServiceNow) SendIncident(ctx context.Context, incident domain.Incident) error {
	base, correlation, err := s.prepare(incident)
	if err != nil {
		return err
	}
	description := incidentDescription(incident)
	sysID, _, err := s.openIncident(ctx, base, correlation)
	if err != nil {
		return err
	}
	if sysID != "" {
		if s.lastNote(correlation) == description {
			return nil
		}
		if _, err := s.update(ctx, base, sysID, map[string]string{"work_notes": "K8G: incident still active.\n\n" + description}); err != nil {
			return err
		}
		s.remember(correlation, description)
		return nil
	}
	level := serviceNowLevel(incident.Severity)
	record := map[string]string{
		"short_description":   incidentTitle(incident, 160),
		"description":         description,
		"urgency":             level,
		"impact":              level,
		"correlation_id":      correlation,
		"correlation_display": "K8G",
	}
	for field, value := range map[string]string{"assignment_group": s.AssignmentGroup, "caller_id": s.Caller, "category": s.Category} {
		if v := strings.TrimSpace(value); v != "" {
			record[field] = v
		}
	}
	status, raw, err := s.do(ctx, http.MethodPost, base+"/api/now/table/incident?sysparm_fields=sys_id,number&sysparm_exclude_reference_link=true", record)
	if err != nil {
		return err
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return fmt.Errorf("servicenow rejected the incident: status %d%s", status, s.detail(raw))
	}
	s.remember(correlation, description)
	return nil
}

// ResolveIncident adds a cleared work note to the incident's unresolved
// record and, when CloseCode is set, resolves it. Without an unresolved
// record it does nothing.
func (s *ServiceNow) ResolveIncident(ctx context.Context, incident domain.Incident) error {
	base, correlation, err := s.prepare(incident)
	if err != nil {
		return err
	}
	sysID, number, err := s.openIncident(ctx, base, correlation)
	if err != nil || sysID == "" {
		return err
	}
	fields := map[string]string{"work_notes": fmt.Sprintf("K8G: incident %s cleared; a complete sample no longer contains it.", incident.ID)}
	if s.CloseCode != "" {
		notes := s.CloseNotes
		if notes == "" {
			notes = fmt.Sprintf("Resolved by K8G: a complete sample no longer contains incident %s.", incident.ID)
		}
		fields["state"] = ServiceNowResolvedState
		fields["close_code"] = s.CloseCode
		fields["close_notes"] = notes
	}
	state, err := s.update(ctx, base, sysID, fields)
	if err != nil {
		return err
	}
	if s.CloseCode != "" && state != ServiceNowResolvedState {
		return fmt.Errorf("servicenow kept incident %s in state %q instead of resolving it; check the close code %q and any business rule or data policy on resolution", number, state, s.CloseCode)
	}
	s.remember(correlation, "")
	return nil
}

// SendTest checks credentials and read access to the incident table without
// creating anything.
func (s *ServiceNow) SendTest(ctx context.Context) error {
	base, err := s.validate()
	if err != nil {
		return err
	}
	status, raw, err := s.do(ctx, http.MethodGet, base+"/api/now/table/incident?sysparm_limit=1&sysparm_fields=sys_id", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK && !(status == http.StatusNotFound && strings.Contains(string(raw), "No Record found")) {
		return fmt.Errorf("servicenow incident table check failed: status %d%s", status, s.detail(raw))
	}
	return nil
}
