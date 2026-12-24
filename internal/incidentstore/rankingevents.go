package incidentstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/luiscorreiaOps/K8G/internal/evidence"
)

// The ranking event log (table ranking_events) is an append-only,
// hash-chained record of every change to the learned ranking state: each
// label, each trained model version, each promotion, forced promotion and
// rollback. Every event stores the SHA-256 of the previous one, so editing,
// removing or reordering an event breaks the chain, and a hash of the row
// it refers to (a model version's content, a label's content), so editing
// that row no longer matches its event. Model rows keep their lifecycle
// columns, but the log is what decides which version is active: a row
// whose status the log does not explain is a verification failure.
//
// Anyone who can rewrite the whole database file can also rewrite the
// whole log, recomputing every hash. An operator who wants protection
// against that declares an event key: every event then also carries an
// HMAC-SHA256 under a key kept in a file outside the database, which a
// database writer without the key cannot produce.

// Ranking event kinds.
const (
	// EventGenesis records the ranking state that existed when the log was
	// introduced (or an empty state for a new database); EventRecover
	// records the state an operator accepted after a verification failure.
	// Both are baselines: verification replays the log from the last one.
	EventGenesis = "genesis"
	EventRecover = "recover"
	// EventSeal starts authenticating the log with the declared key.
	EventSeal         = "seal"
	EventLabel        = "label"
	EventCandidate    = "candidate"
	EventReject       = "reject"
	EventPromote      = "promote"
	EventForcePromote = "force-promote"
	EventRollback     = "rollback"
)

// rankingEventFormat versions the hashed encoding of an event.
const rankingEventFormat = "k8g.ranking.event/v1"

// MinRankingEventKeyBytes is the shortest accepted event key.
const MinRankingEventKeyBytes = 32

// ErrRankingTampered is wrapped by every ranking verification failure.
var ErrRankingTampered = errors.New("ranking state failed verification")

// RankingVerifyError lists what did not verify.
type RankingVerifyError struct {
	Problems []string
}

func (e *RankingVerifyError) Error() string {
	shown := e.Problems
	if len(shown) > 3 {
		shown = shown[:3]
	}
	msg := ErrRankingTampered.Error() + ": " + strings.Join(shown, "; ")
	if more := len(e.Problems) - len(shown); more > 0 {
		msg += fmt.Sprintf(" (and %d more; see 'k8g ranking status')", more)
	}
	return msg
}

func (e *RankingVerifyError) Unwrap() error { return ErrRankingTampered }

// SetRankingEventKey declares the HMAC key of the ranking event log; nil
// declares none. With a key, every event from the first authenticated one
// on must carry a valid MAC, and new events are authenticated. Without
// one, MACs are not checked, and a log that already carries them refuses
// new events, so a command run without the key cannot break the chain.
func (s *Store) SetRankingEventKey(key []byte) error {
	if key != nil && len(key) < MinRankingEventKeyBytes {
		return fmt.Errorf("incidentstore: a ranking event key must be at least %d bytes", MinRankingEventKeyBytes)
	}
	s.rankingKey = bytes.Clone(key)
	return nil
}

// Path is the database file the store was opened with.
func (s *Store) Path() string { return s.path }

// RankingEvent is one entry of the ranking event log.
type RankingEvent struct {
	Seq           int64  `json:"seq"`
	Kind          string `json:"kind"`
	ModelVersion  int    `json:"modelVersion,omitempty"`
	TargetVersion int    `json:"targetVersion,omitempty"`
	ModelHash     string `json:"modelHash,omitempty"`
	FeedbackID    int64  `json:"feedbackID,omitempty"`
	LabelHash     string `json:"labelHash,omitempty"`
	// Actor is who the command acted for (--actor, K8G_ACTOR or the
	// operating-system user); Principal is the operating-system user that
	// ran it, recorded whatever actor was claimed.
	Actor     string `json:"actor"`
	Principal string `json:"principal"`
	Reason    string `json:"reason,omitempty"`
	// Detail holds a baseline's recorded state (JSON); empty otherwise.
	Detail   string `json:"-"`
	At       string `json:"at"`
	PrevHash string `json:"prevHash"`
	Hash     string `json:"hash"`
	MAC      string `json:"mac,omitempty"`
}

func (e RankingEvent) baseline() bool { return e.Kind == EventGenesis || e.Kind == EventRecover }

// hashBody is the hashed encoding of an event: every field except the hash
// and the MAC, tagged with the format. encoding/json writes struct fields in
// declaration order, so the encoding is deterministic.
func (e RankingEvent) hashBody() []byte {
	raw, _ := json.Marshal(struct {
		Format        string `json:"format"`
		Seq           int64  `json:"seq"`
		Kind          string `json:"kind"`
		ModelVersion  int    `json:"modelVersion"`
		TargetVersion int    `json:"targetVersion"`
		ModelHash     string `json:"modelHash"`
		FeedbackID    int64  `json:"feedbackID"`
		LabelHash     string `json:"labelHash"`
		Actor         string `json:"actor"`
		Principal     string `json:"principal"`
		Reason        string `json:"reason"`
		Detail        string `json:"detail"`
		At            string `json:"at"`
		PrevHash      string `json:"prevHash"`
	}{rankingEventFormat, e.Seq, e.Kind, e.ModelVersion, e.TargetVersion, e.ModelHash, e.FeedbackID, e.LabelHash, e.Actor, e.Principal, e.Reason, e.Detail, e.At, e.PrevHash})
	return raw
}

func (e RankingEvent) computeHash() string {
	sum := sha256.Sum256(e.hashBody())
	return hex.EncodeToString(sum[:])
}

func eventMAC(key []byte, hash string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(rankingEventFormat + "\x00" + hash))
	return hex.EncodeToString(m.Sum(nil))
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// modelRowHash is the hash of a model version's content as stored. Status
// and lifecycle times are not part of it: the event log decides them.
func modelRowHash(version int, featureSet, weights, metrics string, labels int, createdAt string) string {
	raw, _ := json.Marshal(struct {
		Format     string `json:"format"`
		Version    int    `json:"version"`
		FeatureSet string `json:"featureSet"`
		Weights    string `json:"weights"`
		Metrics    string `json:"metrics"`
		Labels     int    `json:"labels"`
		CreatedAt  string `json:"createdAt"`
	}{"k8g.ranking.model/v1", version, featureSet, weights, metrics, labels, createdAt})
	return sha256Hex(raw)
}

// labelRowHash is the hash of a label as stored.
func labelRowHash(id int64, incidentID, label, source string, weight float64, actor, note, featureSet, features, origin, createdAt string) string {
	raw, _ := json.Marshal(struct {
		Format     string `json:"format"`
		ID         int64  `json:"id"`
		IncidentID string `json:"incidentID"`
		Label      string `json:"label"`
		Source     string `json:"source"`
		Weight     string `json:"weight"`
		Actor      string `json:"actor"`
		Note       string `json:"note"`
		FeatureSet string `json:"featureSet"`
		Features   string `json:"features"`
		Origin     string `json:"origin"`
		CreatedAt  string `json:"createdAt"`
	}{"k8g.ranking.label/v1", id, incidentID, label, source, strconv.FormatFloat(weight, 'g', -1, 64), actor, note, featureSet, features, origin, createdAt})
	return sha256Hex(raw)
}

// baselineState is the recorded state of a genesis or recover event.
type baselineState struct {
	Models []baselineModel `json:"models"`
	Labels []baselineLabel `json:"labels"`
}

type baselineModel struct {
	Version int    `json:"version"`
	Status  string `json:"status"`
	Hash    string `json:"hash"`
	// PromotedRank orders the versions that were ever promoted, most
	// recent first (0), as rollback would reactivate them; -1 for never.
	PromotedRank int `json:"promotedRank"`
}

type baselineLabel struct {
	ID   int64  `json:"id"`
	Hash string `json:"hash"`
}

func (b baselineState) empty() bool { return len(b.Models) == 0 && len(b.Labels) == 0 }

func parseBaseline(detail string) (baselineState, error) {
	var b baselineState
	if err := evidence.RejectDuplicates([]byte(detail)); err != nil {
		return b, err
	}
	d := json.NewDecoder(strings.NewReader(detail))
	d.DisallowUnknownFields()
	if err := d.Decode(&b); err != nil {
		return b, err
	}
	if d.More() {
		return b, errors.New("trailing data")
	}
	return b, nil
}

var (
	principalOnce  sync.Once
	principalValue string
)

// principal is the operating-system user running this process, recorded
// with every event whatever actor a command was given.
func principal() string {
	principalOnce.Do(func() {
		principalValue = "os:unknown"
		if u, err := user.Current(); err == nil {
			name := strings.Map(func(r rune) rune {
				if r > unicode.MaxASCII || !unicode.IsPrint(r) || unicode.IsSpace(r) {
					return -1
				}
				return r
			}, u.Username)
			if len(name) > 64 {
				name = name[:64]
			}
			if name != "" {
				principalValue = "os:" + name
			}
		}
	})
	return principalValue
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

const rankingEventColumns = `seq, kind, model_version, target_version, model_hash, feedback_id, label_hash, actor, principal, reason, detail, at, prev_hash, hash, mac`

func loadRankingEvents(ctx context.Context, q querier) ([]RankingEvent, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+rankingEventColumns+` FROM ranking_events ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	var out []RankingEvent
	err = eachRow(rows, func() error {
		var e RankingEvent
		if err := rows.Scan(&e.Seq, &e.Kind, &e.ModelVersion, &e.TargetVersion, &e.ModelHash, &e.FeedbackID, &e.LabelHash, &e.Actor, &e.Principal, &e.Reason, &e.Detail, &e.At, &e.PrevHash, &e.Hash, &e.MAC); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

// storedModel is a model row as stored, with the hash of its content.
type storedModel struct {
	version    int
	status     string
	hash       string
	promotedAt sql.NullString
}

func loadStoredModels(ctx context.Context, q querier) ([]storedModel, error) {
	rows, err := q.QueryContext(ctx, `SELECT version, status, feature_set, weights, metrics, labels, created_at, promoted_at FROM ranking_models ORDER BY version`)
	if err != nil {
		return nil, err
	}
	var out []storedModel
	err = eachRow(rows, func() error {
		var m storedModel
		var featureSet, weights, metrics, createdAt string
		var labels int
		if err := rows.Scan(&m.version, &m.status, &featureSet, &weights, &metrics, &labels, &createdAt, &m.promotedAt); err != nil {
			return err
		}
		m.hash = modelRowHash(m.version, featureSet, weights, metrics, labels, createdAt)
		out = append(out, m)
		return nil
	})
	return out, err
}

func loadLabelHashes(ctx context.Context, q querier) (map[int64]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+feedbackColumns+` FROM ranking_feedback`)
	if err != nil {
		return nil, err
	}
	records, err := scanFeedback(rows)
	if err != nil {
		return nil, err
	}
	out := make(map[int64]string, len(records))
	for _, r := range records {
		out[r.ID] = r.rowHash
	}
	return out, nil
}

// currentBaseline records the stored models and labels as a baseline
// state. With rejectAll every model is recorded as rejected (recover).
func currentBaseline(ctx context.Context, q querier, rejectAll bool, keepLabel func(id int64, hash string) bool) (baselineState, error) {
	models, err := loadStoredModels(ctx, q)
	if err != nil {
		return baselineState{}, err
	}
	b := baselineState{Models: []baselineModel{}, Labels: []baselineLabel{}}
	var promoted []storedModel
	for _, m := range models {
		if m.promotedAt.Valid {
			promoted = append(promoted, m)
		}
	}
	// Most recently promoted first, as rollbackOrder: by the parsed time,
	// then the text, then the version.
	sort.SliceStable(promoted, func(i, j int) bool {
		ti, ei := time.Parse(time.RFC3339Nano, promoted[i].promotedAt.String)
		tj, ej := time.Parse(time.RFC3339Nano, promoted[j].promotedAt.String)
		if ei == nil && ej == nil && !ti.Equal(tj) {
			return ti.After(tj)
		}
		if promoted[i].promotedAt.String != promoted[j].promotedAt.String {
			return promoted[i].promotedAt.String > promoted[j].promotedAt.String
		}
		return promoted[i].version > promoted[j].version
	})
	rank := map[int]int{}
	for i, m := range promoted {
		rank[m.version] = i
	}
	for _, m := range models {
		r, ok := rank[m.version]
		if !ok {
			r = -1
		}
		status := m.status
		if rejectAll {
			status = ModelRejected
		}
		b.Models = append(b.Models, baselineModel{Version: m.version, Status: status, Hash: m.hash, PromotedRank: r})
	}
	labels, err := loadLabelHashes(ctx, q)
	if err != nil {
		return baselineState{}, err
	}
	for id, h := range labels {
		if keepLabel == nil || keepLabel(id, h) {
			b.Labels = append(b.Labels, baselineLabel{ID: id, Hash: h})
		}
	}
	sort.Slice(b.Labels, func(i, j int) bool { return b.Labels[i].ID < b.Labels[j].ID })
	return b, nil
}

// writeRankingGenesis records the existing ranking state as the first
// event when the log is empty. Run by the migration that adds the log, so
// a database that already had models and labels keeps them, verified from
// then on.
func writeRankingGenesis(ctx context.Context, q querier, at time.Time) error {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM ranking_events`).Scan(&n); err != nil || n > 0 {
		return err
	}
	b, err := currentBaseline(ctx, q, false, nil)
	if err != nil {
		return err
	}
	detail, err := json.Marshal(b)
	if err != nil {
		return err
	}
	e := RankingEvent{Seq: 1, Kind: EventGenesis, Actor: "system:migration", Principal: principal(), Reason: "ranking state when the event log was introduced", Detail: string(detail), At: rankingTime(at)}
	e.Hash = e.computeHash()
	return insertRankingEvent(ctx, q, e)
}

func insertRankingEvent(ctx context.Context, q querier, e RankingEvent) error {
	_, err := q.ExecContext(ctx, `INSERT INTO ranking_events (`+rankingEventColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Seq, e.Kind, e.ModelVersion, e.TargetVersion, e.ModelHash, e.FeedbackID, e.LabelHash, e.Actor, e.Principal, e.Reason, e.Detail, e.At, e.PrevHash, e.Hash, e.MAC)
	return err
}

// ensureRankingLog gives an empty log (a new or reset database) an empty
// genesis event, but only when no model or label is stored: rows without a
// log are never adopted silently. Call it before inserting the row an
// event will refer to.
func (s *Store) ensureRankingLog(ctx context.Context, tx *sql.Tx, at string) error {
	var events, rows bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ranking_events), EXISTS (SELECT 1 FROM ranking_models) OR EXISTS (SELECT 1 FROM ranking_feedback)`).Scan(&events, &rows); err != nil {
		return err
	}
	switch {
	case events:
		return nil
	case rows:
		return &RankingVerifyError{Problems: []string{"the ranking event log is empty but models or labels are stored; run 'k8g ranking recover' to accept them"}}
	}
	genesis := RankingEvent{Seq: 1, Kind: EventGenesis, Actor: "system:k8g", Principal: principal(), Reason: "new ranking event log", Detail: `{"models":[],"labels":[]}`, At: at}
	genesis.Hash = genesis.computeHash()
	if s.rankingKey != nil {
		genesis.MAC = eventMAC(s.rankingKey, genesis.Hash)
	}
	return insertRankingEvent(ctx, tx, genesis)
}

// appendRankingEvent chains e onto the log inside tx. Only a recovery may
// start an empty log; other writers call ensureRankingLog first.
func (s *Store) appendRankingEvent(ctx context.Context, tx *sql.Tx, e RankingEvent) error {
	head, err := lastRankingEvent(ctx, tx)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if e.Kind != EventRecover {
			return &RankingVerifyError{Problems: []string{"the ranking event log is empty"}}
		}
	case err != nil:
		return err
	default:
		switch {
		case s.rankingKey == nil && head.MAC != "":
			return errors.New("incidentstore: this ranking event log is authenticated with a key; declare it with --ranking-event-key or the config's ranking.eventKey")
		case s.rankingKey != nil && head.MAC == "" && e.Kind != EventSeal && e.Kind != EventRecover && !emptyGenesis(head):
			return errors.New("incidentstore: the ranking event log is not authenticated with the declared key yet; run 'k8g ranking seal' once")
		}
	}
	e.Seq = head.Seq + 1
	e.PrevHash = head.Hash
	if e.Principal == "" {
		e.Principal = principal()
	}
	e.Hash = e.computeHash()
	if s.rankingKey != nil {
		e.MAC = eventMAC(s.rankingKey, e.Hash)
	}
	return insertRankingEvent(ctx, tx, e)
}

// emptyGenesis reports whether e is the empty genesis event that starts a
// new log. It is the only event a key may find without a MAC and still
// treat as authenticated: a database written without a key starts with it,
// and it records no state. An empty recover event does not qualify, since
// anyone who can write the database could append one.
func emptyGenesis(e RankingEvent) bool {
	if e.Seq != 1 || e.Kind != EventGenesis {
		return false
	}
	b, err := parseBaseline(e.Detail)
	return err == nil && b.empty()
}

// versionState is a model version as the log describes it.
type versionState struct {
	hash        string
	status      string
	promotedSeq int64
}

// rankingLedger is the result of replaying the log against the stored rows.
type rankingLedger struct {
	events []RankingEvent
	// segment is the index of the last baseline event; problems before it
	// are history problems and do not fail verification.
	segment         int
	problems        []string
	historyProblems []string
	versions        map[int]*versionState
	active          int
	labels          map[int64]string
	authenticated   bool
	macsUnchecked   bool
}

// replayRankingEvents checks the chain and replays the state it records.
func replayRankingEvents(events []RankingEvent, key []byte) *rankingLedger {
	l := &rankingLedger{events: events, versions: map[int]*versionState{}, labels: map[int64]string{}}
	if len(events) == 0 {
		return l
	}
	l.segment = -1
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].baseline() {
			l.segment = i
			break
		}
	}
	if l.segment < 0 {
		l.problems = append(l.problems, "the event log has no genesis event")
		l.segment = 0
	}
	// report files a problem of event i, history before the last baseline.
	// gap files a break between event i and the one before it, history up
	// to and including the last baseline: the baseline records the whole
	// state, so events missing before it change nothing that is replayed.
	file := func(history bool, i int, format string, args ...any) {
		msg := fmt.Sprintf("event %d (%s): ", events[i].Seq, safeText(events[i].Kind)) + fmt.Sprintf(format, args...)
		if history {
			l.historyProblems = append(l.historyProblems, msg)
		} else {
			l.problems = append(l.problems, msg)
		}
	}
	report := func(i int, format string, args ...any) { file(i < l.segment, i, format, args...) }
	gap := func(i int, format string, args ...any) { file(i <= l.segment, i, format, args...) }
	for i, e := range events {
		switch {
		case e.Seq < 1:
			report(i, "invalid sequence number %d", e.Seq)
		case i == 0 && e.Seq == 1:
		case i == 0 && e.Kind == EventGenesis:
			report(i, "a genesis event with sequence number %d where 1 was expected", e.Seq)
		case i == 0:
			gap(i, "the %d event(s) before it are missing (an event was removed)", e.Seq-1)
		case e.Seq != events[i-1].Seq+1:
			gap(i, "sequence number %d where %d was expected (an event was removed or inserted)", e.Seq, events[i-1].Seq+1)
		}
		if e.computeHash() != e.Hash {
			report(i, "its content does not match its hash (the event was edited)")
		}
		switch {
		case i == 0 && e.PrevHash != "" && (e.Seq == 1 || e.Kind == EventGenesis):
			report(i, "the first event must not link to a previous one")
		case i == 0:
			// A later first event links to a removed one: the gap above.
		case e.PrevHash != events[i-1].Hash && i == l.segment:
			gap(i, "does not link to the event before it")
		case e.PrevHash != events[i-1].Hash:
			report(i, "does not link to the event before it (the chain is broken)")
		}
	}
	segment := events[l.segment:]
	firstMAC := -1
	for i, e := range segment {
		if e.MAC != "" {
			firstMAC = i
			break
		}
	}
	switch {
	case key == nil:
		l.macsUnchecked = firstMAC >= 0
	case firstMAC < 0:
		if len(segment) != 1 || !emptyGenesis(segment[0]) {
			l.problems = append(l.problems, "the event log is not authenticated with the declared key; run 'k8g ranking seal' once with the key")
		} else {
			l.authenticated = true
		}
	default:
		l.authenticated = true
		for i := firstMAC; i < len(segment); i++ {
			e := segment[i]
			if !hmac.Equal([]byte(e.MAC), []byte(eventMAC(key, e.Hash))) {
				l.authenticated = false
				what := "has no MAC"
				if e.MAC != "" {
					what = "has a MAC that does not verify with the declared key"
				}
				report(l.segment+i, "%s (written without the key, or forged)", what)
			}
		}
	}
	for i := l.segment; i < len(events); i++ {
		l.apply(i)
	}
	return l
}

func (l *rankingLedger) problem(i int, format string, args ...any) {
	l.problems = append(l.problems, fmt.Sprintf("event %d (%s): ", l.events[i].Seq, safeText(l.events[i].Kind))+fmt.Sprintf(format, args...))
}

func (l *rankingLedger) apply(i int) {
	e := l.events[i]
	switch e.Kind {
	case EventGenesis, EventRecover:
		if i != l.segment {
			l.problem(i, "a baseline inside the replayed segment")
			return
		}
		b, err := parseBaseline(e.Detail)
		if err != nil {
			l.problem(i, "unreadable recorded state: %v", err)
			return
		}
		for _, m := range b.Models {
			if _, dup := l.versions[m.Version]; dup {
				l.problem(i, "model version %d recorded twice", m.Version)
				continue
			}
			seq := int64(0)
			if m.PromotedRank >= 0 {
				// Before every later event, most recent promotion highest.
				seq = -int64(m.PromotedRank) - 1
			}
			l.versions[m.Version] = &versionState{hash: m.Hash, status: m.Status, promotedSeq: seq}
			if m.Status == ModelActive {
				if l.active != 0 {
					l.problem(i, "records more than one active model (versions %d and %d)", l.active, m.Version)
				}
				l.active = m.Version
			}
		}
		for _, lb := range b.Labels {
			l.labels[lb.ID] = lb.Hash
		}
	case EventSeal:
	case EventLabel:
		if e.FeedbackID <= 0 || e.LabelHash == "" {
			l.problem(i, "a label event without a label")
			return
		}
		l.labels[e.FeedbackID] = e.LabelHash
	case EventCandidate, EventReject:
		if _, dup := l.versions[e.ModelVersion]; dup || e.ModelVersion <= 0 {
			l.problem(i, "model version %d was already recorded", e.ModelVersion)
			return
		}
		status := ModelCandidate
		if e.Kind == EventReject {
			status = ModelRejected
		}
		l.versions[e.ModelVersion] = &versionState{hash: e.ModelHash, status: status}
	case EventPromote, EventForcePromote:
		v, ok := l.versions[e.ModelVersion]
		switch {
		case !ok:
			l.problem(i, "promotes model version %d, which was never recorded", e.ModelVersion)
			return
		case v.status == ModelActive:
			l.problem(i, "promotes model version %d, which is already active", e.ModelVersion)
			return
		case v.status == ModelRejected && e.Kind != EventForcePromote:
			l.problem(i, "promotes rejected model version %d without force", e.ModelVersion)
			return
		case v.hash != e.ModelHash:
			l.problem(i, "promotes model version %d with content that differs from when it was trained", e.ModelVersion)
			return
		}
		if cur, ok := l.versions[l.active]; ok && l.active != 0 {
			cur.status = ModelRetired
		}
		v.status, v.promotedSeq = ModelActive, e.Seq
		l.active = e.ModelVersion
	case EventRollback:
		if l.active == 0 || l.active != e.ModelVersion {
			l.problem(i, "rolls back model version %d, but version %d is active", e.ModelVersion, l.active)
			return
		}
		l.versions[l.active].status = ModelRejected
		l.active = 0
		if e.TargetVersion != 0 {
			t, ok := l.versions[e.TargetVersion]
			if !ok || t.status != ModelRetired {
				l.problem(i, "reactivates model version %d, which is not a retired version", e.TargetVersion)
				return
			}
			t.status, t.promotedSeq = ModelActive, e.Seq
			l.active = e.TargetVersion
		}
	default:
		l.problem(i, "unknown event kind")
	}
}

// checkModels compares the stored model rows with the replayed state.
func (l *rankingLedger) checkModels(models []storedModel) {
	activeRows := 0
	present := map[int]bool{}
	for _, m := range models {
		present[m.version] = true
		if m.status == ModelActive {
			activeRows++
		}
		v, ok := l.versions[m.version]
		switch {
		case !ok:
			l.problems = append(l.problems, fmt.Sprintf("model version %d is not in the event log (inserted outside K8G)", m.version))
		case v.hash != m.hash:
			l.problems = append(l.problems, fmt.Sprintf("model version %d differs from what was recorded (weights, metrics or labels edited)", m.version))
		case v.status != m.status:
			l.problems = append(l.problems, fmt.Sprintf("model version %d has status %s, the event log says %s", m.version, safeText(m.status), v.status))
		}
	}
	if activeRows > 1 {
		l.problems = append(l.problems, fmt.Sprintf("%d model versions have status active; exactly one may", activeRows))
	}
	if l.active != 0 && !present[l.active] {
		l.problems = append(l.problems, fmt.Sprintf("active model version %d is missing", l.active))
	}
}

func (l *rankingLedger) err() error {
	if len(l.problems) == 0 {
		return nil
	}
	return &RankingVerifyError{Problems: l.problems}
}

// verifyRanking loads and checks the log and the model rows with q (a
// transaction, so the reads see one state).
func (s *Store) verifyRanking(ctx context.Context, q querier) (*rankingLedger, []storedModel, error) {
	events, err := loadRankingEvents(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	models, err := loadStoredModels(ctx, q)
	if err != nil {
		return nil, nil, err
	}
	l := replayRankingEvents(events, s.rankingKey)
	l.checkModels(models)
	if len(events) == 0 {
		var labels int
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM ranking_feedback`).Scan(&labels); err != nil {
			return nil, nil, err
		}
		if labels > 0 {
			l.problems = append(l.problems, "the ranking event log is empty but labels are stored")
		}
	}
	return l, models, nil
}

func (s *Store) readTx(ctx context.Context) (*sql.Tx, error) {
	return s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
}

// RankingLedgerReport is the verification result and history that
// 'k8g ranking status' shows.
type RankingLedgerReport struct {
	Verified bool     `json:"verified"`
	Problems []string `json:"problems,omitempty"`
	// HistoryProblems are problems before the last recovery; they do not
	// fail verification.
	HistoryProblems []string `json:"historyProblems,omitempty"`
	Events          int      `json:"events"`
	LabelEvents     int      `json:"labelEvents"`
	Head            string   `json:"head,omitempty"`
	// KeyDeclared says an event key was declared; Authenticated that the
	// log verified with it. MACsUnchecked says the log carries MACs that
	// were not checked because no key was declared.
	KeyDeclared   bool `json:"keyDeclared"`
	Authenticated bool `json:"authenticated"`
	MACsUnchecked bool `json:"macsUnchecked,omitempty"`
	ActiveVersion int  `json:"activeVersion"`
	// UnrecordedLabels and AlteredLabels count stored labels with no event
	// and labels that differ from their event; training leaves both out.
	UnrecordedLabels int `json:"unrecordedLabels"`
	AlteredLabels    int `json:"alteredLabels"`
	// History lists every event except labels, oldest first.
	History []RankingEvent `json:"history"`
}

// RankingLedger verifies the ranking state and returns the report and the
// model history.
func (s *Store) RankingLedger(ctx context.Context) (RankingLedgerReport, error) {
	tx, err := s.readTx(ctx)
	if err != nil {
		return RankingLedgerReport{}, err
	}
	defer tx.Rollback()
	l, _, err := s.verifyRanking(ctx, tx)
	if err != nil {
		return RankingLedgerReport{}, err
	}
	labels, err := loadLabelHashes(ctx, tx)
	if err != nil {
		return RankingLedgerReport{}, err
	}
	r := RankingLedgerReport{Verified: len(l.problems) == 0, Problems: l.problems, HistoryProblems: l.historyProblems, Events: len(l.events), KeyDeclared: s.rankingKey != nil, Authenticated: l.authenticated && len(l.problems) == 0, MACsUnchecked: l.macsUnchecked, ActiveVersion: l.active, History: []RankingEvent{}}
	for id, h := range labels {
		switch recorded, ok := l.labels[id]; {
		case !ok:
			r.UnrecordedLabels++
		case recorded != h:
			r.AlteredLabels++
		}
	}
	for _, e := range l.events {
		if e.Kind == EventLabel {
			r.LabelEvents++
			continue
		}
		r.History = append(r.History, e)
	}
	if n := len(l.events); n > 0 {
		r.Head = l.events[n-1].Hash
	}
	return r, nil
}

// FilterRecordedFeedback keeps the labels whose stored content matches
// their event in the verified log. It returns how many had no event and how
// many differed from theirs; training uses only the kept ones.
func (s *Store) FilterRecordedFeedback(ctx context.Context, records []FeedbackRecord) (kept []FeedbackRecord, unrecorded, altered int, err error) {
	tx, err := s.readTx(ctx)
	if err != nil {
		return nil, 0, 0, err
	}
	defer tx.Rollback()
	l, _, err := s.verifyRanking(ctx, tx)
	if err != nil {
		return nil, 0, 0, err
	}
	if err := l.err(); err != nil {
		return nil, 0, 0, err
	}
	kept = make([]FeedbackRecord, 0, len(records))
	for _, r := range records {
		switch h, ok := l.labels[r.ID]; {
		case !ok:
			unrecorded++
		case h != r.rowHash:
			altered++
		default:
			kept = append(kept, r)
		}
	}
	return kept, unrecorded, altered, nil
}

// SealRankingEvents starts authenticating the log with the declared key:
// it verifies the chain and the model rows, then appends a seal event with
// a MAC that covers every event before it.
func (s *Store) SealRankingEvents(ctx context.Context, actor string, now time.Time) (RankingEvent, error) {
	if s.rankingKey == nil {
		return RankingEvent{}, errors.New("incidentstore: sealing needs an event key")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RankingEvent{}, err
	}
	defer tx.Rollback()
	events, err := loadRankingEvents(ctx, tx)
	if err != nil {
		return RankingEvent{}, err
	}
	for _, e := range events {
		if e.MAC != "" {
			return RankingEvent{}, errors.New("incidentstore: the ranking event log is already authenticated with a key")
		}
	}
	l := replayRankingEvents(events, nil)
	models, err := loadStoredModels(ctx, tx)
	if err != nil {
		return RankingEvent{}, err
	}
	l.checkModels(models)
	if err := l.err(); err != nil {
		return RankingEvent{}, err
	}
	e := RankingEvent{Kind: EventSeal, Actor: actor, Reason: "authenticate the event log with the declared key", At: rankingTime(now)}
	if err := s.ensureRankingLog(ctx, tx, e.At); err != nil {
		return RankingEvent{}, err
	}
	if err := s.appendRankingEvent(ctx, tx, e); err != nil {
		return RankingEvent{}, err
	}
	head, err := lastRankingEvent(ctx, tx)
	if err != nil {
		return RankingEvent{}, err
	}
	return head, tx.Commit()
}

// recoverableEvents reports which events a recovery may take labels from.
// An event's content must match its hash. With a key it must also be
// authenticated: its MAC verifies, or it was written before the first
// event with a MAC (the seal) and intact hashes link it to that event, so
// the seal authenticates it. An event without a MAC after the seal was
// written without the key, even when a later authenticated event links to
// it, so the labels it names are deleted instead of being recorded in the
// new baseline.
func recoverableEvents(events []RankingEvent, key []byte) []bool {
	ok := make([]bool, len(events))
	firstMAC := len(events)
	for i, e := range events {
		if e.MAC != "" {
			firstMAC = i
			break
		}
	}
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.computeHash() != e.Hash {
			continue
		}
		switch {
		case key == nil:
			ok[i] = true
		case e.MAC != "":
			ok[i] = hmac.Equal([]byte(e.MAC), []byte(eventMAC(key, e.Hash)))
		case i < firstMAC && i+1 < len(events) && ok[i+1] && events[i+1].PrevHash == e.Hash:
			ok[i] = true
		}
	}
	return ok
}

// RankingMACsUnchecked reports whether the ranking event log carries MACs
// that this store does not check because no event key was declared.
func (s *Store) RankingMACsUnchecked(ctx context.Context) (bool, error) {
	if s.rankingKey != nil {
		return false, nil
	}
	var macs bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM ranking_events WHERE mac <> '')`).Scan(&macs)
	return macs, err
}

func lastRankingEvent(ctx context.Context, q querier) (RankingEvent, error) {
	var e RankingEvent
	err := q.QueryRowContext(ctx, `SELECT `+rankingEventColumns+` FROM ranking_events ORDER BY seq DESC LIMIT 1`).
		Scan(&e.Seq, &e.Kind, &e.ModelVersion, &e.TargetVersion, &e.ModelHash, &e.FeedbackID, &e.LabelHash, &e.Actor, &e.Principal, &e.Reason, &e.Detail, &e.At, &e.PrevHash, &e.Hash, &e.MAC)
	return e, err
}

// RecoverResult says what a recovery changed.
type RecoverResult struct {
	Rejected      int `json:"rejected"`
	LabelsRemoved int `json:"labelsRemoved"`
	LabelsKept    int `json:"labelsKept"`
}

// RecoverRanking records a new baseline after a verification failure:
// every stored model version becomes rejected, so the built-in prior is in
// effect until a new version is trained and promoted; labels that match an
// event anywhere in the log are kept and the others deleted. With a
// declared key only events the key authenticates count (see
// recoverableEvents), so an event inserted without the key cannot keep a
// label. The earlier log is kept as history. With a declared key the
// recovery is authenticated; a log that carries MACs cannot be recovered
// without it.
func (s *Store) RecoverRanking(ctx context.Context, actor, reason string, now time.Time) (RecoverResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return RecoverResult{}, err
	}
	defer tx.Rollback()
	events, err := loadRankingEvents(ctx, tx)
	if err != nil {
		return RecoverResult{}, err
	}
	if s.rankingKey == nil {
		for _, e := range events {
			if e.MAC != "" {
				return RecoverResult{}, errors.New("incidentstore: this ranking event log is authenticated with a key; recover with --ranking-event-key")
			}
		}
	}
	recorded := map[string]bool{}
	trusted := recoverableEvents(events, s.rankingKey)
	for i, e := range events {
		if !trusted[i] {
			continue
		}
		switch {
		case e.Kind == EventLabel:
			recorded[fmt.Sprintf("%d/%s", e.FeedbackID, e.LabelHash)] = true
		case e.baseline():
			if b, err := parseBaseline(e.Detail); err == nil {
				for _, lb := range b.Labels {
					recorded[fmt.Sprintf("%d/%s", lb.ID, lb.Hash)] = true
				}
			}
		}
	}
	var res RecoverResult
	keep := func(id int64, hash string) bool { return recorded[fmt.Sprintf("%d/%s", id, hash)] }
	labels, err := loadLabelHashes(ctx, tx)
	if err != nil {
		return res, err
	}
	for id, h := range labels {
		if keep(id, h) {
			res.LabelsKept++
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM ranking_feedback WHERE id = ?`, id); err != nil {
			return res, err
		}
		res.LabelsRemoved++
	}
	at := rankingTime(now)
	r, err := tx.ExecContext(ctx, `UPDATE ranking_models SET status = ?, retired_at = COALESCE(retired_at, ?) WHERE status <> ?`, ModelRejected, at, ModelRejected)
	if err != nil {
		return res, err
	}
	n, _ := r.RowsAffected()
	res.Rejected = int(n)
	b, err := currentBaseline(ctx, tx, true, nil)
	if err != nil {
		return res, err
	}
	detail, err := json.Marshal(b)
	if err != nil {
		return res, err
	}
	if err := s.appendRankingEvent(ctx, tx, RankingEvent{Kind: EventRecover, Actor: actor, Reason: reason, Detail: string(detail), At: at}); err != nil {
		return res, err
	}
	return res, tx.Commit()
}

// safeText strips control characters from a stored value before it goes
// into a message.
func safeText(s string) string { return evidence.Safe(s) }
