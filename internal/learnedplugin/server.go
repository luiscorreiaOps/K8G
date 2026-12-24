// Package learnedplugin serves learned packs (ADR 0003) as an external
// analyzer over gRPC (protocol k8g.analyzer.v1alpha1): their rules through
// Analyze and their routines through Routines. One plugin serves every
// K8G instance that watches a cluster, and picks up a new generation
// without restarting them. It is read-only: it reads packs, never writes
// them, never calls a model and never contacts the cluster.
package learnedplugin

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/extanalyzer"
	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/localrules"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// Name is the analyzer name the plugin describes itself with, and the
// only configured name whose routines and learned-pack capabilities K8G
// honors.
const Name = extanalyzer.LearnedAnalyzerName

// DefaultReload is how often the plugin looks for a new generation.
const DefaultReload = 30 * time.Second

// maxRequestObjects bounds the objects one Analyze turns into evidence.
const maxRequestObjects = 50000

// Server implements the analyzer service over a fixed set of pack
// directories.
type Server struct {
	pb.UnimplementedAnalyzerServer

	dirs     []string
	disabled []string
	trusted  []ed25519.PublicKey
	reload   time.Duration
	version  string
	now      func() time.Time
	log      *logx.Logger

	mu     sync.Mutex
	state  *state
	loaded time.Time
}

type state struct {
	packs   []*learnedpack.Pack
	rules   *localrules.Set
	version string
}

// Options configure a Server.
type Options struct {
	Dirs     []string
	Disabled []string
	// Trusted, when set, are the keys a generation must be signed with to
	// be served; others are skipped with a warning.
	Trusted []ed25519.PublicKey
	Reload  time.Duration
	// Version is K8G's version, reported in Describe.
	Version string
	Log     *logx.Logger
	Now     func() time.Time
}

// New reads every pack once, so a plugin with an unreadable pack fails at
// start instead of serving nothing.
func New(o Options) (*Server, error) {
	if len(o.Dirs) == 0 {
		return nil, errors.New("at least one learned pack directory")
	}
	if o.Reload <= 0 {
		o.Reload = DefaultReload
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	s := &Server{dirs: o.Dirs, disabled: o.Disabled, trusted: o.Trusted, reload: o.Reload, version: o.Version, now: o.Now, log: o.Log}
	st, err := s.read()
	if err != nil {
		return nil, err
	}
	s.state, s.loaded = st, s.now()
	return s, nil
}

func (s *Server) read() (*state, error) {
	st := &state{}
	var gens []string
	for _, dir := range s.dirs {
		p, skipped, err := learn.CurrentTrusted(dir, s.now(), s.trusted)
		for _, sk := range skipped {
			s.log.WarnEvery("skipped:"+dir, "learned pack generation %d in %s skipped: %v", sk.Generation, dir, sk.Err)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", dir, err)
		}
		st.packs = append(st.packs, p)
		gens = append(gens, fmt.Sprintf("%d", p.Manifest.Generation))
	}
	rules, missing, err := learn.Rules(st.packs, s.disabled)
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("disabled entries not in any pack: %s", strings.Join(missing, ", "))
	}
	st.rules = rules
	st.version = "gen-" + strings.Join(gens, "+")
	return st, nil
}

// current returns the packs in use, reading them again after the reload
// interval. A pack that fails to read keeps the previous state in use.
func (s *Server) current() *state {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.now().Sub(s.loaded) < s.reload {
		return s.state
	}
	s.loaded = s.now()
	st, err := s.read()
	if err != nil {
		s.log.WarnEvery("reload", "learned packs not reloaded, still serving %s: %v", s.state.version, err)
		return s.state
	}
	if st.version != s.state.version {
		s.log.Infof("learned packs now %s (were %s)", st.version, s.state.version)
	}
	s.state = st
	return st
}

// Describe declares the kinds the rules match and the routines and
// learned-pack capabilities.
func (s *Server) Describe(_ context.Context, _ *pb.DescribeRequest) (*pb.DescribeResponse, error) {
	st := s.current()
	resp := &pb.DescribeResponse{
		ProtocolVersions: []string{extanalyzer.ProtocolVersion},
		Name:             Name,
		Version:          st.version,
		Description:      "What K8G learned about this cluster: advisory local rules and hourly routines",
		MaxFindings:      localrules.MaxFindings,
		Capabilities:     []string{extanalyzer.CapabilityRoutines, extanalyzer.CapabilityLearnedPack},
	}
	for _, k := range st.rules.Kinds() {
		group, version := groupVersion(k)
		resp.Kinds = append(resp.Kinds, &pb.ResourceKind{Group: group, Version: version, Kind: k.Kind})
	}
	if len(resp.Kinds) == 0 {
		// The protocol needs one kind; with no rules, ask for Namespaces,
		// the smallest view, and answer only Routines.
		resp.Kinds = []*pb.ResourceKind{{Version: "v1", Kind: "Namespace"}}
	}
	return resp, nil
}

// knownGroups are the API groups of kinds rules usually match without an
// apiVersion.
var knownGroups = map[string]string{
	"Deployment": "apps", "StatefulSet": "apps", "DaemonSet": "apps", "ReplicaSet": "apps",
	"Job": "batch", "CronJob": "batch",
	"Ingress": "networking.k8s.io", "NetworkPolicy": "networking.k8s.io",
	"HorizontalPodAutoscaler": "autoscaling", "PodDisruptionBudget": "policy",
}

func groupVersion(k localrules.Kind) (string, string) {
	if k.APIVersion != "" {
		if g, v, ok := strings.Cut(k.APIVersion, "/"); ok {
			return g, v
		}
		return "", k.APIVersion
	}
	return knownGroups[k.Kind], ""
}

// Analyze evaluates the rules on the objects K8G sent, rebuilt as the
// evidence they came from.
func (s *Server) Analyze(_ context.Context, req *pb.AnalyzeRequest) (*pb.AnalyzeResponse, error) {
	if req.GetProtocolVersion() != extanalyzer.ProtocolVersion {
		return &pb.AnalyzeResponse{Status: pb.Status_STATUS_ERROR, Error: "unsupported protocol version"}, nil
	}
	st := s.current()
	if st.rules.Len() == 0 {
		return &pb.AnalyzeResponse{Status: pb.Status_STATUS_OK}, nil
	}
	if len(req.GetObjects()) > maxRequestObjects {
		return &pb.AnalyzeResponse{Status: pb.Status_STATUS_ERROR, Error: "too many objects"}, nil
	}
	b := domain.Bundle{Cluster: req.GetCluster(), CollectedAt: req.GetCollectedAt().AsTime()}
	for _, o := range req.GetObjects() {
		e, err := evidenceOf(o)
		if err != nil {
			return &pb.AnalyzeResponse{Status: pb.Status_STATUS_ERROR, Error: "invalid object"}, nil
		}
		b.Evidence = append(b.Evidence, e)
	}
	res := st.rules.Evaluate(b, "complete", s.now())
	resp := &pb.AnalyzeResponse{Status: pb.Status_STATUS_OK}
	if res.OtherCluster {
		s.log.WarnEvery("other-cluster", "learned rules are pinned to another cluster; none was evaluated for cluster %.12s", req.GetCluster())
		return resp, nil
	}
	if len(res.PinnedElsewhere) > 0 {
		s.log.WarnEvery("pinned-elsewhere", "learned rules %s are pinned to another cluster and were not evaluated for cluster %.12s", strings.Join(res.PinnedElsewhere, ", "), req.GetCluster())
	}
	for _, f := range res.Findings {
		resp.Findings = append(resp.Findings, &pb.Finding{
			RuleId:      f.Analyzer,
			Severity:    severities[f.Severity],
			Resource:    &pb.ObjectRef{ApiVersion: f.Resource.APIVersion, Kind: f.Resource.Kind, Namespace: f.Resource.Namespace, Name: f.Resource.Name, Uid: f.Resource.UID},
			Explanation: f.Explanation,
			NextSteps:   f.NextSteps,
			Confidence:  pb.Confidence_CONFIDENCE_LOW,
		})
	}
	return resp, nil
}

var severities = map[string]pb.Severity{"info": pb.Severity_SEVERITY_INFO, "warning": pb.Severity_SEVERITY_WARNING, "critical": pb.Severity_SEVERITY_CRITICAL}

// evidenceOf rebuilds one object as the evidence K8G built it from: the
// status fields are the observation's JSON without ref, owners and labels
// (see extanalyzer.toObject).
func evidenceOf(o *pb.Object) (domain.Evidence, error) {
	fields := o.GetStatus().AsMap()
	r := o.GetRef()
	fields["ref"] = domain.ResourceRef{APIVersion: r.GetApiVersion(), Kind: r.GetKind(), Namespace: r.GetNamespace(), Name: r.GetName(), UID: r.GetUid()}
	var owners []domain.ResourceRef
	for _, w := range o.GetOwners() {
		owners = append(owners, domain.ResourceRef{APIVersion: w.GetApiVersion(), Kind: w.GetKind(), Namespace: w.GetNamespace(), Name: w.GetName(), UID: w.GetUid()})
	}
	fields["owners"] = owners
	fields["labels"] = o.GetHashedLabels()
	raw, err := json.Marshal(fields)
	if err != nil {
		return domain.Evidence{}, err
	}
	var obs domain.Observation
	if err := json.Unmarshal(raw, &obs); err != nil {
		return domain.Evidence{}, err
	}
	return domain.Evidence{ID: o.GetEvidenceId(), Observation: obs}, nil
}

// Routines answers which of the requested rules a learned routine explains
// at the requested time.
func (s *Server) Routines(_ context.Context, req *pb.RoutinesRequest) (*pb.RoutinesResponse, error) {
	resp := &pb.RoutinesResponse{}
	if req.GetProtocolVersion() != extanalyzer.ProtocolVersion || len(req.GetRules()) > 256 || req.GetAt() == nil {
		return resp, nil
	}
	st := s.current()
	at := req.GetAt().AsTime()
	for _, rule := range req.GetRules() {
		c := learn.Lookup(st.packs, rule, s.disabled, at)
		if c == nil {
			continue
		}
		resp.Contexts = append(resp.Contexts, &pb.RoutineContext{Rule: rule, Pack: c.Pack, Generation: uint32(c.Generation), Entry: c.Entry, Detail: c.Detail, Note: c.Note}) // #nosec G115 -- generations are at most 999999
	}
	return resp, nil
}
