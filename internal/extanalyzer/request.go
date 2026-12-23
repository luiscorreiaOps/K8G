package extanalyzer

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	pb "github.com/luiscorreiaOps/K8G/internal/extanalyzer/analyzerpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// description is a validated DescribeResponse.
type description struct {
	version     string
	kinds       []*pb.ResourceKind
	labelKeys   []string
	maxFindings int
	// routines and learned are the "routines" and "learned-pack"
	// capabilities.
	routines, learned bool
}

func validateDescription(d *pb.DescribeResponse) (description, error) {
	if d == nil {
		return description{}, fail(reasonInvalidResponse, errors.New("empty describe response"))
	}
	speaks := false
	for _, v := range d.GetProtocolVersions() {
		speaks = speaks || v == ProtocolVersion
	}
	if !speaks {
		return description{}, fail(reasonProtocol, fmt.Errorf("analyzer speaks protocol versions [%s], K8G requires %s", sanitize(strings.Join(d.GetProtocolVersions(), ", "), 64), ProtocolVersion))
	}
	kinds := d.GetKinds()
	if len(kinds) == 0 || len(kinds) > maxKinds {
		return description{}, fail(reasonInvalidResponse, fmt.Errorf("analyzer must declare 1-%d resource kinds", maxKinds))
	}
	for _, k := range kinds {
		if k == nil || k.GetKind() == "" || strings.ContainsAny(k.GetKind()+k.GetGroup()+k.GetVersion(), "*/ ") {
			return description{}, fail(reasonInvalidResponse, errors.New("resource kinds must name a kind, without wildcards"))
		}
	}
	if len(d.GetLabelKeys()) > maxLabelKeys {
		return description{}, fail(reasonInvalidResponse, fmt.Errorf("analyzer may declare at most %d label keys", maxLabelKeys))
	}
	for _, k := range d.GetLabelKeys() {
		if !labelKeyRE.MatchString(k) {
			return description{}, fail(reasonInvalidResponse, errors.New("label keys must be valid Kubernetes label keys"))
		}
	}
	version := versionRE.ReplaceAllString(d.GetVersion(), "")
	if len(version) > maxVersion {
		version = version[:maxVersion]
	}
	if version == "" {
		version = "unknown"
	}
	out := description{version: version, kinds: kinds, labelKeys: d.GetLabelKeys(), maxFindings: int(d.GetMaxFindings())}
	for _, c := range d.GetCapabilities() {
		switch c {
		case CapabilityRoutines:
			out.routines = true
		case CapabilityLearnedPack:
			out.learned = true
		}
	}
	return out, nil
}

func splitAPIVersion(apiVersion string) (group, version string) {
	if g, v, ok := strings.Cut(apiVersion, "/"); ok {
		return g, v
	}
	return "", apiVersion
}

func kindMatches(k *pb.ResourceKind, group, version, kind string) bool {
	return k.GetKind() == kind && k.GetGroup() == group && (k.GetVersion() == "" || k.GetVersion() == version)
}

func (d description) wants(ref domain.ResourceRef) bool {
	group, version := splitAPIVersion(ref.APIVersion)
	for _, k := range d.kinds {
		if kindMatches(k, group, version, ref.Kind) {
			return true
		}
	}
	return false
}

// Scope describes the run to analyzers; see pb.Scope.
type Scope struct {
	// Target is the "kind/name" a diagnose or investigate run targets.
	Target string
}

// coverageStatusRank orders statuses from best to worst, so several
// coverage entries of one kind (one per namespace) report the worst.
var coverageStatusRank = map[pb.CoverageStatus]int{
	pb.CoverageStatus_COVERAGE_STATUS_COMPLETE:      0,
	pb.CoverageStatus_COVERAGE_STATUS_PARTIAL:       1,
	pb.CoverageStatus_COVERAGE_STATUS_UNAVAILABLE:   2,
	pb.CoverageStatus_COVERAGE_STATUS_FORBIDDEN:     3,
	pb.CoverageStatus_COVERAGE_STATUS_NOT_COLLECTED: 4,
}

// kindCoverage maps the bundle's coverage, recorded per listed resource
// ("apps/v1, Resource=deployments"), to one declared kind. The resource
// name is the kind's conventional plural, as the API server registers it
// for built-in kinds and as CRDs almost always do.
func kindCoverage(b domain.Bundle, k *pb.ResourceKind) *pb.KindCoverage {
	gvr, _ := meta.UnsafeGuessKindToResource(schema.GroupVersionKind{Group: k.GetGroup(), Version: k.GetVersion(), Kind: k.GetKind()})
	plural := gvr.Resource
	out := &pb.KindCoverage{Kind: k, Status: pb.CoverageStatus_COVERAGE_STATUS_NOT_COLLECTED}
	found := false
	for _, c := range b.Coverage {
		gv, resource, ok := strings.Cut(c.Resource, ", Resource=")
		if !ok || resource != plural {
			continue
		}
		group, version := splitAPIVersion(strings.TrimPrefix(gv, "/"))
		if group != k.GetGroup() || (k.GetVersion() != "" && version != k.GetVersion()) {
			continue
		}
		status := coverageStatus(c)
		if !found || coverageStatusRank[status] > coverageStatusRank[out.Status] {
			out.Status, out.Reason = status, c.Reason
		}
		found = true
	}
	if out.Status == pb.CoverageStatus_COVERAGE_STATUS_COMPLETE {
		out.Reason = ""
	}
	return out
}

func coverageStatus(c domain.Coverage) pb.CoverageStatus {
	if strings.HasSuffix(c.Reason, "access-denied") || strings.HasSuffix(c.Reason, "unauthenticated") {
		return pb.CoverageStatus_COVERAGE_STATUS_FORBIDDEN
	}
	switch c.Status {
	case "complete":
		return pb.CoverageStatus_COVERAGE_STATUS_COMPLETE
	case "partial":
		return pb.CoverageStatus_COVERAGE_STATUS_PARTIAL
	}
	return pb.CoverageStatus_COVERAGE_STATUS_UNAVAILABLE
}

// buildRequest returns the request for one analyzer and the evidence of
// every object it contains, by index. Only kinds the analyzer declared are
// included, with the bundle's minimization unchanged.
func buildRequest(b domain.Bundle, d description, timeout time.Duration, scope Scope) (*pb.AnalyzeRequest, []domain.Evidence, error) {
	req := &pb.AnalyzeRequest{
		ProtocolVersion: ProtocolVersion,
		TimeoutMs:       uint32(timeout / time.Millisecond), // #nosec G115 -- bounded by MaxTimeout
		Cluster:         b.Cluster,
		CollectedAt:     timestamppb.New(b.CollectedAt),
		Scope:           &pb.Scope{Namespace: b.Namespace, AllNamespaces: b.Namespace == "*", Target: scope.Target},
	}
	for _, k := range d.kinds {
		req.Coverage = append(req.Coverage, kindCoverage(b, k))
	}
	var sent []domain.Evidence
	for _, e := range b.Evidence {
		o := e.Observation
		if !d.wants(o.Ref) {
			continue
		}
		obj, err := toObject(e, d.labelKeys)
		if err != nil {
			return nil, nil, err
		}
		req.Objects = append(req.Objects, obj)
		sent = append(sent, e)
	}
	return req, sent, nil
}

func toRef(r domain.ResourceRef) *pb.ObjectRef {
	return &pb.ObjectRef{ApiVersion: r.APIVersion, Kind: r.Kind, Namespace: r.Namespace, Name: r.Name, Uid: r.UID}
}

func toObject(e domain.Evidence, labelKeys []string) (*pb.Object, error) {
	o := e.Observation
	obj := &pb.Object{EvidenceId: e.ID, Ref: toRef(o.Ref), HashedLabels: o.Labels}
	for _, owner := range o.Owners {
		obj.Owners = append(obj.Owners, toRef(owner))
	}
	for _, k := range labelKeys {
		if _, ok := o.Labels[domain.Hash(k)]; ok {
			obj.LabelKeysPresent = append(obj.LabelKeysPresent, k)
		}
	}
	sort.Strings(obj.LabelKeysPresent)
	// The remaining fields go through their bundle JSON form, so the
	// analyzer sees the same names and the same hashing as a bundle.
	raw, err := json.Marshal(o)
	if err != nil {
		return nil, err
	}
	fields := map[string]any{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	delete(fields, "ref")
	delete(fields, "owners")
	delete(fields, "labels")
	st, err := structpb.NewStruct(fields)
	if err != nil {
		return nil, err
	}
	obj.Status = st
	return obj, nil
}
