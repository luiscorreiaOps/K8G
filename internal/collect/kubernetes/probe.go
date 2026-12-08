package kubernetes

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

type singleRead struct {
	next http.RoundTripper
	used atomic.Bool
}

func (t *singleRead) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet || t.used.Swap(true) {
		return nil, errors.New("target refresh request budget exhausted")
	}
	return t.next.RoundTrip(r)
}

// ProbeClient prevents client-go retries from issuing additional HTTP requests.
// Callers provide the already configured read-only client configuration.
func ProbeClient(cfg *rest.Config) (dynamic.Interface, error) {
	bounded := rest.CopyConfig(cfg)
	bounded.Wrap(func(next http.RoundTripper) http.RoundTripper { return &singleRead{next: next} })
	return dynamic.NewForConfig(bounded)
}

// Refresh performs exactly one named read against a compiled resource allowlist.
// Its evidence is separate from the baseline; recreation never replaces identity.
func Refresh(ctx context.Context, client dynamic.Interface, cluster string, baseline domain.Evidence) domain.Probe {
	ref := baseline.Observation.Ref
	result := domain.Probe{ID: "refresh-target-status", ReadOnly: true, Resource: ref, BaselineEvidenceRef: baseline.ID, Status: "invalid-target"}
	names := map[string]string{"v1/Pod": "pods", "apps/v1/Deployment": "deployments", "apps/v1/ReplicaSet": "replicasets", "apps/v1/StatefulSet": "statefulsets", "apps/v1/DaemonSet": "daemonsets", "v1/Service": "services", "v1/PersistentVolumeClaim": "persistentvolumeclaims", "discovery.k8s.io/v1/EndpointSlice": "endpointslices", "v1/Event": "events"}
	resource, ok := names[ref.APIVersion+"/"+ref.Kind]
	if !ok || ref.Cluster != cluster || ref.UID == "" || len(validation.IsDNS1123Label(ref.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(ref.Name)) != 0 || baseline.ID != evidence.Digest(baseline) {
		return result
	}
	if ctx.Err() != nil {
		result.Status = "cancelled"
		return result
	}
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	if err != nil {
		return result
	}
	obj, err := client.Resource(gv.WithResource(resource)).Namespace(ref.Namespace).Get(ctx, ref.Name, metav1.GetOptions{})
	if err != nil {
		result.Status = ErrorReason(err)
		return result
	}
	observed := Normalize(*obj, cluster)
	if observed.Ref.APIVersion != ref.APIVersion || observed.Ref.Kind != ref.Kind || observed.Ref.Namespace != ref.Namespace || observed.Ref.Name != ref.Name || observed.Ref.UID == "" {
		result.Status = "invalid-response"
		return result
	}
	now := time.Now().UTC()
	fresh := evidence.New(observed, now)
	b := domain.Bundle{SchemaVersion: domain.Version, Cluster: cluster, Namespace: ref.Namespace, CollectedAt: now, Evidence: []domain.Evidence{fresh}, Coverage: []domain.Coverage{{Resource: resource, Namespace: ref.Namespace, Status: "complete"}}}
	if evidence.Validate(b) != nil {
		result.Status = "invalid-response"
		return result
	}
	result.Evidence = &fresh
	if observed.Ref.UID != ref.UID {
		result.Status = "resource-recreated"
		return result
	}
	previous := baseline.Observation
	previous.Ref.ResourceVersion = ""
	observed.Ref.ResourceVersion = ""
	result.Status = "unchanged"
	if domain.Hash(previous) != domain.Hash(observed) {
		result.Status = "changed"
	}
	return result
}
