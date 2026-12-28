package kubernetes

import (
	"context"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

func engineDaemonSet(namespace, name string, args ...string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apps/v1", "kind": "DaemonSet",
		"metadata": map[string]any{"name": name, "namespace": namespace},
	}}
	containerArgs := make([]any, len(args))
	for i, a := range args {
		containerArgs[i] = a
	}
	_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"name": "agent", "image": "agent:1", "args": containerArgs}}, "spec", "template", "spec", "containers")
	return u
}

// TestEnforcementReadsCalicoWhereItsOperatorRunsIt pins that EKS with
// Calico installed by its operator (calico-node in calico-system, beside
// an aws-node without the policy agent) is not reported as unenforced,
// and that a calico-system that cannot be read leaves the verdict unknown.
func TestEnforcementReadsCalicoWhereItsOperatorRunsIt(t *testing.T) {
	awsNode := engineDaemonSet("kube-system", "aws-node", "--enable-network-policy=false")
	cases := []struct {
		name      string
		objects   []runtime.Object
		forbidden string
		want      string
		source    string
	}{
		{"aws-node alone", []runtime.Object{awsNode}, "", "not-enforced", "aws-node"},
		{"calico by its operator", []runtime.Object{awsNode, engineDaemonSet("calico-system", "calico-node")}, "", "enforced", "calico-system/calico-node"},
		{"calico-system unreadable", []runtime.Object{awsNode}, "calico-system", "unknown", "calico-system/calico-node could not be read"},
		{"policy agent on, bare flag", []runtime.Object{engineDaemonSet("kube-system", "aws-node", "--enable-network-policy")}, "", "enforced", "aws-node"},
		{"policy agent on, True", []runtime.Object{engineDaemonSet("kube-system", "aws-node", "--enable-network-policy=True")}, "", "enforced", "aws-node"},
		{"policy agent flag unparsable", []runtime.Object{engineDaemonSet("kube-system", "aws-node", "--enable-network-policy=maybe")}, "", "not-enforced", "aws-node"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{daemonSetsGVR: "DaemonSetList"}, tc.objects...)
			if tc.forbidden != "" {
				client.PrependReactor("get", "daemonsets", func(a k8stesting.Action) (bool, runtime.Object, error) {
					if a.GetNamespace() == tc.forbidden {
						return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "daemonsets"}, "calico-node", nil)
					}
					return false, nil, nil
				})
			}
			got := DetectNetworkPolicyEnforcement(context.Background(), client)
			if got.Status != tc.want || !strings.Contains(got.Source, tc.source) {
				t.Fatalf("got %+v, want %s from %q", got, tc.want, tc.source)
			}
		})
	}
}
