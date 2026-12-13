package remediation

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"
)

func podFixture(name, container, terminatedReason, previousReason string) *corev1.Pod {
	return &corev1.Pod{
		TypeMeta:   metav1.TypeMeta{Kind: "Pod", APIVersion: "v1"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "k8g-action-lab", Labels: map[string]string{"app": "scale-demo"}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name:                 container,
			State:                corev1.ContainerState{Terminated: reasonState(terminatedReason)},
			LastTerminationState: corev1.ContainerState{Terminated: reasonState(previousReason)},
		}}},
	}
}

func reasonState(reason string) *corev1.ContainerStateTerminated {
	if reason == "" {
		return nil
	}
	return &corev1.ContainerStateTerminated{Reason: reason}
}

func TestPodSelectorForMatchLabels(t *testing.T) {
	got := PodSelectorForMatchLabels(map[string]string{"app": "scale-demo"})
	if got != "app=scale-demo" {
		t.Fatalf("unexpected selector: %s", got)
	}
}

func TestBundleForTargetRoundTripsIntoBuildBumpMemoryLimit(t *testing.T) {
	d := deploymentFixture(t)
	now := time.Now().UTC()
	bundle, err := BundleForTarget(d, "Deployment", "lab", d.Namespace, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := actionplan.BuildBumpMemoryLimit(bundle, "Deployment", d.Name, "app", now); err != nil {
		t.Fatalf("BuildBumpMemoryLimit rejected BundleForTarget output: %v", err)
	}
}

func TestBundleForTargetRejectsUnsupportedKind(t *testing.T) {
	if _, err := BundleForTarget(&corev1.Pod{}, "Pod", "lab", "k8g-action-lab", time.Now().UTC()); err == nil {
		t.Fatal("expected error for unsupported kind")
	}
}

func TestDetectOOMKilledContainer(t *testing.T) {
	ctx := context.Background()
	const selector = "app=scale-demo"
	t.Run("none-qualifies", func(t *testing.T) {
		client := fake.NewSimpleClientset(podFixture("scale-demo-1", "app", "", ""))
		pod, container, err := DetectOOMKilledContainer(ctx, Clients{Verifier: client}, "k8g-action-lab", selector, "lab")
		if err != nil || pod != "" || container != "" {
			t.Fatalf("expected no hit, got pod=%q container=%q err=%v", pod, container, err)
		}
	})
	t.Run("current-termination", func(t *testing.T) {
		client := fake.NewSimpleClientset(podFixture("scale-demo-1", "app", "OOMKilled", ""))
		pod, container, err := DetectOOMKilledContainer(ctx, Clients{Verifier: client}, "k8g-action-lab", selector, "lab")
		if err != nil || pod != "scale-demo-1" || container != "app" {
			t.Fatalf("expected single hit, got pod=%q container=%q err=%v", pod, container, err)
		}
	})
	t.Run("previous-termination", func(t *testing.T) {
		client := fake.NewSimpleClientset(podFixture("scale-demo-1", "app", "", "OOMKilled"))
		pod, container, err := DetectOOMKilledContainer(ctx, Clients{Verifier: client}, "k8g-action-lab", selector, "lab")
		if err != nil || pod != "scale-demo-1" || container != "app" {
			t.Fatalf("expected single hit via lastState, got pod=%q container=%q err=%v", pod, container, err)
		}
	})
	t.Run("ambiguous-different-containers", func(t *testing.T) {
		client := fake.NewSimpleClientset(
			podFixture("scale-demo-1", "app", "OOMKilled", ""),
			podFixture("scale-demo-2", "sidecar", "OOMKilled", ""),
		)
		_, _, err := DetectOOMKilledContainer(ctx, Clients{Verifier: client}, "k8g-action-lab", selector, "lab")
		if err == nil {
			t.Fatal("expected ambiguity error across distinct containers")
		}
	})
	t.Run("ambiguous-same-container-multiple-pods", func(t *testing.T) {
		client := fake.NewSimpleClientset(
			podFixture("scale-demo-1", "app", "OOMKilled", ""),
			podFixture("scale-demo-2", "app", "OOMKilled", ""),
		)
		_, _, err := DetectOOMKilledContainer(ctx, Clients{Verifier: client}, "k8g-action-lab", selector, "lab")
		if err == nil {
			t.Fatal("expected ambiguity error across multiple pods")
		}
	})
	t.Run("empty-selector-rejected", func(t *testing.T) {
		client := fake.NewSimpleClientset()
		if _, _, err := DetectOOMKilledContainer(ctx, Clients{Verifier: client}, "k8g-action-lab", "", "lab"); err == nil {
			t.Fatal("expected error for empty pod selector")
		}
	})
}

func TestSuggestOperation(t *testing.T) {
	ctx := context.Background()
	const selector = "app=scale-demo"
	t.Run("suggests-bump-memory-limit", func(t *testing.T) {
		client := fake.NewSimpleClientset(podFixture("scale-demo-1", "app", "OOMKilled", ""))
		op, container, err := SuggestOperation(ctx, Clients{Verifier: client}, "k8g-action-lab", selector, "lab")
		if err != nil || op != "bump-memory-limit" || container != "app" {
			t.Fatalf("unexpected result op=%q container=%q err=%v", op, container, err)
		}
	})
	t.Run("nothing-to-suggest", func(t *testing.T) {
		client := fake.NewSimpleClientset(podFixture("scale-demo-1", "app", "", ""))
		op, container, err := SuggestOperation(ctx, Clients{Verifier: client}, "k8g-action-lab", selector, "lab")
		if err != nil || op != "" || container != "" {
			t.Fatalf("expected no suggestion, got op=%q container=%q err=%v", op, container, err)
		}
	})
	t.Run("propagates-ambiguity-error", func(t *testing.T) {
		client := fake.NewSimpleClientset(
			podFixture("scale-demo-1", "app", "OOMKilled", ""),
			podFixture("scale-demo-2", "sidecar", "OOMKilled", ""),
		)
		if _, _, err := SuggestOperation(ctx, Clients{Verifier: client}, "k8g-action-lab", selector, "lab"); err == nil {
			t.Fatal("expected ambiguity error to propagate")
		}
	})
}

func statefulSetFixture(t *testing.T) *appsv1.StatefulSet {
	t.Helper()
	raw, err := os.ReadFile("../../examples/lab/remediation.yaml")
	if err != nil {
		t.Fatal(err)
	}
	s := &appsv1.StatefulSet{}
	for _, doc := range strings.Split(string(raw), "\n---\n") {
		if strings.Contains(doc, "kind: StatefulSet\n") {
			if err := yaml.Unmarshal([]byte(doc), s); err != nil {
				t.Fatal(err)
			}
		}
	}
	return s
}

func TestBundleForTargetSupportsStatefulSet(t *testing.T) {
	s := statefulSetFixture(t)
	if s.Name == "" {
		t.Fatal("fixture did not load a StatefulSet")
	}
	if _, err := BundleForTarget(s, "StatefulSet", "lab", s.Namespace, time.Now().UTC()); err != nil {
		t.Fatalf("BundleForTarget rejected StatefulSet: %v", err)
	}
}
