package remediation

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
)

// oomPod is a Pod of the Deployment "web". terminated is the container's
// current termination reason; last its previous one, after which the
// container waits in back-off unless restartedAgo says it runs again.
func oomPod(name string, ready bool, terminated, last string) *corev1.Pod {
	return oomPodRestarted(name, ready, terminated, last, -1)
}

func oomPodRestarted(name string, ready bool, terminated, last string, restartedAgo time.Duration) *corev1.Pod {
	cs := corev1.ContainerStatus{Name: "app"}
	if terminated != "" {
		cs.State.Terminated = &corev1.ContainerStateTerminated{Reason: terminated}
	}
	if last != "" {
		finished := time.Now().Add(-time.Minute)
		if restartedAgo >= 0 {
			finished = time.Now().Add(-restartedAgo)
		}
		cs.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{Reason: last, FinishedAt: metav1.NewTime(finished)}
	}
	switch {
	case terminated != "":
	case ready || restartedAgo >= 0:
		cs.State.Running = &corev1.ContainerStateRunning{}
	case last != "":
		cs.State.Waiting = &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}
	default:
		cs.State.Waiting = &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff"}
	}
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	controller := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "lab", Labels: map[string]string{"app": "web", "pod-template-hash": "7c9d"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-7c9d", UID: "rs", Controller: &controller}}},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{cs}, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: status}}},
	}
}

// foreign makes pod another workload's Pod that carries the same labels.
func foreign(pod *corev1.Pod) *corev1.Pod {
	pod.OwnerReferences[0].Name = "web-canary-7c9d"
	return pod
}

// TestAnOOMDownWorkloadMayGetItsMemoryBumpAndNothingElse pins the one
// exception to the healthy-baseline rule: a memory bump that names its
// Pods may change a workload that is down, only when every Pod that is
// not Ready is down because the planned container was OOMKilled.
func TestAnOOMDownWorkloadMayGetItsMemoryBumpAndNothingElse(t *testing.T) {
	ctx := context.Background()
	two := int32(2)
	sel := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}}
	bump := actionplan.Plan{Operation: "bump-memory-limit", ContainerName: "app", PodSelector: "app=web"}
	unselected := bump
	unselected.PodSelector = ""
	scale := actionplan.Plan{Operation: "scale-up", PodSelector: "app=web"}
	other := &metav1.LabelSelector{MatchLabels: map[string]string{"app": "other"}}
	cases := []struct {
		name      string
		plan      actionplan.Plan
		selector  *metav1.LabelSelector
		ready     int32
		updated   int32
		pods      []runtime.Object
		wantError string
	}{
		{"healthy baseline", bump, sel, 2, 2, nil, ""},
		{"down by OOM", bump, sel, 1, 2, []runtime.Object{oomPod("a", true, "", ""), oomPod("b", false, "", "OOMKilled")}, ""},
		{"down by OOM, every Pod", bump, sel, 0, 2, []runtime.Object{oomPod("a", false, "OOMKilled", ""), oomPod("b", false, "", "OOMKilled")}, ""},
		{"plan names no Pods", unselected, sel, 1, 2, []runtime.Object{oomPod("b", false, "", "OOMKilled")}, "not fully available"},
		{"not a memory bump", scale, sel, 1, 2, []runtime.Object{oomPod("b", false, "", "OOMKilled")}, "not fully available"},
		{"another Pod down for another reason", bump, sel, 0, 2, []runtime.Object{oomPod("a", false, "", "OOMKilled"), oomPod("b", false, "", "")}, "other than an OOMKilled"},
		{"down but no OOM", bump, sel, 1, 2, []runtime.Object{oomPod("a", true, "", ""), oomPod("b", false, "Error", "")}, "other than an OOMKilled"},
		{"rollout in progress", bump, sel, 1, 1, []runtime.Object{oomPod("b", false, "", "OOMKilled")}, "not fully rolled out"},
		{"a replica missing, the other Ready after an old OOM", bump, sel, 1, 2, []runtime.Object{oomPodRestarted("a", true, "", "OOMKilled", 3*time.Hour)}, "not fully available"},
		{"a replica missing, the other down by OOM", bump, sel, 0, 2, []runtime.Object{oomPod("b", false, "", "OOMKilled")}, "missing ones are not explained"},
		{"restarted after an OOM and not Ready yet", bump, sel, 1, 2, []runtime.Object{oomPod("a", true, "", ""), oomPodRestarted("b", false, "", "OOMKilled", 2*time.Minute)}, ""},
		{"unready long after an old OOM", bump, sel, 1, 2, []runtime.Object{oomPod("a", true, "", ""), oomPodRestarted("b", false, "", "OOMKilled", time.Hour)}, "other than an OOMKilled"},
		{"another workload's Pod down for another reason", bump, sel, 1, 2, []runtime.Object{oomPod("a", true, "", ""), oomPod("b", false, "", "OOMKilled"), foreign(oomPod("x", false, "Error", ""))}, ""},
		{"another workload's OOM is not this one's", bump, sel, 1, 2, []runtime.Object{oomPod("a", true, "", ""), foreign(oomPod("x", false, "", "OOMKilled")), oomPod("b", false, "Error", "")}, "other than an OOMKilled"},
		{"only another workload is down by OOM", bump, sel, 1, 2, []runtime.Object{oomPod("a", true, "", ""), foreign(oomPod("x", false, "", "OOMKilled"))}, "not fully available"},
		{"selector changed", bump, other, 1, 2, []runtime.Object{oomPod("b", false, "", "OOMKilled")}, "does not match the live workload"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Clients{Verifier: fake.NewSimpleClientset(tc.pods...)}
			err := checkBaselineOrOOM(ctx, c, "lab", tc.plan, PodOwner{Kind: "Deployment", Name: "web"}, tc.selector, 3, 3, tc.ready, tc.ready, tc.updated, &two)
			if tc.wantError == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tc.wantError != "" && (err == nil || !strings.Contains(err.Error(), tc.wantError)) {
				t.Fatalf("got %v, want an error containing %q", err, tc.wantError)
			}
		})
	}
}

func TestOnlyAMemoryBumpPlanLetsTheVerifierListPods(t *testing.T) {
	for op, want := range map[string]string{"bump-memory-limit": "app=web", "restart": "", "scale-up": ""} {
		scope, err := ScopeForPlan(actionplan.Plan{Operation: op, PodSelector: "app=web"}, "node")
		if err != nil {
			t.Fatal(err)
		}
		if scope.PodSelector != want {
			t.Errorf("%s: scope PodSelector %q, want %q", op, scope.PodSelector, want)
		}
	}
}

// TestOwnsKeepsOnlyTheWorkloadsOwnPods pins how a Pod's owner is told
// without reading its ReplicaSet: by the controller reference alone.
func TestOwnsKeepsOnlyTheWorkloadsOwnPods(t *testing.T) {
	controller, notController := true, false
	pod := func(kind, name string, uid string, hash string, isController *bool) *corev1.Pod {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{}}}
		if hash != "" {
			p.Labels["pod-template-hash"] = hash
		}
		if kind != "" {
			p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: kind, Name: name, UID: types.UID(uid), Controller: isController}}
		}
		return p
	}
	deploy := PodOwner{Kind: "Deployment", Name: "web", UID: "d"}
	sts := PodOwner{Kind: "StatefulSet", Name: "db", UID: "s"}
	cases := []struct {
		name  string
		owner PodOwner
		pod   *corev1.Pod
		want  bool
	}{
		{"deployment's ReplicaSet", deploy, pod("ReplicaSet", "web-7c9d", "rs", "7c9d", &controller), true},
		{"ReplicaSet of another hash", deploy, pod("ReplicaSet", "web-7c9d", "rs", "1111", &controller), false},
		{"no template hash", deploy, pod("ReplicaSet", "web-", "rs", "", &controller), false},
		{"another deployment's ReplicaSet", deploy, pod("ReplicaSet", "web-canary-7c9d", "rs", "7c9d", &controller), false},
		{"owner that is not the controller", deploy, pod("ReplicaSet", "web-7c9d", "rs", "7c9d", &notController), false},
		{"bare Pod", deploy, pod("", "", "", "7c9d", nil), false},
		{"statefulset by UID", sts, pod("StatefulSet", "db", "s", "", &controller), true},
		{"recreated statefulset of the same name", sts, pod("StatefulSet", "db", "old", "", &controller), false},
		{"unknown kind", PodOwner{Kind: "Job", Name: "j"}, pod("Job", "j", "", "", &controller), false},
	}
	for _, tc := range cases {
		if got := tc.owner.owns(tc.pod); got != tc.want {
			t.Errorf("%s: owns = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestLivePodSelectorNamesOnlyAPlainSelector pins that a workload that
// selects with expressions, or selects nothing, gets no Pod selector, so
// its memory bump keeps the healthy-baseline rule.
func TestLivePodSelectorNamesOnlyAPlainSelector(t *testing.T) {
	ctx := context.Background()
	mk := func(name string, sel *metav1.LabelSelector) runtime.Object {
		return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "lab", UID: types.UID("uid-" + name)}, Spec: appsv1.DeploymentSpec{Selector: sel}}
	}
	c := Clients{Verifier: fake.NewSimpleClientset(
		mk("plain", &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web", "tier": "a"}}),
		mk("expr", &metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}, MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "x", Operator: metav1.LabelSelectorOpExists}}}),
		mk("none", nil),
	)}
	for name, want := range map[string]string{"plain": "app=web,tier=a", "expr": "", "none": ""} {
		got, owner, err := LivePodSelector(ctx, c, "lab", "Deployment", name)
		if err != nil || got != want || owner != (PodOwner{Kind: "Deployment", Name: name, UID: types.UID("uid-" + name)}) {
			t.Errorf("%s: selector %q owner %+v err %v, want %q", name, got, owner, err, want)
		}
	}
	if _, _, err := LivePodSelector(ctx, c, "lab", "Deployment", "missing"); err == nil {
		t.Error("a missing workload gave no error")
	}
}
