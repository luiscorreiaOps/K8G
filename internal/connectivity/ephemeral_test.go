package connectivity

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestFormatEphemeralQueryRoundTrips(t *testing.T) {
	query := FormatEphemeralQuery("default", "my-pod", "10.0.0.5:5432")
	ns, pod, hostPort, err := parsePodQuery(query)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ns != "default" || pod != "my-pod" || hostPort != "10.0.0.5:5432" {
		t.Fatalf("got ns=%q pod=%q hostPort=%q", ns, pod, hostPort)
	}
}

func TestEphemeralProbeQueryRejectsMalformedQueryBeforeAnyNetworkCall(t *testing.T) {
	p := EphemeralProbe{} // no Clientset/Image: must error before using either
	if _, err := p.Query(context.Background(), "not-a-valid-query", 1); err == nil {
		t.Fatal("expected error for malformed query")
	}
}

func TestEphemeralProbeQueryRequiresImage(t *testing.T) {
	p := EphemeralProbe{Clientset: fake.NewSimpleClientset()} // no Image set
	query := FormatEphemeralQuery("default", "my-pod", "10.0.0.5:5432")
	if _, err := p.Query(context.Background(), query, 1); err == nil {
		t.Fatal("expected error for missing Image")
	}
}

func TestEphemeralProbeQueryRejectsMalformedHostPortBeforeAnyNetworkCall(t *testing.T) {
	p := EphemeralProbe{Image: "k8g:test"} // no Clientset: must error before using it
	query := FormatEphemeralQuery("default", "my-pod", "not-a-host-port")
	if _, err := p.Query(context.Background(), query, 1); err == nil {
		t.Fatal("expected error for malformed host:port")
	}
}

func TestEphemeralProbeQueryReportsErrorWhenTargetPodNotFound(t *testing.T) {
	p := EphemeralProbe{
		Clientset: fake.NewSimpleClientset(),
		Image:     "k8g:test",
		Timeout:   time.Second,
	}
	query := FormatEphemeralQuery("default", "missing-pod", "10.0.0.5:5432")
	lines, err := p.Query(context.Background(), query, 1)
	if err != nil {
		t.Fatalf("unexpected Go error (should be a result line instead): %v", err)
	}
	status, detail := ParseResultLine(strings.Join(lines, "\n"))
	if status != StatusError {
		t.Fatalf("got status=%q detail=%q, want error", status, detail)
	}
}

func TestEphemeralProbeQueryTimesOutWaitingForContainerCompletion(t *testing.T) {
	// The fake clientset never actually runs any container, so the patched
	// ephemeral container's status never reaches Terminated on its own --
	// this exercises the real get/patch/poll lifecycle against the real
	// client-go fake API semantics, bounded by a short Timeout so the test
	// itself stays fast.
	targetPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "my-pod", Namespace: "default"},
	}
	clientset := fake.NewSimpleClientset(targetPod)
	p := EphemeralProbe{
		Clientset: clientset,
		Image:     "k8g:test",
		Timeout:   300 * time.Millisecond,
	}
	query := FormatEphemeralQuery("default", "my-pod", "10.0.0.5:5432")
	lines, err := p.Query(context.Background(), query, 1)
	if err != nil {
		t.Fatalf("unexpected Go error (should be a result line instead): %v", err)
	}
	status, detail := ParseResultLine(strings.Join(lines, "\n"))
	if status != StatusError || !strings.Contains(detail, "waiting for ephemeral container") {
		t.Fatalf("got status=%q detail=%q, want error mentioning waiting for ephemeral container", status, detail)
	}

	pod, getErr := clientset.CoreV1().Pods("default").Get(context.Background(), "my-pod", metav1.GetOptions{})
	if getErr != nil {
		t.Fatalf("get pod: %v", getErr)
	}
	if len(pod.Spec.EphemeralContainers) != 1 {
		t.Fatalf("expected exactly one ephemeral container patched onto the target pod, got %d", len(pod.Spec.EphemeralContainers))
	}
}
