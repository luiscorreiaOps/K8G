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

func TestFormatPodQueryRoundTrips(t *testing.T) {
	query := FormatPodQuery("default", "my-pod", "10.0.0.5:5432")
	ns, pod, hostPort, err := parsePodQuery(query)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ns != "default" || pod != "my-pod" || hostPort != "10.0.0.5:5432" {
		t.Fatalf("got ns=%q pod=%q hostPort=%q", ns, pod, hostPort)
	}
}

func TestParsePodQueryRejectsMissingArrow(t *testing.T) {
	if _, _, _, err := parsePodQuery("default/my-pod"); err == nil {
		t.Fatal("expected error for missing ->")
	}
}

func TestParsePodQueryRejectsMissingParts(t *testing.T) {
	cases := []string{
		"default->10.0.0.5:5432",
		"/->10.0.0.5:5432",
		"my-pod->10.0.0.5:5432",
	}
	for _, c := range cases {
		if _, _, _, err := parsePodQuery(c); err == nil {
			t.Fatalf("expected error for query %q", c)
		}
	}
}

func TestPodProbeQueryRejectsMalformedQueryBeforeAnyNetworkCall(t *testing.T) {
	p := PodProbe{} // no Clientset/Image: must error before using either
	if _, err := p.Query(context.Background(), "not-a-valid-query", 1); err == nil {
		t.Fatal("expected error for malformed query")
	}
}

func TestPodProbeQueryRequiresImage(t *testing.T) {
	p := PodProbe{Clientset: fake.NewSimpleClientset()} // no Image set
	query := FormatPodQuery("default", "my-pod", "10.0.0.5:5432")
	if _, err := p.Query(context.Background(), query, 1); err == nil {
		t.Fatal("expected error for missing Image")
	}
}

func TestPodProbeQueryRejectsMalformedHostPortBeforeAnyNetworkCall(t *testing.T) {
	p := PodProbe{Image: "k8g:test"} // no Clientset: must error before using it
	query := FormatPodQuery("default", "my-pod", "not-a-host-port")
	if _, err := p.Query(context.Background(), query, 1); err == nil {
		t.Fatal("expected error for malformed host:port")
	}
}

func TestPodProbeQueryReportsErrorWhenReferencePodNotFound(t *testing.T) {
	p := PodProbe{
		Clientset: fake.NewSimpleClientset(),
		Image:     "k8g:test",
		Timeout:   time.Second,
	}
	query := FormatPodQuery("default", "missing-pod", "10.0.0.5:5432")
	lines, err := p.Query(context.Background(), query, 1)
	if err != nil {
		t.Fatalf("unexpected Go error (should be a result line instead): %v", err)
	}
	status, detail := ParseResultLine(strings.Join(lines, "\n"))
	if status != StatusError {
		t.Fatalf("got status=%q detail=%q, want error", status, detail)
	}
}

func TestPodProbeQueryReportsErrorWhenReferencePodNotScheduled(t *testing.T) {
	refPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "my-pod", Namespace: "default"},
		Spec:       corev1.PodSpec{}, // NodeName left empty: not yet scheduled
	}
	p := PodProbe{
		Clientset: fake.NewSimpleClientset(refPod),
		Image:     "k8g:test",
		Timeout:   time.Second,
	}
	query := FormatPodQuery("default", "my-pod", "10.0.0.5:5432")
	lines, err := p.Query(context.Background(), query, 1)
	if err != nil {
		t.Fatalf("unexpected Go error (should be a result line instead): %v", err)
	}
	status, detail := ParseResultLine(strings.Join(lines, "\n"))
	if status != StatusError || !strings.Contains(detail, "not yet scheduled") {
		t.Fatalf("got status=%q detail=%q, want error mentioning scheduling", status, detail)
	}
}

func TestPodProbeQueryTimesOutWaitingForProbePodCompletion(t *testing.T) {
	// The fake clientset never actually runs any container, so a freshly
	// created probe Pod never reaches a terminal phase on its own -- this
	// exercises the real create/poll/best-effort-delete lifecycle against
	// the real client-go fake API semantics, bounded by a short Timeout so
	// the test itself stays fast.
	refPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "my-pod", Namespace: "default"},
		Spec:       corev1.PodSpec{NodeName: "node-1"},
	}
	clientset := fake.NewSimpleClientset(refPod)
	p := PodProbe{
		Clientset: clientset,
		Image:     "k8g:test",
		Timeout:   300 * time.Millisecond,
	}
	query := FormatPodQuery("default", "my-pod", "10.0.0.5:5432")
	lines, err := p.Query(context.Background(), query, 1)
	if err != nil {
		t.Fatalf("unexpected Go error (should be a result line instead): %v", err)
	}
	status, detail := ParseResultLine(strings.Join(lines, "\n"))
	if status != StatusError || !strings.Contains(detail, "waiting for probe pod") {
		t.Fatalf("got status=%q detail=%q, want error mentioning waiting for probe pod", status, detail)
	}

	pods, err := clientset.CoreV1().Pods("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list pods: %v", err)
	}
	for _, pod := range pods.Items {
		if pod.Name != "my-pod" {
			t.Fatalf("probe pod %q was not cleaned up after timeout", pod.Name)
		}
	}
}
