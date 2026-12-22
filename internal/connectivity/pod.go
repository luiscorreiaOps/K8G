package connectivity

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// podProbeLogByteBudget bounds how much probe container log is read back.
// The payload prints one short line, so more than a few KB is anomalous.
const podProbeLogByteBudget = 64 << 10

// PodProbe implements planner.ExternalProbe by creating a short-lived probe
// Pod that runs the k8g image's hidden "probe-tcp" subcommand, reading the
// result from its log, and then deleting it (best effort). Unlike
// EphemeralProbe it leaves existing workloads unchanged, and unlike ExecProbe
// it needs no tools in the application image. It probes from the reference
// Pod's node, not from the reference Pod itself (see FormatPodQuery).
//
// The query is "namespace/referencePod->host:port". The limit argument is
// ignored; Query returns one result line.
type PodProbe struct {
	Clientset kubernetes.Interface
	// Image is the k8g image reference to run (normally the chart's
	// .Values.image). Required and never defaulted, so the probe never
	// depends on a third-party image.
	Image string
	// Timeout bounds Pod creation, polling for completion and the log
	// fetch. Zero means 60 seconds. The delete has its own 30s timeout.
	Timeout time.Duration
}

// FormatPodQuery builds the query string PodProbe.Query accepts.
// referencePod only supplies Spec.NodeName: the probe Pod runs on the same
// node with its own network namespace, labels and NetworkPolicies, so a
// result means "reachable from a Pod on this node", not "from this Pod".
func FormatPodQuery(namespace, referencePod, hostPort string) string {
	return namespace + "/" + referencePod + "->" + hostPort
}

func (p PodProbe) Query(ctx context.Context, query string, _ int) ([]string, error) {
	namespace, referencePod, hostPort, err := parsePodQuery(query)
	if err != nil {
		return nil, err
	}
	if p.Image == "" {
		return nil, fmt.Errorf("connectivity: PodProbe.Image is required")
	}
	host, port, err := SplitHostPort(hostPort)
	if err != nil {
		return nil, err
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ref, err := p.Clientset.CoreV1().Pods(namespace).Get(ctx, referencePod, metav1.GetOptions{})
	if err != nil {
		return []string{FormatResultLine(StatusError, "reference pod lookup failed: "+shortErr(err))}, nil
	}
	if ref.Spec.NodeName == "" {
		return []string{FormatResultLine(StatusError, "reference pod is not yet scheduled to a node")}, nil
	}

	runAsNonRoot := true
	runAsUser := int64(65532)
	allowEscalation := false
	readOnlyFS := true
	probe := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			GenerateName: "k8g-probe-",
			Namespace:    namespace,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "k8g",
				"k8g.io/connectivity-probe":    "true",
			},
		},
		Spec: corev1.PodSpec{
			RestartPolicy:                 corev1.RestartPolicyNever,
			NodeName:                      ref.Spec.NodeName,
			AutomountServiceAccountToken:  boolPtr(false),
			TerminationGracePeriodSeconds: int64Ptr(0),
			SecurityContext: &corev1.PodSecurityContext{
				RunAsNonRoot: &runAsNonRoot,
				RunAsUser:    &runAsUser,
			},
			Containers: []corev1.Container{{
				Name:    "probe",
				Image:   p.Image,
				Command: []string{"/k8g", "probe-tcp", host + ":" + port},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: &allowEscalation,
					ReadOnlyRootFilesystem:   &readOnlyFS,
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
			}},
		},
	}
	created, err := p.Clientset.CoreV1().Pods(namespace).Create(ctx, probe, metav1.CreateOptions{})
	if err != nil {
		return []string{FormatResultLine(StatusError, "probe pod create failed: "+shortErr(err))}, nil
	}
	defer func() {
		delCtx, delCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer delCancel()
		_ = p.Clientset.CoreV1().Pods(namespace).Delete(delCtx, created.Name, metav1.DeleteOptions{})
	}()

	phase, waitErr := waitForPodTerminal(ctx, p.Clientset, namespace, created.Name)
	if waitErr != nil {
		return []string{FormatResultLine(StatusError, "waiting for probe pod: "+shortErr(waitErr))}, nil
	}
	logs, logErr := fetchPodLog(ctx, p.Clientset, namespace, created.Name, "probe")
	if logErr != nil {
		return []string{FormatResultLine(StatusError, fmt.Sprintf("probe pod %s but log fetch failed: %s", strings.ToLower(string(phase)), shortErr(logErr)))}, nil
	}
	status, detail := ParseResultLine(logs)
	return []string{FormatResultLine(status, detail)}, nil
}

func parsePodQuery(query string) (namespace, referencePod, hostPort string, err error) {
	arrow := strings.Index(query, "->")
	if arrow < 0 {
		return "", "", "", fmt.Errorf("connectivity: malformed pod query %q, want namespace/referencePod->host:port", query)
	}
	target, hostPort := query[:arrow], query[arrow+2:]
	parts := strings.SplitN(target, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", fmt.Errorf("connectivity: malformed pod query %q, want namespace/referencePod->host:port", query)
	}
	return parts[0], parts[1], hostPort, nil
}

// waitForPodTerminal polls a Pod until it reaches Succeeded or Failed or ctx
// is done.
func waitForPodTerminal(ctx context.Context, clientset kubernetes.Interface, namespace, name string) (corev1.PodPhase, error) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		pod, err := clientset.CoreV1().Pods(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return "", err
		}
		switch pod.Status.Phase {
		case corev1.PodSucceeded, corev1.PodFailed:
			return pod.Status.Phase, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
		}
	}
}

func fetchPodLog(ctx context.Context, clientset kubernetes.Interface, namespace, name, container string) (string, error) {
	req := clientset.CoreV1().Pods(namespace).GetLogs(name, &corev1.PodLogOptions{Container: container})
	stream, err := req.Stream(ctx)
	if err != nil {
		return "", err
	}
	defer stream.Close()
	limited := io.LimitReader(stream, podProbeLogByteBudget)
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, limited); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func shortErr(err error) string {
	if apierrors.IsNotFound(err) {
		return "not found"
	}
	if apierrors.IsForbidden(err) {
		return "forbidden (RBAC)"
	}
	msg := err.Error()
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return msg
}

func boolPtr(b bool) *bool    { return &b }
func int64Ptr(i int64) *int64 { return &i }
