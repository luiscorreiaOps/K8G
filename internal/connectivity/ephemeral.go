package connectivity

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// EphemeralProbe implements planner.ExternalProbe by adding an ephemeral
// container to the target Pod (pods/ephemeralcontainers subresource) that
// runs the k8g image's hidden "probe-tcp" subcommand, then reading the result
// from that container's log. It probes from inside the target Pod's network
// namespace, the most accurate of the three mechanisms.
//
// Kubernetes cannot remove an ephemeral container once added: it stays in
// the Pod's spec and status until the Pod is deleted, so there is no cleanup
// step.
//
// The query is "namespace/pod->host:port" (see FormatEphemeralQuery). The
// limit argument is ignored; Query returns one result line.
type EphemeralProbe struct {
	Clientset kubernetes.Interface
	// Image is the k8g image reference to run; required, never defaulted.
	Image string
	// Timeout bounds patching the Pod, polling for the ephemeral
	// container's completion, and the log fetch. Zero means 60 seconds.
	Timeout time.Duration
}

// FormatEphemeralQuery builds the query string EphemeralProbe.Query accepts.
// The shape matches FormatPodQuery, but here the Pod is the probe target
// itself.
func FormatEphemeralQuery(namespace, pod, hostPort string) string {
	return FormatPodQuery(namespace, pod, hostPort)
}

func (p EphemeralProbe) Query(ctx context.Context, query string, _ int) ([]string, error) {
	namespace, podName, hostPort, err := parsePodQuery(query)
	if err != nil {
		return nil, err
	}
	if p.Image == "" {
		return nil, fmt.Errorf("connectivity: EphemeralProbe.Image is required")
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

	target, err := p.Clientset.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return []string{FormatResultLine(StatusError, "target pod lookup failed: "+shortErr(err))}, nil
	}

	containerName := fmt.Sprintf("k8g-probe-%d", time.Now().UnixNano())
	allowEscalation := false
	readOnlyFS := true
	target.Spec.EphemeralContainers = append(target.Spec.EphemeralContainers, corev1.EphemeralContainer{
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name:    containerName,
			Image:   p.Image,
			Command: []string{"/k8g", "probe-tcp", host + ":" + port},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: &allowEscalation,
				ReadOnlyRootFilesystem:   &readOnlyFS,
				Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
		},
	})
	if _, err := p.Clientset.CoreV1().Pods(namespace).UpdateEphemeralContainers(ctx, podName, target, metav1.UpdateOptions{}); err != nil {
		return []string{FormatResultLine(StatusError, "ephemeral container patch failed: "+shortErr(err))}, nil
	}

	if err := waitForEphemeralContainerTerminal(ctx, p.Clientset, namespace, podName, containerName); err != nil {
		return []string{FormatResultLine(StatusError, "waiting for ephemeral container: "+shortErr(err))}, nil
	}
	logs, logErr := fetchPodLog(ctx, p.Clientset, namespace, podName, containerName)
	if logErr != nil {
		return []string{FormatResultLine(StatusError, "ephemeral container finished but log fetch failed: "+shortErr(logErr))}, nil
	}
	status, detail := ParseResultLine(logs)
	return []string{FormatResultLine(status, detail)}, nil
}

// waitForEphemeralContainerTerminal polls the Pod until the named ephemeral
// container is Terminated or ctx is done.
func waitForEphemeralContainerTerminal(ctx context.Context, clientset kubernetes.Interface, namespace, podName, containerName string) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		pod, err := clientset.CoreV1().Pods(namespace).Get(ctx, podName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		for _, cs := range pod.Status.EphemeralContainerStatuses {
			if cs.Name == containerName && cs.State.Terminated != nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
