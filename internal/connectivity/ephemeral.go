package connectivity

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// EphemeralProbe implements planner.ExternalProbe by patching an ephemeral
// debug container directly onto the investigation's own target Pod (via the
// pods/ephemeralcontainers subresource) that runs this same k8g image's
// hidden "probe-tcp" subcommand, reads its one-line result from the
// container's own log, then returns. Unlike PodProbe, this tests
// reachability from literally inside the target Pod's own network
// namespace -- the most accurate of the three C2 mechanisms -- but at a
// real, inherent Kubernetes limitation that must be disclosed: an ephemeral
// container can NEVER be removed via the API once added. It persists in
// the target Pod's own spec and status (consuming a slot, visible in
// `kubectl describe`/`get pod -o yaml`) until that Pod itself is restarted
// or deleted by whatever already manages its lifecycle -- this mechanism
// has no cleanup step because none exists, unlike PodProbe's own
// best-effort delete of its throwaway Pod.
//
// Query must be formatted as "namespace/pod->host:port" (see
// FormatEphemeralQuery, which is FormatPodQuery under a mechanism-specific
// name since the query shape is identical). Limit is accepted to satisfy
// planner.ExternalProbe but ignored: this probe always returns exactly one
// result line.
type EphemeralProbe struct {
	Clientset kubernetes.Interface
	// Image is this exact k8g build's own pinned image reference --
	// required, never defaulted or guessed, for the same reason PodProbe
	// requires it.
	Image string
	// Timeout bounds patching the Pod, polling for the ephemeral
	// container's completion, and the log fetch. Zero means 60 seconds.
	Timeout time.Duration
}

// FormatEphemeralQuery builds the one query string EphemeralProbe.Query
// accepts: namespace/pod->host:port, identical in shape to FormatPodQuery
// (this mechanism targets the Pod itself, not a reference Pod on the same
// node), kept as its own name so call sites read as mechanism-specific.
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

// waitForEphemeralContainerTerminal polls the target Pod's own status until
// the named ephemeral container's status reports a Terminated state (the
// probe-tcp payload always exits promptly after printing its one result
// line, so this is never expected to be Running for long) or ctx is done.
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
