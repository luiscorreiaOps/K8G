package prometheus

import (
	"fmt"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/observability/podnames"
)

// TargetQuery builds the PromQL an investigation probe runs for one target's
// memory working set, portable across metric conventions: cAdvisor/kubelet
// labels (namespace, pod), pre-1.16 cAdvisor labels (pod_name), and
// OpenTelemetry series labeled k8s_namespace_name/k8s_pod_name (relabeled
// cAdvisor container_memory_working_set_bytes, or the kubeletstats
// receiver's k8s_pod_memory_working_set_bytes). The branches are joined
// with PromQL "or", so a convention a backend lacks contributes no series.
func TargetQuery(kind, namespace, name string) string {
	pod := podnames.Pattern(kind, name)
	branches := []string{
		fmt.Sprintf(`container_memory_working_set_bytes{namespace=%q,pod=~%q}`, namespace, pod),
		fmt.Sprintf(`container_memory_working_set_bytes{namespace=%q,pod_name=~%q}`, namespace, pod),
		fmt.Sprintf(`container_memory_working_set_bytes{k8s_namespace_name=%q,k8s_pod_name=~%q}`, namespace, pod),
		fmt.Sprintf(`k8s_pod_memory_working_set_bytes{k8s_namespace_name=%q,k8s_pod_name=~%q}`, namespace, pod),
	}
	return strings.Join(branches, " or ")
}
