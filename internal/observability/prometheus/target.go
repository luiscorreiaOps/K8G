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
	if kind != "Pod" {
		// Applications instrumented only with OpenTelemetry, whose metrics
		// reach Prometheus through the Collector's Prometheus exporter, carry
		// no Pod label: the service is named by job (exported_job after a
		// scrape that does not honor labels) or service_name, commonly the
		// workload's name. Their HTTP server request rate by status code is
		// the closest those metrics come to the target's health; the
		// "signal" label tells it apart from the memory series.
		for _, label := range []string{"exported_job", "job", "service_name"} {
			branches = append(branches, fmt.Sprintf(`label_replace(sum by (%s, http_status_code, http_response_status_code) (rate({__name__=~".*http_server_(request_)?duration(_milliseconds|_seconds)?_count", %s=%q}[5m])), "signal", "http-server-requests-per-second", "", "")`, label, label, name))
		}
	}
	return strings.Join(branches, " or ")
}
