package tempo

import (
	"fmt"

	"github.com/luiscorreiaOps/K8G/internal/observability/podnames"
)

// TargetQuery builds the TraceQL search an investigation probe runs for one
// target. A workload kind matches either its own k8sattributes attribute or
// any span whose Pod name belongs to it (podnames.Pattern), so
// pipelines that only record k8s.pod.name still match; a Pod matches its
// exact name; any other kind (e.g. a Service) matches resource.service.name,
// the one attribute every OpenTelemetry SDK sets, commonly named after the
// Kubernetes Service. A workload also matches resource.service.name equal to
// its name, so spans from SDKs exporting without the k8sattributes
// processor (no k8s.* attribute at all) are still found. Regex and "||" need
// TraceQL as shipped since Tempo 2.0.
func TargetQuery(kind, name string) string {
	switch attr := podnames.OTelAttribute(kind); attr {
	case "":
		return fmt.Sprintf(`{resource.service.name=%q}`, name)
	case "k8s.pod.name":
		return fmt.Sprintf(`{resource.k8s.pod.name=%q}`, name)
	default:
		return fmt.Sprintf(`{resource.%s=%q || resource.k8s.pod.name=~%q || resource.service.name=%q}`, attr, name, podnames.Pattern(kind, name), name)
	}
}
