package rightsize

import (
	"strings"

	"sigs.k8s.io/yaml"
)

// Patch is a preview of the recommended settings as a strategic merge
// patch of the workload's containers (containers merge by name). It is
// text for a person to review and apply through their own change process;
// K8G never applies it. A recommended "no CPU limit" where one is set now
// is written as cpu: null, which removes it. It is empty when nothing is
// recommended.
func Patch(r WorkloadReport) string {
	type resources struct {
		Requests map[string]any `json:"requests,omitempty"`
		Limits   map[string]any `json:"limits,omitempty"`
	}
	type container struct {
		Name      string    `json:"name"`
		Resources resources `json:"resources"`
	}
	var cs []container
	for _, c := range r.Containers {
		res := resources{Requests: map[string]any{}, Limits: map[string]any{}}
		for _, rec := range c.Recommendations {
			target := res.Requests
			if rec.Setting == "limit" {
				target = res.Limits
			}
			switch {
			case rec.Action == "set" && rec.Recommended != nil:
				target[rec.Resource] = rec.Recommended.Text
			case rec.Action == "none" && rec.Current != nil:
				target[rec.Resource] = nil
			}
		}
		if len(res.Requests) == 0 && len(res.Limits) == 0 {
			continue
		}
		cs = append(cs, container{Name: c.Name, Resources: res})
	}
	if len(cs) == 0 {
		return ""
	}
	doc := map[string]any{
		"apiVersion": "apps/v1",
		"kind":       r.Workload.Kind,
		"metadata":   map[string]any{"name": r.Workload.Name, "namespace": r.Workload.Namespace},
		"spec":       map[string]any{"template": map[string]any{"spec": map[string]any{"containers": cs}}},
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return ""
	}
	head := []string{
		"# K8G rightsize preview for " + r.Workload.Kind + " " + r.Workload.Namespace + "/" + r.Workload.Name + ": NOT applied.",
		"# A strategic merge patch; review the facts and confidence of each value first.",
	}
	if r.Autoscaling != nil && r.HPA != nil && r.Autoscaling.Advice == "tune-hpa" {
		head = append(head, "# The HPA's min/max/target are advised separately; they are not in this patch.")
	}
	return strings.Join(head, "\n") + "\n" + string(raw)
}
