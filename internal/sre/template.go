package sre

import (
	"fmt"
	"strings"
	"time"
)

// Template SLIs for one resource, the start of an SLO the user then
// reviews: 'k8g slo set --for' and the console's "track a resource"
// build them, and the declarations hold the queries in full, so what is
// measured is always readable and editable.
const (
	// TemplateAvailability reads kube-state-metrics from the declared
	// Prometheus: the share of desired replicas available (a Pod: the
	// share of samples it was Ready).
	TemplateAvailability = "availability"
	// TemplateIncidents reads the cases of --db: the share of time the
	// resource had no open incident.
	TemplateIncidents = "incidents"
)

// TemplateKinds are the kinds an availability template knows.
var TemplateKinds = []string{"Deployment", "StatefulSet", "DaemonSet", "Pod"}

// Template is what a template SLO is built from.
type Template struct {
	SLI       string
	Namespace string
	// Kind and Resource are the resource's kind and name; Kind is matched
	// without regard to case and written as in TemplateKinds.
	Kind, Resource string
	// Name is the SLO's name; empty is <resource>-<sli>.
	Name      string
	Objective float64
	Window    string
	// WatchedSince is when an incidents SLI starts counting (it must be
	// when K8G started recording this resource with --db); zero is now.
	WatchedSince time.Time
	// Cluster scopes an incidents SLI to one cluster's cases, when one
	// --db records several.
	Cluster string
	Now     time.Time
}

// TemplateSLO builds an SLO for one resource, checked like any other.
func TemplateSLO(t Template) (SLO, error) {
	kind := ""
	for _, k := range TemplateKinds {
		if strings.EqualFold(k, t.Kind) {
			kind = k
		}
	}
	if t.Namespace == "" || !dnsRE.MatchString(t.Namespace) {
		return SLO{}, fmt.Errorf("a template SLO needs the resource's namespace")
	}
	if !kindRE.MatchString("Pod/" + t.Resource) {
		return SLO{}, fmt.Errorf("%q is not a resource name", t.Resource)
	}
	s := SLO{Name: t.Name, Objective: t.Objective, Window: t.Window}
	if s.Window == "" {
		s.Window = "30d"
	}
	switch t.SLI {
	case TemplateAvailability:
		if kind == "" {
			return SLO{}, fmt.Errorf("an availability template knows %s; for another kind use incidents, or write the queries", strings.Join(TemplateKinds, ", "))
		}
		r, about := availabilityQueries(kind, t.Namespace, t.Resource)
		s.SLI.Ratio = r
		s.Description = about
		if s.Name == "" {
			s.Name = templateName(t.Resource, "availability")
		}
	case TemplateIncidents:
		if kind == "" {
			kind = CanonicalKind(t.Kind)
		}
		since := t.WatchedSince
		if since.IsZero() {
			since = t.Now
		}
		s.SLI.Incidents = &IncidentSLI{Cluster: t.Cluster, Namespace: t.Namespace, Resource: kind + "/" + t.Resource, WatchedSince: since.UTC().Truncate(time.Second).Format(time.RFC3339)}
		s.Description = "Time without an open incident on " + kind + "/" + t.Resource + " (cases of --db)"
		if s.Name == "" {
			s.Name = templateName(t.Resource, "incidents")
		}
	default:
		return SLO{}, fmt.Errorf("the template SLI is %s or %s", TemplateAvailability, TemplateIncidents)
	}
	s.Subject = &Subject{Namespace: t.Namespace, Resource: kind + "/" + t.Resource}
	if err := s.Validate(); err != nil {
		return SLO{}, err
	}
	return s, nil
}

// CanonicalKind capitalizes a kind typed in lower case (deployment).
func CanonicalKind(k string) string {
	for _, known := range []string{"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob", "Service", "Ingress", "Node", "PersistentVolumeClaim"} {
		if strings.EqualFold(k, known) {
			return known
		}
	}
	if k == "" {
		return k
	}
	return strings.ToUpper(k[:1]) + k[1:]
}

// templateName is name-suffix, cut to a valid declaration name.
func templateName(name, suffix string) string {
	room := 63 - len(suffix) - 1
	if len(name) > room {
		name = strings.TrimRight(name[:room], "-.")
	}
	return strings.ReplaceAll(name, ".", "-") + "-" + suffix
}

// availabilityQueries are the kube-state-metrics queries of one kind;
// names are DNS names, so they need no escaping in a label matcher.
func availabilityQueries(kind, ns, name string) (*RatioSLI, string) {
	sel := func(label string) string { return fmt.Sprintf(`{namespace=%q,%s=%q}`, ns, label, name) }
	sum := func(fn, metric, s string) string {
		return fmt.Sprintf("sum(%s(%s%s[%s]))", fn, metric, s, WindowPlaceholder)
	}
	switch kind {
	case "Deployment":
		s := sel("deployment")
		return &RatioSLI{Bad: sum("sum_over_time", "kube_deployment_status_replicas_unavailable", s), Total: sum("sum_over_time", "kube_deployment_spec_replicas", s), Step: "5m"},
			"Share of desired replicas available (kube-state-metrics)"
	case "StatefulSet":
		s := sel("statefulset")
		return &RatioSLI{Good: sum("sum_over_time", "kube_statefulset_status_replicas_ready", s), Total: sum("sum_over_time", "kube_statefulset_replicas", s), Step: "5m"},
			"Share of desired replicas ready (kube-state-metrics)"
	case "DaemonSet":
		s := sel("daemonset")
		return &RatioSLI{Bad: sum("sum_over_time", "kube_daemonset_status_number_unavailable", s), Total: sum("sum_over_time", "kube_daemonset_status_desired_number_scheduled", s), Step: "5m"},
			"Share of scheduled daemon Pods available (kube-state-metrics)"
	}
	s := fmt.Sprintf(`{namespace=%q,pod=%q,condition="true"}`, ns, name)
	return &RatioSLI{Good: sum("sum_over_time", "kube_pod_status_ready", s), Total: sum("count_over_time", "kube_pod_status_ready", s), Step: "5m"},
		"Share of samples the Pod was Ready (kube-state-metrics)"
}

// CheckResource refuses a namespace, kind or name Kubernetes would not
// accept, before it reaches a query, a template or the case store.
func CheckResource(namespace, kind, name string) error {
	if !dnsRE.MatchString(namespace) {
		return fmt.Errorf("%q is not a namespace", namespace)
	}
	if !kindRE.MatchString(kind + "/" + name) {
		return fmt.Errorf("%q is not a KIND/NAME", kind+"/"+name)
	}
	return nil
}
