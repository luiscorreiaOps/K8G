package kubernetes

import (
	"sort"
	"strings"
	"time"

	"github.com/coredns/caddy/caddyfile"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func str(m map[string]any, p ...string) string {
	s, _, _ := unstructured.NestedString(m, p...)
	return evidence.Safe(s)
}
func integer(m map[string]any, p ...string) int64 {
	n, _, _ := unstructured.NestedInt64(m, p...)
	return n
}
func objects(m map[string]any, p ...string) []any {
	v, _, _ := unstructured.NestedSlice(m, p...)
	return v
}
func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }
func stringSlice(m map[string]any, p ...string) []string {
	s, _, _ := unstructured.NestedStringSlice(m, p...)
	return s
}
func hashedMap(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[domain.Hash(k)] = domain.Hash(v)
	}
	return out
}
func optionalInteger(m map[string]any, p ...string) *int64 {
	n, found, err := unstructured.NestedInt64(m, p...)
	if err != nil || !found {
		return nil
	}
	return &n
}

// hpaResourceMetrics reads an autoscaling/v2 HorizontalPodAutoscaler's
// spec.metrics[] and status.currentMetrics[], keeping only type: Resource
// entries (see domain.HPAResourceMetric for why Pods/Object/External are
// excluded), and pairs each one's target with its current value by
// resource name -- the two lists are independently ordered/sized (a
// metric freshly added to spec, or one the controller hasn't reported a
// current value for yet, appears in only one of them) so they cannot be
// zipped index-wise.
func hpaResourceMetrics(m map[string]any) []domain.HPAResourceMetric {
	byResource := map[string]*domain.HPAResourceMetric{}
	var order []string
	get := func(resource string) *domain.HPAResourceMetric {
		hrm, ok := byResource[resource]
		if !ok {
			hrm = &domain.HPAResourceMetric{Resource: resource}
			byResource[resource] = hrm
			order = append(order, resource)
		}
		return hrm
	}
	for _, v := range objects(m, "spec", "metrics") {
		spec := asMap(v)
		if str(spec, "type") != "Resource" {
			continue
		}
		res := asMap(spec["resource"])
		name := str(res, "name")
		if name == "" {
			continue
		}
		hrm := get(name)
		hrm.TargetType = str(res, "target", "type")
		hrm.TargetAverageUtilization = optionalInteger(res, "target", "averageUtilization")
		hrm.TargetAverageValue = str(res, "target", "averageValue")
	}
	for _, v := range objects(m, "status", "currentMetrics") {
		status := asMap(v)
		if str(status, "type") != "Resource" {
			continue
		}
		res := asMap(status["resource"])
		name := str(res, "name")
		if name == "" {
			continue
		}
		hrm := get(name)
		hrm.CurrentAverageUtilization = optionalInteger(res, "current", "averageUtilization")
		hrm.CurrentAverageValue = str(res, "current", "averageValue")
	}
	if len(order) == 0 {
		return nil
	}
	out := make([]domain.HPAResourceMetric, 0, len(order))
	for _, name := range order {
		out = append(out, *byResource[name])
	}
	return out
}

// templateContainers reads spec.template.spec.containers[].livenessProbe and
// .resources.limits.memory for a Deployment/StatefulSet/DaemonSet -- the
// workload's own DESIRED template, not any one live Pod instance's current
// status (which may lag a rollout, or simply not exist yet). Only Name,
// MemoryLimit and the three LivenessProbe* fields are populated (Waiting/
// Terminated/Restarts describe a live Pod's own runtime state, meaningless
// at the template level) -- used by internal/remediation's "fix-probe" and
// "bump-memory-limit" typed operations to verify their own baseline
// precondition directly against the same object they patch, the same "test
// the exact field it is about to change" discipline scale/restart already
// apply.
// riskySecurityContext applies the exact same hostNetwork/hostPID/
// hostIPC/hostPath-volume/privileged/dangerous-added-capability checks a
// bare Pod's own spec gets, to whatever map sits at podSpecPath --
// "spec" for a Pod, "spec", "template", "spec" for a Deployment/
// StatefulSet/DaemonSet's pod template. Without this, editing a
// controller's OWN pod template to add one of these was invisible to
// internal/guardian.Detect until a new, actually-risky Pod eventually
// rolled out (which might never happen at all -- 0 replicas, a paused
// or stuck rollout -- while the dangerous template already sat
// declared and ready to spawn one the moment it could).
func riskySecurityContext(m map[string]any, podSpecPath ...string) bool {
	hostNS, _, _ := unstructured.NestedBool(m, append(append([]string{}, podSpecPath...), "hostNetwork")...)
	hostPID, _, _ := unstructured.NestedBool(m, append(append([]string{}, podSpecPath...), "hostPID")...)
	hostIPC, _, _ := unstructured.NestedBool(m, append(append([]string{}, podSpecPath...), "hostIPC")...)
	if hostNS || hostPID || hostIPC {
		return true
	}
	for _, v := range objects(m, append(append([]string{}, podSpecPath...), "volumes")...) {
		if _, ok := asMap(v)["hostPath"]; ok {
			return true
		}
	}
	for _, field := range []string{"containers", "initContainers"} {
		for _, v := range objects(m, append(append([]string{}, podSpecPath...), field)...) {
			c := asMap(v)
			privileged, _, _ := unstructured.NestedBool(c, "securityContext", "privileged")
			if privileged {
				return true
			}
			for _, cap := range objects(c, "securityContext", "capabilities", "add") {
				if s, ok := cap.(string); ok && (s == "ALL" || s == "SYS_ADMIN" || s == "NET_ADMIN") {
					return true
				}
			}
		}
	}
	return false
}

func templateContainers(m map[string]any) []domain.Container {
	var out []domain.Container
	for _, v := range objects(m, "spec", "template", "spec", "containers") {
		c := asMap(v)
		name := str(c, "name")
		cont := domain.Container{Name: name, MemoryLimit: str(c, "resources", "limits", "memory")}
		if lp, ok := c["livenessProbe"]; ok {
			p := asMap(lp)
			cont.LivenessProbeFailureThreshold = int32(integer(p, "failureThreshold"))
			cont.LivenessProbePeriodSeconds = int32(integer(p, "periodSeconds"))
			cont.LivenessProbeInitialDelaySeconds = int32(integer(p, "initialDelaySeconds"))
		}
		out = append(out, cont)
	}
	return out
}
func Normalize(u unstructured.Unstructured, cluster string) domain.Observation {
	m := u.Object
	r := domain.ResourceRef{Cluster: cluster, APIVersion: u.GetAPIVersion(), Kind: u.GetKind(), Namespace: evidence.Safe(u.GetNamespace()), Name: evidence.Safe(u.GetName()), UID: string(u.GetUID()), ResourceVersion: u.GetResourceVersion()}
	o := domain.Observation{Ref: r, Labels: hashedMap(u.GetLabels()), Generation: u.GetGeneration(), ObservedGeneration: integer(m, "status", "observedGeneration")}
	if ts := u.GetCreationTimestamp(); !ts.IsZero() {
		o.CreatedAt = ts.Time.UTC().Format(time.RFC3339)
	}
	for _, owner := range u.GetOwnerReferences() {
		o.Owners = append(o.Owners, domain.ResourceRef{Cluster: cluster, APIVersion: owner.APIVersion, Kind: owner.Kind, Namespace: r.Namespace, Name: owner.Name, UID: string(owner.UID)})
	}
	for _, v := range objects(m, "status", "conditions") {
		c := asMap(v)
		o.Conditions = append(o.Conditions, domain.Condition{Type: str(c, "type"), Status: str(c, "status"), Reason: str(c, "reason"), LastTransitionTime: str(c, "lastTransitionTime")})
	}
	switch r.Kind {
	case "Pod":
		o.Phase = str(m, "status", "phase")
		o.Node = str(m, "spec", "nodeName")
		o.ServiceAccountName = str(m, "spec", "serviceAccountName")
		o.RiskySecurityContext = riskySecurityContext(m, "spec")
		pvcNames := map[string]bool{}
		for _, v := range objects(m, "spec", "volumes") {
			if name := str(asMap(v), "persistentVolumeClaim", "claimName"); name != "" {
				pvcNames[name] = true
			}
		}
		for name := range pvcNames {
			o.PVCNames = append(o.PVCNames, name)
		}
		sort.Strings(o.PVCNames)
		limits := map[string]string{}
		cpuRequests := map[string]string{}
		memRequests := map[string]string{}
		type probeSpec struct{ failureThreshold, periodSeconds, initialDelaySeconds int64 }
		livenessProbes := map[string]probeSpec{}
		for _, field := range []string{"containers", "initContainers"} {
			for _, v := range objects(m, "spec", field) {
				c := asMap(v)
				name := str(c, "name")
				limits[name] = str(c, "resources", "limits", "memory")
				cpuRequests[name] = str(c, "resources", "requests", "cpu")
				memRequests[name] = str(c, "resources", "requests", "memory")
				if lp, ok := c["livenessProbe"]; ok {
					p := asMap(lp)
					livenessProbes[name] = probeSpec{integer(p, "failureThreshold"), integer(p, "periodSeconds"), integer(p, "initialDelaySeconds")}
				}
			}
		}
		for _, field := range []string{"containerStatuses", "initContainerStatuses"} {
			for _, v := range objects(m, "status", field) {
				c := asMap(v)
				name := str(c, "name")
				lp := livenessProbes[name]
				ready := ""
				if v, found, _ := unstructured.NestedBool(c, "ready"); found {
					if v {
						ready = "True"
					} else {
						ready = "False"
					}
				}
				o.Containers = append(o.Containers, domain.Container{Name: name, Waiting: str(c, "state", "waiting", "reason"), Terminated: str(c, "state", "terminated", "reason"), PreviousTermination: str(c, "lastState", "terminated", "reason"), Restarts: int32(integer(c, "restartCount")), MemoryLimit: limits[name], Ready: ready, LivenessProbeFailureThreshold: int32(lp.failureThreshold), LivenessProbePeriodSeconds: int32(lp.periodSeconds), LivenessProbeInitialDelaySeconds: int32(lp.initialDelaySeconds), IsInit: field == "initContainerStatuses", CPURequest: cpuRequests[name], MemoryRequest: memRequests[name]})
			}
		}
	case "Deployment", "StatefulSet", "ReplicaSet":
		o.Desired = 1
		if n, ok, _ := unstructured.NestedInt64(m, "spec", "replicas"); ok {
			o.Desired = n
		}
		o.Available = integer(m, "status", "availableReplicas")
		o.CreatedReplicas = integer(m, "status", "replicas")
		o.UpdatedReplicas = integer(m, "status", "updatedReplicas")
		o.Containers = templateContainers(m)
		o.RiskySecurityContext = riskySecurityContext(m, "spec", "template", "spec")
		if r.Kind == "StatefulSet" {
			o.CurrentRevision = str(m, "status", "currentRevision")
			o.UpdateRevision = str(m, "status", "updateRevision")
		}
	case "DaemonSet":
		o.Desired = integer(m, "status", "desiredNumberScheduled")
		o.Available = integer(m, "status", "numberAvailable")
		o.UpdatedReplicas = integer(m, "status", "updatedNumberScheduled")
		o.Misscheduled = integer(m, "status", "numberMisscheduled")
		o.Containers = templateContainers(m)
		o.RiskySecurityContext = riskySecurityContext(m, "spec", "template", "spec")
	case "Service":
		sel, _, _ := unstructured.NestedStringMap(m, "spec", "selector")
		o.Selector = hashedMap(sel)
		o.ServiceType = str(m, "spec", "type")
		o.ServiceClusterIP = str(m, "spec", "clusterIP")
	case "ConfigMap":
		// Only the one specifically-named "coredns" ConfigMap is ever
		// parsed (see domain.Observation.CoreDNSForwardTargets's own doc
		// comment) -- this project never lists or interprets arbitrary
		// ConfigMaps, so an unrelated ConfigMap reaching Normalize (e.g.
		// if this function were ever reused elsewhere) is simply left
		// with no derived fields at all.
		if u.GetName() == "coredns" {
			o.CoreDNSForwardTargets = coreDNSForwardTargets(m)
		}
	case "NetworkPolicy":
		sel, _, _ := unstructured.NestedStringMap(m, "spec", "podSelector", "matchLabels")
		o.Selector = hashedMap(sel)
		types, _, _ := unstructured.NestedStringSlice(m, "spec", "policyTypes")
		o.NetPolPolicyTypes = types
		egress := objects(m, "spec", "egress")
		o.NetPolEgressRuleCount = int64(len(egress))
		for _, v := range egress {
			rule := asMap(v)
			ports, hasPorts, _ := unstructured.NestedSlice(rule, "ports")
			if !hasPorts || len(ports) == 0 {
				// No ports restriction on this rule at all: it allows
				// every port (including 53) to whatever it targets.
				o.NetPolEgressMayAllowDNS = true
				continue
			}
			for _, pv := range ports {
				p := asMap(pv)
				proto := str(p, "protocol")
				if proto == "" {
					proto = "TCP"
				}
				if proto != "TCP" && proto != "UDP" {
					continue
				}
				portRaw, has := p["port"]
				if !has {
					// Protocol restricted but no port restricted: every
					// port of this protocol is allowed, including 53.
					o.NetPolEgressMayAllowDNS = true
					continue
				}
				switch pv := portRaw.(type) {
				case int64:
					if pv == 53 {
						o.NetPolEgressMayAllowDNS = true
					}
				case float64:
					if pv == 53 {
						o.NetPolEgressMayAllowDNS = true
					}
				case string:
					if pv == "53" {
						o.NetPolEgressMayAllowDNS = true
					}
				}
			}
		}
	case "RoleBinding", "ClusterRoleBinding":
		o.RoleRefKind = str(m, "roleRef", "kind")
		o.RoleRefName = str(m, "roleRef", "name")
		for _, v := range objects(m, "subjects") {
			s := asMap(v)
			o.Subjects = append(o.Subjects, domain.Subject{Kind: str(s, "kind"), Name: str(s, "name"), Namespace: str(s, "namespace")})
		}
	case "Role", "ClusterRole":
		for _, v := range objects(m, "rules") {
			r := asMap(v)
			o.Rules = append(o.Rules, domain.PolicyRule{APIGroups: stringSlice(r, "apiGroups"), Resources: stringSlice(r, "resources"), ResourceNames: stringSlice(r, "resourceNames"), Verbs: stringSlice(r, "verbs")})
		}
	case "EndpointSlice":
		o.ServiceName = evidence.Safe(u.GetLabels()["kubernetes.io/service-name"])
		for _, v := range objects(m, "endpoints") {
			e := asMap(v)
			ready, found, _ := unstructured.NestedBool(e, "conditions", "ready")
			if !found || ready {
				o.ReadyEndpoints++
			}
		}
	case "ResourceQuota":
		if hard, ok, _ := unstructured.NestedStringMap(m, "status", "hard"); ok {
			o.QuotaHard = hard
		}
		if used, ok, _ := unstructured.NestedStringMap(m, "status", "used"); ok {
			o.QuotaUsed = used
		}
	case "Node":
		unschedulable, _, _ := unstructured.NestedBool(m, "spec", "unschedulable")
		o.NodeUnschedulable = unschedulable
		for _, v := range objects(m, "spec", "taints") {
			if key := str(asMap(v), "key"); key != "" {
				o.NodeTaints = append(o.NodeTaints, key)
			}
		}
		sort.Strings(o.NodeTaints)
	case "Certificate":
		o.CertNotAfter = str(m, "status", "notAfter")
		o.CertNotBefore = str(m, "status", "notBefore")
	case "DataplaneInsight":
		o.KumaMTLSCertExpiration = str(m, "status", "mTLS", "certificateExpirationTime")
		// subscriptions[] is append-only (one entry per xDS connect to
		// the control plane) -- the last entry is the sidecar's current
		// or most recent subscription; its own disconnectTime is only
		// ever set once that specific connection has dropped.
		if subs := objects(m, "status", "subscriptions"); len(subs) > 0 {
			o.KumaDataplaneDisconnectedAt = str(asMap(subs[len(subs)-1]), "disconnectTime")
		}
	case "PodDisruptionBudget":
		o.PDBDisruptionsAllowed = integer(m, "status", "disruptionsAllowed")
		o.PDBExpectedPods = integer(m, "status", "expectedPods")
		o.PDBCurrentHealthy = integer(m, "status", "currentHealthy")
		o.PDBDesiredHealthy = integer(m, "status", "desiredHealthy")
	case "PolicyReport":
		// A report-level "scope" (one target resource for every result in
		// this report -- how Kyverno's own reports-controller emits one
		// PolicyReport per scanned resource, confirmed live against a real
		// Kyverno v1.20 install) is the fallback target for any result
		// that does not specify its own "resources" -- the wgpolicyk8s.io
		// spec supports both shapes (a per-result override for reports
		// that genuinely cover more than one resource), so both are
		// honored rather than assuming only one.
		var reportScope *domain.ResourceRef
		if s := asMap(m["scope"]); s != nil {
			if ref := (domain.ResourceRef{Cluster: cluster, APIVersion: str(s, "apiVersion"), Kind: str(s, "kind"), Namespace: str(s, "namespace"), Name: str(s, "name"), UID: str(s, "uid")}); ref.Kind != "" && ref.Name != "" {
				reportScope = &ref
			}
		}
		for _, v := range objects(m, "results") {
			result := asMap(v)
			status := str(result, "result")
			if status != "fail" && status != "warn" && status != "error" {
				continue // pass/skip: nothing to report
			}
			policy := str(result, "policy")
			if policy == "" {
				continue
			}
			rule := str(result, "rule")
			category := str(result, "category")
			severity := str(result, "severity")
			targets := objects(result, "resources")
			var refs []domain.ResourceRef
			for _, tv := range targets {
				t := asMap(tv)
				target := domain.ResourceRef{Cluster: cluster, APIVersion: str(t, "apiVersion"), Kind: str(t, "kind"), Namespace: str(t, "namespace"), Name: str(t, "name"), UID: str(t, "uid")}
				if target.Kind != "" && target.Name != "" {
					refs = append(refs, target)
				}
			}
			if len(refs) == 0 && reportScope != nil {
				refs = []domain.ResourceRef{*reportScope}
			}
			if len(refs) == 0 {
				// A cluster-wide/background-scan result with no specific
				// target resource at all (no per-result "resources", no
				// report-level "scope") is not something this project's
				// per-resource Finding model can attach anywhere; never
				// invented against the PolicyReport object itself.
				continue
			}
			for _, target := range refs {
				o.PolicyResults = append(o.PolicyResults, domain.PolicyResult{Resource: target, Policy: policy, Rule: rule, Result: status, Category: category, Severity: severity})
			}
		}
	case "VulnerabilityReport":
		// Trivy Operator's reports-controller labels every
		// VulnerabilityReport with the real workload it scanned --
		// trivy-operator.resource.kind/name/namespace (no UID; a
		// weaker identity than PolicyResult's Kyverno-sourced targets
		// get). Missing kind/name means this report cannot be
		// attributed anywhere, same "never invented against the
		// report object itself" rule PolicyReport's own report-scope
		// fallback follows.
		labels := u.GetLabels()
		targetKind := labels["trivy-operator.resource.kind"]
		targetName := labels["trivy-operator.resource.name"]
		targetNamespace := labels["trivy-operator.resource.namespace"]
		if targetNamespace == "" {
			targetNamespace = r.Namespace
		}
		if targetKind != "" && targetName != "" {
			o.VulnerabilitySummary = &domain.VulnerabilitySummary{
				Resource:      domain.ResourceRef{Cluster: cluster, Kind: targetKind, Namespace: targetNamespace, Name: targetName},
				Container:     labels["trivy-operator.container.name"],
				CriticalCount: int(integer(m, "report", "summary", "criticalCount")),
				HighCount:     int(integer(m, "report", "summary", "highCount")),
				MediumCount:   int(integer(m, "report", "summary", "mediumCount")),
				LowCount:      int(integer(m, "report", "summary", "lowCount")),
			}
		}
	case "HTTPRoute", "GRPCRoute":
		// Unlike GatewayClass/Gateway (whose own top-level
		// status.conditions is already collected generically, above),
		// an HTTPRoute/GRPCRoute's real readiness lives under
		// status.parents[].conditions -- one entry per parent Gateway
		// this route attaches to. Flattened into the same o.Conditions
		// every other Kind already uses; which parent a given condition
		// came from is not tracked separately (Type names -- "Accepted,"
		// "ResolvedRefs" -- are specific enough for this project's
		// per-Kind Finding rules without it). GRPCRoute uses the exact
		// same status.parents[].conditions shape as HTTPRoute (both
		// implement the Gateway API's RouteStatus).
		for _, v := range objects(m, "status", "parents") {
			parent := asMap(v)
			for _, cv := range objects(parent, "conditions") {
				c := asMap(cv)
				o.Conditions = append(o.Conditions, domain.Condition{Type: str(c, "type"), Status: str(c, "status"), Reason: str(c, "reason"), LastTransitionTime: str(c, "lastTransitionTime")})
			}
		}
		seenParents := map[domain.ResourceRef]bool{}
		for _, v := range objects(m, "spec", "parentRefs") {
			ref := asMap(v)
			if kind := str(ref, "kind"); kind != "" && kind != "Gateway" {
				continue
			}
			name := str(ref, "name")
			if name == "" {
				continue
			}
			ns := str(ref, "namespace")
			if ns == "" {
				ns = r.Namespace
			}
			pr := domain.ResourceRef{Cluster: cluster, Kind: "Gateway", Namespace: ns, Name: name}
			if !seenParents[pr] {
				seenParents[pr] = true
				o.RouteParentRefs = append(o.RouteParentRefs, pr)
			}
		}
		seenBackends := map[domain.ResourceRef]bool{}
		for _, rv := range objects(m, "spec", "rules") {
			for _, bv := range objects(asMap(rv), "backendRefs") {
				ref := asMap(bv)
				if kind := str(ref, "kind"); kind != "" && kind != "Service" {
					continue
				}
				name := str(ref, "name")
				if name == "" {
					continue
				}
				ns := str(ref, "namespace")
				if ns == "" {
					ns = r.Namespace
				}
				br := domain.ResourceRef{Cluster: cluster, Kind: "Service", Namespace: ns, Name: name}
				if !seenBackends[br] {
					seenBackends[br] = true
					o.RouteBackendRefs = append(o.RouteBackendRefs, br)
				}
			}
		}
	case "Ingress":
		for _, v := range objects(m, "status", "loadBalancer", "ingress") {
			lb := asMap(v)
			if ip := str(lb, "ip"); ip != "" {
				o.IngressAddresses = append(o.IngressAddresses, ip)
			}
			if host := str(lb, "hostname"); host != "" {
				o.IngressAddresses = append(o.IngressAddresses, host)
			}
		}
		backendNames := map[string]bool{}
		if name := str(m, "spec", "defaultBackend", "service", "name"); name != "" {
			backendNames[name] = true
		}
		for _, v := range objects(m, "spec", "rules") {
			rule := asMap(v)
			for _, pv := range objects(asMap(rule["http"]), "paths") {
				path := asMap(pv)
				if name := str(path, "backend", "service", "name"); name != "" {
					backendNames[name] = true
				}
			}
		}
		for name := range backendNames {
			o.IngressBackendServices = append(o.IngressBackendServices, name)
		}
		sort.Strings(o.IngressBackendServices)
	case "CronJob":
		o.Schedule = str(m, "spec", "schedule")
		suspend, _, _ := unstructured.NestedBool(m, "spec", "suspend")
		o.Suspend = suspend
		o.LastScheduleTime = str(m, "status", "lastScheduleTime")
		o.LastSuccessfulTime = str(m, "status", "lastSuccessfulTime")
	case "HorizontalPodAutoscaler":
		target := domain.ResourceRef{
			Cluster: cluster, APIVersion: str(m, "spec", "scaleTargetRef", "apiVersion"),
			Kind: str(m, "spec", "scaleTargetRef", "kind"), Namespace: r.Namespace,
			Name: str(m, "spec", "scaleTargetRef", "name"),
		}
		if target.Kind != "" && target.Name != "" {
			o.HPATargetRef = &target
		}
		minReplicas, minFound, _ := unstructured.NestedInt64(m, "spec", "minReplicas")
		maxReplicas, maxFound, _ := unstructured.NestedInt64(m, "spec", "maxReplicas")
		if minFound {
			o.HPAMinReplicas = minReplicas
		}
		if maxFound {
			o.HPAMaxReplicas = maxReplicas
		}
		o.HPABoundsObserved = minFound && maxFound
		current, currentFound, _ := unstructured.NestedInt64(m, "status", "currentReplicas")
		desired, desiredFound, _ := unstructured.NestedInt64(m, "status", "desiredReplicas")
		if currentFound {
			o.HPACurrentReplicas = current
		}
		if desiredFound {
			o.HPADesiredReplicas = desired
		}
		o.HPAObservedReplicas = currentFound && desiredFound
		o.HPAResourceMetrics = hpaResourceMetrics(m)
	case "PersistentVolumeClaim":
		o.Phase = str(m, "status", "phase")
		o.StorageClassName = str(m, "spec", "storageClassName")
		o.VolumeName = str(m, "spec", "volumeName")
	case "PersistentVolume":
		o.Phase = str(m, "status", "phase")
	case "Event":
		o.EventReason = str(m, "reason")
		o.EventCount = integer(m, "count")
		o.EventTime = str(m, "lastTimestamp")
		if o.EventTime == "" {
			o.EventTime = str(m, "eventTime")
		}
		x := asMap(m["involvedObject"])
		o.Regarding = &domain.ResourceRef{Cluster: cluster, APIVersion: str(x, "apiVersion"), Kind: str(x, "kind"), Namespace: str(x, "namespace"), Name: str(x, "name"), UID: str(x, "uid")}
		// Only known categories leave the collector. Raw messages may contain secrets.
		msg, _, _ := unstructured.NestedString(m, "message")
		o.EventCategory = EventCategory(msg)
	}
	if u.GroupVersionKind().Group == "constraints.gatekeeper.sh" {
		// Gatekeeper's own Constraint Kind names are dynamic -- one per
		// installed ConstraintTemplate (e.g. "K8sRequiredLabels") -- so
		// this is matched by GROUP here, unlike every other case above
		// which switches on a single, statically-known r.Kind. Each
		// status.violations[] entry (confirmed live against a real
		// Gatekeeper v3.17 audit run) carries its own target
		// group/version/kind/name and an optional namespace (omitted
		// entirely for a cluster-scoped violating resource) -- no UID,
		// a weaker identity than PolicyResult's own Kyverno-sourced
		// targets get. A violation naming neither kind nor name cannot
		// be attributed anywhere, same "never invented against the
		// Constraint object itself" rule PolicyReport's own fallback
		// follows above. Only enforcementAction is kept alongside the
		// target identity; each violation's own free-form "message" is
		// never collected at all (see GatekeeperViolation's own doc
		// comment).
		for _, v := range objects(m, "status", "violations") {
			violation := asMap(v)
			kind := str(violation, "kind")
			name := str(violation, "name")
			if kind == "" || name == "" {
				continue
			}
			apiVersion := str(violation, "version")
			if group := str(violation, "group"); group != "" {
				apiVersion = group + "/" + apiVersion
			}
			target := domain.ResourceRef{Cluster: cluster, APIVersion: apiVersion, Kind: kind, Namespace: str(violation, "namespace"), Name: name}
			o.GatekeeperViolations = append(o.GatekeeperViolations, domain.GatekeeperViolation{Resource: target, ConstraintKind: r.Kind, ConstraintName: r.Name, EnforcementAction: str(violation, "enforcementAction")})
		}
	}
	return o
}

// coreDNSForwardTargets parses the "coredns" ConfigMap's own Corefile
// (Caddyfile v1 syntax) using CoreDNS's own upstream parser --
// github.com/coredns/caddy -- rather than a hand-rolled reimplementation
// (see this project's own precedent, applied elsewhere to scheduler
// predicates and NetworkPolicy `to` fields: a partial, "almost right"
// reimplementation of someone else's grammar/evaluator is worse than no
// reimplementation at all). The raw Corefile text itself is read only
// here, transiently, and never kept on the returned Observation -- only
// the derived, deduplicated, sorted target list survives.
//
// A directive can legally repeat within one server block (two separate
// `forward` lines), but caddyfile.ServerBlock.Tokens key is the
// directive name alone, so both invocations' tokens are concatenated
// under the same "forward" key with no boundary marker between them.
// This is a genuinely rare Corefile shape this project deliberately does
// not attempt to disambiguate; the literal keyword "forward" is simply
// filtered out of the result below so a second invocation's own
// directive token is never mistaken for an upstream target.
func coreDNSForwardTargets(m map[string]any) []string {
	corefile, ok, _ := unstructured.NestedString(m, "data", "Corefile")
	if !ok || strings.TrimSpace(corefile) == "" {
		return nil
	}
	blocks, err := caddyfile.Parse("Corefile", strings.NewReader(corefile), nil)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var targets []string
	for _, block := range blocks {
		tokens := block.Tokens["forward"]
		// A directive can legally repeat within one server block (e.g.
		// split-horizon DNS: "forward example.com 10.0.0.1" followed by
		// "forward . 10.0.0.2"), and caddyfile.ServerBlock.Tokens key is
		// the directive name alone, so every invocation's tokens are
		// concatenated under this one "forward" slice with no boundary
		// marker beyond the repeated "forward" keyword itself. Re-sync
		// on every "forward" keyword occurrence -- not just tokens[0] --
		// treating the token right after it as that invocation's own
		// FROM zone (skipped), so a later invocation's FROM zone is never
		// mistaken for an upstream TO target.
		skipNext := false
		for i := 0; i < len(tokens); i++ {
			text := tokens[i].Text
			if text == "forward" {
				skipNext = true
				continue
			}
			if skipNext {
				skipNext = false
				continue
			}
			if text == "{" {
				// Skip to this flag block's own closing brace without
				// misreading its contents (e.g. "tls_servername") as a
				// further upstream target, then resume scanning for any
				// subsequent repeated "forward" invocation.
				depth := 1
				for i++; i < len(tokens) && depth > 0; i++ {
					switch tokens[i].Text {
					case "{":
						depth++
					case "}":
						depth--
					}
				}
				i--
				continue
			}
			if text == "" || seen[text] {
				continue
			}
			seen[text] = true
			targets = append(targets, evidence.Safe(text))
		}
	}
	sort.Strings(targets)
	return targets
}

func EventCategory(message string) string {
	m := strings.ToLower(message)
	for _, rule := range []struct{ needle, category string }{{"unauthorized", "registry-auth"}, {"pull access denied", "registry-auth"}, {"manifest unknown", "image-not-found"}, {"not found", "not-found"}, {"i/o timeout", "transport-timeout"}, {"no such host", "dns"}, {"insufficient cpu", "insufficient-cpu"}, {"insufficient memory", "insufficient-memory"}, {"unbound immediate persistentvolumeclaims", "unbound-pvc"}, {"didn't match pod's node affinity", "node-affinity"}, {"node affinity/selector", "node-affinity"}, {"didn't match pod anti-affinity rules", "pod-anti-affinity"}, {"didn't satisfy existing pods anti-affinity rules", "pod-anti-affinity"}, {"didn't match pod affinity rules", "pod-affinity"}, {"didn't match pod topology spread constraints", "topology-spread"}, {"untolerated taint", "taint"}, {"taint that the pod didn't tolerate", "taint"}, {"failedmount", "mount"}, {"probe failed", "probe-failure"}} {
		if strings.Contains(m, rule.needle) {
			return rule.category
		}
	}
	return "unclassified"
}
