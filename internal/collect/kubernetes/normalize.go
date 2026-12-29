package kubernetes

import (
	"math"
	"net/netip"
	"sort"
	"strconv"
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

// int32Field reads an int32 Kubernetes field. Values outside the int32 range
// (only possible in a hand-edited bundle) saturate instead of wrapping.
func int32Field(m map[string]any, p ...string) int32 { return toInt32(integer(m, p...)) }

func toInt32(n int64) int32 {
	switch {
	case n > math.MaxInt32:
		return math.MaxInt32
	case n < math.MinInt32:
		return math.MinInt32
	}
	return int32(n)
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

// hpaResourceMetrics pairs each type: Resource entry of spec.metrics[] with
// status.currentMetrics[] by resource name (see domain.HPAResourceMetric).
// The two lists can differ in order and length, so they are not zipped by
// index.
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

// riskySecurityContext applies the Pod security checks (host namespaces,
// hostPath volumes, privileged, dangerous added capabilities) to the pod spec
// at podSpecPath: "spec" for a Pod, "spec", "template", "spec" for a
// workload. Checking templates lets internal/guardian.Detect flag a risky
// template even when no Pod has rolled out from it.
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

// templateContainers reads the name, memory limit, CPU and memory requests
// and liveness probe settings of each container in a workload's pod
// template, the desired state that internal/remediation's container
// operations check before patching, and a hash of its image reference
// (see domain.Container.ImageHash). Runtime fields stay empty.
func templateContainers(m map[string]any) []domain.Container {
	var out []domain.Container
	for _, v := range objects(m, "spec", "template", "spec", "containers") {
		c := asMap(v)
		name := str(c, "name")
		cont := domain.Container{Name: name, MemoryLimit: str(c, "resources", "limits", "memory"), CPULimit: str(c, "resources", "limits", "cpu"), CPURequest: str(c, "resources", "requests", "cpu"), MemoryRequest: str(c, "resources", "requests", "memory")}
		if image, _, _ := unstructured.NestedString(c, "image"); image != "" {
			cont.ImageHash = domain.Hash(image)
		}
		if lp, ok := c["livenessProbe"]; ok {
			p := asMap(lp)
			cont.LivenessProbeFailureThreshold = int32Field(p, "failureThreshold")
			cont.LivenessProbePeriodSeconds = int32Field(p, "periodSeconds")
			cont.LivenessProbeInitialDelaySeconds = int32Field(p, "initialDelaySeconds")
		}
		cont.Probed = hasProbe(c)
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
	kind := r.Kind
	if engine := domain.NetworkPolicyEngine(r); engine == "calico" || engine == "antrea" {
		kind = engine + "/" + r.Kind
	} else if r.Kind == "Tier" {
		group, _, _ := strings.Cut(r.APIVersion, "/")
		kind = group + "/Tier"
	}
	switch kind {
	case "calico/NetworkPolicy", "calico/GlobalNetworkPolicy":
		normalizeCalicoPolicy(&o, m, r.Kind == "GlobalNetworkPolicy")
	case "antrea/NetworkPolicy", "antrea/ClusterNetworkPolicy":
		normalizeAntreaPolicy(&o, m, r.Kind == "ClusterNetworkPolicy")
	case "crd.projectcalico.org/Tier", "projectcalico.org/Tier":
		normalizeCalicoTier(&o, m)
	case "crd.antrea.io/Tier":
		normalizeAntreaTier(&o, m)
	case "Pod":
		o.Phase = str(m, "status", "phase")
		o.TerminatedByNodeShutdown = str(m, "status", "reason") == "Terminated" && strings.Contains(str(m, "status", "message"), "imminent node shutdown")
		if str(m, "status", "reason") == "Evicted" {
			o.EvictedFor = EvictionCategory(str(m, "status", "message"))
		}
		for _, v := range objects(m, "status", "podIPs") {
			if a, err := netip.ParseAddr(str(asMap(v), "ip")); err == nil {
				o.PodIPs = append(o.PodIPs, a.String())
			}
		}
		if a, err := netip.ParseAddr(str(m, "status", "podIP")); err == nil && len(o.PodIPs) == 0 {
			o.PodIPs = []string{a.String()}
		}
		for _, cv := range objects(m, "spec", "containers") {
			for _, pv := range objects(asMap(cv), "ports") {
				p := asMap(pv)
				pp := domain.PodPort{Name: evidence.Safe(str(p, "name")), Port: integer(p, "containerPort"), Protocol: str(p, "protocol")}
				if pp.Protocol == "" {
					pp.Protocol = "TCP"
				}
				o.PodPorts = append(o.PodPorts, pp)
			}
		}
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
		o.ConfigMapNames, o.SecretNames = podConfigSources(m)
		limits := map[string]string{}
		cpuLimits := map[string]string{}
		cpuRequests := map[string]string{}
		memRequests := map[string]string{}
		type probeSpec struct{ failureThreshold, periodSeconds, initialDelaySeconds int64 }
		livenessProbes := map[string]probeSpec{}
		probed := map[string]bool{}
		logsOnError := map[string]bool{}
		for _, field := range []string{"containers", "initContainers"} {
			for _, v := range objects(m, "spec", field) {
				c := asMap(v)
				name := str(c, "name")
				limits[name] = str(c, "resources", "limits", "memory")
				cpuLimits[name] = str(c, "resources", "limits", "cpu")
				cpuRequests[name] = str(c, "resources", "requests", "cpu")
				memRequests[name] = str(c, "resources", "requests", "memory")
				logsOnError[name] = str(c, "terminationMessagePolicy") == "FallbackToLogsOnError"
				if lp, ok := c["livenessProbe"]; ok {
					p := asMap(lp)
					livenessProbes[name] = probeSpec{integer(p, "failureThreshold"), integer(p, "periodSeconds"), integer(p, "initialDelaySeconds")}
				}
				probed[name] = hasProbe(c)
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
				o.Containers = append(o.Containers, domain.Container{Name: name, Waiting: str(c, "state", "waiting", "reason"), Terminated: str(c, "state", "terminated", "reason"), PreviousTermination: str(c, "lastState", "terminated", "reason"), ExitCategory: exitCategoryOf(c), LogsOnError: logsOnError[name], Restarts: int32Field(c, "restartCount"), MemoryLimit: limits[name], Ready: ready, LivenessProbeFailureThreshold: toInt32(lp.failureThreshold), LivenessProbePeriodSeconds: toInt32(lp.periodSeconds), LivenessProbeInitialDelaySeconds: toInt32(lp.initialDelaySeconds), IsInit: field == "initContainerStatuses", Probed: probed[name], CPULimit: cpuLimits[name], CPURequest: cpuRequests[name], MemoryRequest: memRequests[name]})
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
		} else {
			o.Revision = deploymentRevision(u.GetAnnotations())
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
		for _, v := range objects(m, "spec", "ports") {
			p := asMap(v)
			sp := domain.ServicePort{Name: evidence.Safe(str(p, "name")), Port: integer(p, "port"), Protocol: str(p, "protocol")}
			if sp.Protocol == "" {
				sp.Protocol = "TCP"
			}
			switch t := p["targetPort"].(type) {
			case int64:
				sp.TargetPort = strconv.FormatInt(t, 10)
			case float64:
				sp.TargetPort = strconv.FormatInt(int64(t), 10)
			case string:
				sp.TargetPort = evidence.Safe(t)
			}
			o.ServicePorts = append(o.ServicePorts, sp)
		}
	case "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy":
		normalizeCiliumPolicy(&o, m, r.Kind == "CiliumClusterwideNetworkPolicy")
	case "ConfigMap":
		// Only the "coredns" ConfigMap is parsed; others get no derived
		// fields.
		if u.GetName() == "coredns" {
			o.CoreDNSForwardTargets = coreDNSForwardTargets(m)
		}
	case "NetworkPolicy":
		sel, _, _ := unstructured.NestedStringMap(m, "spec", "podSelector", "matchLabels")
		o.Selector = hashedMap(sel)
		if expr, _, _ := unstructured.NestedSlice(m, "spec", "podSelector", "matchExpressions"); len(expr) > 0 {
			o.NetPolSelectorUnsupported = true
		}
		o.NetPolIngress = netPolRules(m, "ingress", "from")
		o.NetPolEgress = netPolRules(m, "egress", "to")
		types, _, _ := unstructured.NestedStringSlice(m, "spec", "policyTypes")
		o.NetPolPolicyTypes = types
		egress := objects(m, "spec", "egress")
		o.NetPolEgressRuleCount = int64(len(egress))
		for _, v := range egress {
			rule := asMap(v)
			ports, hasPorts, _ := unstructured.NestedSlice(rule, "ports")
			if !hasPorts || len(ports) == 0 {
				// No port restriction: every port, including 53, is allowed.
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
					// Protocol without port: every port of it is allowed.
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
		o.KumaMTLSCertRegeneratedAt = str(m, "status", "mTLS", "lastCertificateRegeneration")
		// subscriptions[] gains one entry per xDS connection; the last is
		// the current or most recent one, and its disconnectTime is set
		// only after that connection dropped.
		if subs := objects(m, "status", "subscriptions"); len(subs) > 0 {
			o.KumaDataplaneDisconnectedAt = str(asMap(subs[len(subs)-1]), "disconnectTime")
		}
	case "PodDisruptionBudget":
		o.PDBDisruptionsAllowed = integer(m, "status", "disruptionsAllowed")
		o.PDBExpectedPods = integer(m, "status", "expectedPods")
		o.PDBCurrentHealthy = integer(m, "status", "currentHealthy")
		o.PDBDesiredHealthy = integer(m, "status", "desiredHealthy")
	case "PolicyReport", "ClusterPolicyReport":
		// Kyverno's reports-controller emits one report per resource with a
		// report-level "scope"; the spec also allows per-result
		// "resources". Results without their own resources fall back to
		// the scope.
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
				// A result without any target cannot be attached to a
				// resource, and is not attributed to the report itself.
				continue
			}
			for _, target := range refs {
				o.PolicyResults = append(o.PolicyResults, domain.PolicyResult{Resource: target, Policy: policy, Rule: rule, Result: status, Category: category, Severity: severity})
			}
		}
	case "VulnerabilityReport":
		// Trivy Operator labels each report with the scanned workload
		// (trivy-operator.resource.kind/name/namespace, no UID). Reports
		// without kind or name are not attributed.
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
		// Route readiness lives in status.parents[].conditions, one entry
		// per parent Gateway (the RouteStatus shape shared by HTTPRoute
		// and GRPCRoute). They are flattened into Conditions without
		// tracking which parent each came from.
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
		annotations := u.GetAnnotations()
		addBackend := func(backend map[string]any) {
			name := str(backend, "service", "name")
			if name == "" || isALBActionBackend(backend, annotations) {
				return
			}
			backendNames[name] = true
		}
		addBackend(asMap(asMap(m["spec"])["defaultBackend"]))
		for _, v := range objects(m, "spec", "rules") {
			rule := asMap(v)
			for _, pv := range objects(asMap(rule["http"]), "paths") {
				addBackend(asMap(asMap(pv)["backend"]))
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
	case "StorageClass":
		o.VolumeBindingMode = str(m, "volumeBindingMode")
	case "Event":
		o.EventReason = str(m, "reason")
		o.EventCount = integer(m, "count")
		o.EventTime = str(m, "lastTimestamp")
		if o.EventTime == "" {
			o.EventTime = str(m, "eventTime")
		}
		// core/v1 records the first occurrence in firstTimestamp; an
		// events.k8s.io series keeps it in eventTime and moves only
		// series.lastObservedTime. Either way the first occurrence is when
		// the failure began, and a 50-occurrence CrashLoopBackOff whose
		// lastTimestamp is a minute old began hours ago.
		o.EventFirstTime = str(m, "firstTimestamp")
		if o.EventFirstTime == "" {
			o.EventFirstTime = str(m, "eventTime")
		}
		// An events.k8s.io series (scheduler, newer controllers) keeps
		// lastTimestamp unset and eventTime at its first occurrence; the
		// latest one is series.lastObservedTime.
		if last := str(m, "series", "lastObservedTime"); last != "" && laterTime(last, o.EventTime) {
			o.EventTime = last
		}
		x := asMap(m["involvedObject"])
		o.Regarding = &domain.ResourceRef{Cluster: cluster, APIVersion: str(x, "apiVersion"), Kind: str(x, "kind"), Namespace: str(x, "namespace"), Name: str(x, "name"), UID: str(x, "uid")}
		// Only known categories leave the collector. Raw messages may contain secrets.
		msg, _, _ := unstructured.NestedString(m, "message")
		o.EventCategory = EventCategory(msg)
	}
	if u.GroupVersionKind().Group == "constraints.gatekeeper.sh" {
		// Constraint Kinds are dynamic (one per ConstraintTemplate), so they
		// are matched by group. Each status.violations[] entry names its
		// target by group/version/kind/name and, if namespaced, namespace
		// (no UID). Violations without kind or name are skipped, and the
		// free-form message is never collected.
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

// deploymentRevision returns the deployment.kubernetes.io/revision
// annotation when it is a positive decimal integer, else "". No other
// annotation is read.
func deploymentRevision(annotations map[string]string) string {
	v := annotations["deployment.kubernetes.io/revision"]
	if n, err := strconv.ParseUint(v, 10, 63); err != nil || n == 0 || strconv.FormatUint(n, 10) != v {
		return ""
	}
	return v
}

// coreDNSForwardTargets returns the sorted, deduplicated upstream targets of
// every forward directive in the Corefile, parsed with CoreDNS's own
// github.com/coredns/caddy parser. The raw Corefile is not kept on the
// Observation.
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
		// Tokens are keyed by directive name only, so repeated forward
		// directives (for example split-horizon DNS) are concatenated
		// into one slice. Each "forward" keyword starts a new
		// invocation whose next token is the FROM zone, which is
		// skipped.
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
				// Skip the options block (e.g. tls_servername) up to its
				// closing brace.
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

// hasProbe reports whether a container spec configures any probe.
func hasProbe(c map[string]any) bool {
	for _, field := range []string{"livenessProbe", "readinessProbe", "startupProbe"} {
		if p, ok := c[field].(map[string]any); ok && p != nil {
			return true
		}
	}
	return false
}

// EvictionCategory reads the kubelet's eviction message as one fixed
// category, so the message itself is never kept.
func EvictionCategory(message string) string {
	m := strings.ToLower(message)
	switch {
	case strings.Contains(m, "ephemeral local storage usage exceeds") || strings.Contains(m, "exceeded its local ephemeral storage limit"):
		return "ephemeral-storage-limit"
	case strings.Contains(m, "usage of emptydir volume"):
		return "emptydir-limit"
	case strings.Contains(m, "low on resource: memory"):
		return "node-memory"
	case strings.Contains(m, "low on resource: inodes") || strings.Contains(m, "inodesfree"):
		return "node-inodes"
	case strings.Contains(m, "low on resource: ephemeral-storage") || strings.Contains(m, "diskpressure"):
		return "node-disk"
	case strings.Contains(m, "low on resource: pids") || strings.Contains(m, "pidpressure"):
		return "node-pids"
	}
	return "unclassified"
}

// ExitCategory reads a container's termination message as one fixed
// category, or "" when it names none; the message itself is never kept.
func ExitCategory(message string) string {
	m := strings.ToLower(message)
	switch {
	case strings.Contains(m, "no space left on device") || strings.Contains(m, "disk quota exceeded"):
		return "no-space"
	case strings.Contains(m, "read-only file system"):
		return "read-only-filesystem"
	case strings.Contains(m, "too many open files"):
		return "too-many-open-files"
	}
	return ""
}

// exitCategoryOf is the category of a container status's current
// termination message, else of its last one.
func exitCategoryOf(c map[string]any) string {
	if cat := ExitCategory(str(c, "state", "terminated", "message")); cat != "" {
		return cat
	}
	return ExitCategory(str(c, "lastState", "terminated", "message"))
}

// EventCategory classifies an event message into a coarse category. Two
// cases are decided before the generic needles: a pull error that ends in
// "not found" (containerd reports a missing tag or repository that way, for
// example on ECR) is image-not-found, not the generic not-found of a missing
// Secret or ConfigMap; and a node autoscaler message that found no
// compatible pool (Karpenter's "Failed to schedule pod, incompatible with
// nodepool ...") is autoscaler-no-compatible-pool, since the taints and
// requirements it lists describe the pools, not what blocked the scheduler.
func EventCategory(message string) string {
	m := strings.ToLower(message)
	if strings.Contains(m, "failed to pull") && strings.Contains(m, "not found") && !strings.Contains(m, "unauthorized") && !strings.Contains(m, "pull access denied") {
		return "image-not-found"
	}
	if !strings.Contains(m, "exceed limits for nodepool") && (strings.HasPrefix(m, "failed to schedule pod") || strings.Contains(m, "incompatible with nodepool")) {
		return "autoscaler-no-compatible-pool"
	}
	for _, rule := range []struct{ needle, category string }{{"exceed limits for nodepool", "autoscaler-limit"}, {"max node group size reached", "autoscaler-limit"}, {"unauthorized", "registry-auth"}, {"pull access denied", "registry-auth"}, {"manifest unknown", "image-not-found"}, {"not found", "not-found"}, {"i/o timeout", "transport-timeout"}, {"no such host", "dns"}, {"too many pods", "node-pod-capacity"}, {"insufficient cpu", "insufficient-cpu"}, {"insufficient memory", "insufficient-memory"}, {"unbound immediate persistentvolumeclaims", "unbound-pvc"}, {"didn't match pod's node affinity", "node-affinity"}, {"node affinity/selector", "node-affinity"}, {"didn't match pod anti-affinity rules", "pod-anti-affinity"}, {"didn't satisfy existing pods anti-affinity rules", "pod-anti-affinity"}, {"didn't match pod affinity rules", "pod-affinity"}, {"didn't match pod topology spread constraints", "topology-spread"}, {"untolerated taint", "taint"}, {"taint that the pod didn't tolerate", "taint"}, {"failedmount", "mount"}, {"probe failed", "probe-failure"}} {
		if strings.Contains(m, rule.needle) {
			return rule.category
		}
	}
	return "unclassified"
}

// isALBActionBackend reports whether an Ingress backend is an AWS Load
// Balancer Controller action rather than a Service: service.port.name
// "use-annotation" with service.name naming an
// alb.ingress.kubernetes.io/actions.<name> annotation. Only the annotation's
// presence is checked; without it the backend stays a Service reference so a
// misnamed backend is still reported.
func isALBActionBackend(backend map[string]any, annotations map[string]string) bool {
	name := str(backend, "service", "name")
	if name == "" || str(backend, "service", "port", "name") != "use-annotation" {
		return false
	}
	_, ok := annotations["alb.ingress.kubernetes.io/actions."+name]
	return ok
}

// netPolRules reads spec.<section>[] of a NetworkPolicy, hashing selector
// labels the same way Labels and Selector are hashed.
func netPolRules(m map[string]any, section, peersField string) []domain.NetPolRule {
	var rules []domain.NetPolRule
	for _, v := range objects(m, "spec", section) {
		raw := asMap(v)
		rule := domain.NetPolRule{}
		for _, pv := range objects(raw, peersField) {
			peer := asMap(pv)
			out := domain.NetPolPeer{}
			if ps, ok := peer["podSelector"].(map[string]any); ok {
				out.HasPodSelector = true
				labels, _, _ := unstructured.NestedStringMap(ps, "matchLabels")
				out.PodSelector = hashedMap(labels)
				if expr, _, _ := unstructured.NestedSlice(ps, "matchExpressions"); len(expr) > 0 {
					out.Unsupported = true
				}
			}
			if ns, ok := peer["namespaceSelector"].(map[string]any); ok {
				out.HasNamespaceSelector = true
				labels, _, _ := unstructured.NestedStringMap(ns, "matchLabels")
				out.NamespaceSelector = hashedMap(labels)
				if expr, _, _ := unstructured.NestedSlice(ns, "matchExpressions"); len(expr) > 0 {
					out.Unsupported = true
				}
			}
			if _, ok := peer["ipBlock"]; ok {
				out.IPBlock = true
			}
			rule.Peers = append(rule.Peers, out)
		}
		for _, pv := range objects(raw, "ports") {
			p := asMap(pv)
			port := domain.NetPolPort{Protocol: str(p, "protocol")}
			if port.Protocol == "" {
				port.Protocol = "TCP"
			}
			switch v := p["port"].(type) {
			case int64:
				port.Port = strconv.FormatInt(v, 10)
			case float64:
				port.Port = strconv.FormatInt(int64(v), 10)
			case string:
				port.Port = evidence.Safe(v)
			}
			if end, ok := p["endPort"].(int64); ok {
				port.EndPort = end
			} else if end, ok := p["endPort"].(float64); ok {
				port.EndPort = int64(end)
			}
			rule.Ports = append(rule.Ports, port)
		}
		rules = append(rules, rule)
	}
	return rules
}

// laterTime reports whether RFC 3339 time a is after b, or b does not parse.
func laterTime(a, b string) bool {
	ta, err := time.Parse(time.RFC3339Nano, a)
	if err != nil {
		return false
	}
	tb, err := time.Parse(time.RFC3339Nano, b)
	return err != nil || ta.After(tb)
}

// podConfigSources returns the sorted, distinct names of the ConfigMaps
// and Secrets a Pod spec reads, from volumes (configMap, secret, projected
// sources) and from every container's envFrom and env[].valueFrom. Names
// only; keys and data are never read.
func podConfigSources(m map[string]any) (configMaps, secrets []string) {
	cms, scs := map[string]bool{}, map[string]bool{}
	add := func(set map[string]bool, name string) {
		if name = evidence.Safe(name); name != "" {
			set[name] = true
		}
	}
	for _, v := range objects(m, "spec", "volumes") {
		vol := asMap(v)
		add(cms, str(vol, "configMap", "name"))
		add(scs, str(vol, "secret", "secretName"))
		for _, src := range objects(vol, "projected", "sources") {
			s := asMap(src)
			add(cms, str(s, "configMap", "name"))
			add(scs, str(s, "secret", "name"))
		}
	}
	for _, field := range []string{"containers", "initContainers", "ephemeralContainers"} {
		for _, cv := range objects(m, "spec", field) {
			c := asMap(cv)
			for _, ef := range objects(c, "envFrom") {
				e := asMap(ef)
				add(cms, str(e, "configMapRef", "name"))
				add(scs, str(e, "secretRef", "name"))
			}
			for _, ev := range objects(c, "env") {
				e := asMap(ev)
				add(cms, str(e, "valueFrom", "configMapKeyRef", "name"))
				add(scs, str(e, "valueFrom", "secretKeyRef", "name"))
			}
		}
	}
	return sortedKeys(cms), sortedKeys(scs)
}

func sortedKeys(set map[string]bool) []string {
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
