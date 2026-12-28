package cli

import (
	"fmt"
	"sort"
	"strings"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
)

// grantCommands returns kubectl commands that grant read access to the
// denied resources: a Role for namespaced ones and a ClusterRole for
// cluster-scoped ones. coverage entries carry GroupVersionResource strings.
func grantCommands(coverage []domain.Coverage, namespace string) []string {
	clusterScoped := map[string]bool{}
	for _, r := range collector.ClusterScopedResources {
		clusterScoped[r.String()] = true
	}
	var namespaced, cluster []string
	for _, c := range coverage {
		if c.Status == "complete" || !strings.HasSuffix(c.Reason, "access-denied") {
			continue
		}
		name := c.Resource
		if i := strings.LastIndex(name, "Resource="); i >= 0 {
			name = name[i+len("Resource="):]
		}
		if group := strings.SplitN(c.Resource, "/", 2)[0]; group != "" && strings.Contains(c.Resource, "/") {
			name += "." + group
		}
		if clusterScoped[c.Resource] {
			cluster = append(cluster, name)
		} else {
			namespaced = append(namespaced, name)
		}
	}
	sort.Strings(namespaced)
	sort.Strings(cluster)
	var out []string
	if len(namespaced) > 0 {
		out = append(out, fmt.Sprintf("kubectl -n %s create role k8g-reader --verb=get,list,watch --resource=%s && kubectl -n %s create rolebinding k8g-reader --role=k8g-reader --serviceaccount=<namespace>:<serviceaccount>", namespace, strings.Join(namespaced, ","), namespace))
	}
	if len(cluster) > 0 {
		out = append(out, fmt.Sprintf("kubectl create clusterrole k8g-cluster-reader --verb=get,list,watch --resource=%s && kubectl create clusterrolebinding k8g-cluster-reader --clusterrole=k8g-cluster-reader --serviceaccount=<namespace>:<serviceaccount>", strings.Join(cluster, ",")))
	}
	return out
}

// connectionFix maps a cluster connection error to the change that fixes
// it.
func connectionFix(err string) string {
	switch {
	case strings.Contains(err, "--allow-exec-auth"):
		return "The kubeconfig authenticates through an exec plugin (for example 'aws eks get-token'). Pass --allow-exec-auth if you trust that kubeconfig."
	case strings.Contains(err, "context not found"):
		return "The context K8G looked for is not in the kubeconfig it read (the message names both; a KUBECONFIG naming a file that no longer exists reads as empty). List contexts with 'kubectl config get-contexts' and pass one with --context, select one with 'kubectl config use-context', unset a stale KUBECONFIG, or add the cluster (EKS: 'aws eks update-kubeconfig --name <cluster>')."
	case strings.Contains(err, "cannot load kubeconfig"):
		return "No readable kubeconfig. Set --kubeconfig or KUBECONFIG, or create one (EKS: 'aws eks update-kubeconfig --name <cluster>'; GKE: 'gcloud container clusters get-credentials'; AKS: 'az aks get-credentials')."
	case strings.Contains(err, "in-cluster credentials unavailable"):
		return "--in-cluster only works inside a Pod with a mounted ServiceAccount token. Run without --in-cluster from a workstation."
	case strings.Contains(err, "auth-provider"):
		return "Legacy auth-provider plugins are not supported. Switch the kubeconfig to an exec credential plugin (for GKE, gke-gcloud-auth-plugin)."
	case strings.Contains(err, "insecure TLS"), strings.Contains(err, "HTTPS"), strings.Contains(err, "TLS trust"):
		return "K8G requires a verified HTTPS API server. Remove insecure-skip-tls-verify and set the cluster's certificate-authority in the kubeconfig."
	case strings.Contains(err, "credentials or certificate"):
		return "The kubeconfig user credentials are invalid or incomplete. Regenerate them, then confirm 'kubectl get ns' works with the same context."
	default:
		return "Confirm 'kubectl --context <context> get ns' works with the same kubeconfig, then retry. Check network access to the API server and that the credentials have not expired (EKS: 'aws sts get-caller-identity')."
	}
}

// coverageReasonFix explains one coverage reason.
func coverageReasonFix(reason string) string {
	switch {
	case reason == "access-denied", strings.HasSuffix(reason, "access-denied"):
		return "grant list on these resources to the identity K8G uses (check with 'kubectl auth can-i list <resource> -n <namespace>'; in the Helm chart enable nodeInsight, storageInsight and rbacInsight for the cluster-scoped ones)"
	case reason == "unauthenticated", strings.HasSuffix(reason, "unauthenticated"):
		return "the credentials were rejected; refresh them (EKS: map the IAM identity with an access entry) and retry"
	case reason == "object-budget-exhausted":
		return "the scope holds more objects than the collection budget; raise --max-objects (or maxObjects in the config file) or scan a narrower namespace"
	case reason == domain.NormalEventsDroppedReason:
		return "every Warning Event was collected and only Normal Events were cut by a budget; scan a narrower namespace (-n) for the full Event history"
	case reason == "evidence-byte-budget-exhausted":
		return "the evidence reached its fixed size budget; scan a narrower namespace (-n)"
	case reason == "collection-deadline-exceeded":
		return "the collection ran out of time; raise --timeout or scan a narrower namespace (-n)"
	case reason == "collection-budget-exhausted":
		return "the collection hit its object, size or time budget; scan a narrower namespace (-n), or raise --max-objects or --timeout when those were the limit (the evidence size budget is fixed)"
	case reason == "not-discovered", strings.HasSuffix(reason, "resource-unavailable"), reason == "discovery-unavailable":
		return "the API is not served by this cluster (its CRD or add-on is not installed); install it or drop the matching --include-* flag"
	case reason == "rate-limited", strings.HasSuffix(reason, "rate-limited"):
		return "the API server throttled the requests; retry later or lower --page-size"
	case reason == "request-failed-or-timeout", strings.HasSuffix(reason, "request-failed-or-timeout"):
		return "requests failed or timed out; raise --timeout and check the API server's health"
	case reason == "expired-pagination", reason == "repeated-pagination-token":
		return "the list changed while paging; retry the scan"
	default:
		return "retry; if it persists, report the reason"
	}
}

// coverageFix groups incomplete resources by reason and explains each.
func coverageFix(coverage []domain.Coverage) string {
	byReason := map[string][]string{}
	for _, c := range coverage {
		if c.Status == "complete" {
			continue
		}
		resource := c.Resource
		if i := strings.LastIndex(resource, "Resource="); i >= 0 {
			resource = resource[i+len("Resource="):]
		}
		byReason[c.Reason] = append(byReason[c.Reason], resource)
	}
	reasons := make([]string, 0, len(byReason))
	for r := range byReason {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	var parts []string
	for _, r := range reasons {
		resources := byReason[r]
		if len(resources) > 4 {
			resources = append(resources[:4], fmt.Sprintf("+%d", len(byReason[r])-4))
		}
		parts = append(parts, fmt.Sprintf("%s: %s", strings.Join(resources, ", "), coverageReasonFix(r)))
	}
	return strings.Join(parts, ". ")
}

// staticFixes covers checks whose remedy does not depend on the detail.
var staticFixes = map[string]string{
	"model-endpoint":   "Start the local model server and pass both --model-endpoint and --model. A non-loopback endpoint also needs --model-allow-nonloopback and --model-allowed-host.",
	"guardian-webhook": "Check the webhook Deployment logs ('kubectl logs deploy/<release>-k8g-guardian-webhook'). A policy load failure means the policy ConfigMap is invalid; a TLS error needs --guardian-webhook-ca.",
	"exec-gateway":     "Confirm the gateway Service is running and reachable from here, and pass its CA with --exec-gateway-ca.",
	"evidence-vault":   "The key does not decrypt these bundles or a bundle is damaged. Use the key the vault was written with, and restore damaged bundles from a backup.",
	"audit-chain":      "The remediation audit log was edited, truncated or written with another key. Restore the state directory from a backup; do not execute plans until the chain verifies.",
	"versions":         "K8G could not read the API server version; fix the cluster connection first.",
}

// telemetryFix explains a failed Loki, Prometheus, Tempo, Jaeger or
// Elasticsearch probe.
func telemetryFix(name, detail string) string {
	hint := map[string]string{
		"loki":          "Use the Loki base URL (for example http://loki-gateway.<namespace>.svc), without /loki/api/v1.",
		"prometheus":    "Use the Prometheus-compatible base URL; Mimir and Cortex need their prefix (for example http://mimir-gateway.<namespace>.svc/prometheus).",
		"tempo":         "Use the Tempo query URL, usually port 3200 (for example http://tempo.<namespace>.svc:3200).",
		"jaeger":        "Use the Jaeger query service URL, usually port 16686.",
		"elasticsearch": "Pass both --elasticsearch-endpoint and --elasticsearch-index, and check that the index pattern exists.",
	}[name]
	switch {
	case strings.Contains(detail, "-header"):
		return "Fix the --" + name + "-header or --" + name + "-header-file entry named above: \"Key: Value\" lines with HTTP token names, no CR or LF, and a file that is owner-private (chmod 600) or read-only to its group."
	case strings.Contains(detail, "status 401"), strings.Contains(detail, "status 403"):
		return hint + " The endpoint rejected the request; it needs credentials or a tenant header: pass a tenant header with --" + name + "-header (for example \"X-Scope-OrgID: <tenant>\") and credentials with --" + name + "-header-file."
	case strings.Contains(detail, "status 404"):
		return hint + " The path was not found, which usually means a missing or extra URL prefix."
	case strings.Contains(detail, "invalid character '<'"):
		return hint + " The endpoint answered with HTML instead of the API, which usually means a missing URL prefix or a login page in front of it."
	case strings.Contains(detail, "connection refused"), strings.Contains(detail, "no such host"), strings.Contains(detail, "timeout"), strings.Contains(detail, "deadline"):
		return hint + " The endpoint is not reachable from here; run K8G in the cluster or open a port-forward."
	default:
		return hint
	}
}

// withFixes fills Fix for every failing or warning check.
func withFixes(checks []doctorCheck, coverage []domain.Coverage) []doctorCheck {
	for i, c := range checks {
		if c.Status != doctorFail && c.Status != doctorWarn {
			continue
		}
		if c.Fix != "" {
			continue
		}
		switch c.Name {
		case "cluster-connection":
			c.Fix = connectionFix(c.Detail)
		case "api-discovery":
			c.Fix = coverageFix(coverage)
			if grants := grantCommands(coverage, coverageNamespace(coverage)); len(grants) > 0 {
				c.Fix += ". To grant read access to a ServiceAccount (use 'kubectl create rolebinding ... --user=<name>' for a user or IAM identity): " + strings.Join(grants, " ; ")
			}
		case "loki", "prometheus", "tempo", "jaeger", "elasticsearch":
			c.Fix = telemetryFix(c.Name, c.Detail)
		case "incidents-db":
			if c.Status == doctorWarn {
				c.Fix = "Inspect the failures with 'k8g outbox list --db <file> --status dead', fix the destination (URL, credentials), then requeue each row with 'k8g outbox retry --db <file> --id <id>'."
			} else {
				c.Fix = "Check that the file is a K8G incident store and is readable and writable by this user."
			}
		case "networkpolicy-enforcement":
			switch {
			case strings.HasPrefix(c.Detail, "not-enforced") && strings.Contains(c.Detail, "aws-node"):
				c.Fix = "NetworkPolicies have no effect until enforcement is on. On EKS enable it in the VPC CNI add-on (configuration {\"enableNetworkPolicy\": \"true\"}), or install Calico or Cilium. Until then 'k8g reach' reports declared policy only."
			case strings.HasPrefix(c.Detail, "not-enforced"):
				c.Fix = "Install or enable a network plugin that enforces NetworkPolicy."
			default:
				c.Fix = "K8G could not identify the network plugin. If it enforces NetworkPolicy natively, ignore this. Otherwise let K8G read the network plugin DaemonSets: kubectl -n kube-system create role k8g-cni-reader --verb=get --resource=daemonsets.apps " + cniResourceNames() + " && kubectl -n kube-system create rolebinding k8g-cni-reader --role=k8g-cni-reader --serviceaccount=<namespace>:<serviceaccount>; Calico's operator runs calico-node in calico-system, so allow get on the DaemonSet calico-node there too (or install the chart with networkPolicyInsight.enabled=true)"
			}
		case "jira":
			switch {
			case strings.Contains(c.Detail, "status 401"), strings.Contains(c.Detail, "status 403"):
				c.Fix = "Jira rejected the credentials. Jira Cloud expects 'email:api-token'; Server/Data Center expects a personal access token. The account also needs Browse and Create Issues on the project."
			case strings.Contains(c.Detail, "status 404"):
				c.Fix = "The project key or site URL is wrong. Use the site root (https://<site>.atlassian.net) and the key shown in issue numbers."
			case strings.Contains(c.Detail, "required together"):
				c.Fix = "Pass --notify-jira-url, --notify-jira-project and --notify-jira-credentials-file together."
			case strings.Contains(c.Detail, "no such host"), strings.Contains(c.Detail, "connection refused"), strings.Contains(c.Detail, "timeout"):
				c.Fix = "The Jira site is not reachable from here. Check the URL (Jira Cloud: https://<site>.atlassian.net), DNS and any proxy or firewall between K8G and Jira."
			default:
				c.Fix = "Check the Jira URL is reachable from here and the credentials file is private (chmod 600)."
			}
		case "servicenow":
			switch {
			case strings.Contains(c.Detail, "status 401"):
				c.Fix = "ServiceNow rejected the credentials. The file holds 'user:password' for basic auth or an OAuth access token (which expires; refresh it before it does)."
			case strings.Contains(c.Detail, "status 403"):
				c.Fix = "The ServiceNow user lacks access to the incident table. Grant it a role that can read, create and write incidents (itil in the base system) and REST access to the Table API."
			case strings.Contains(c.Detail, "status 404"):
				c.Fix = "The instance URL is wrong. Use the instance root (https://<instance>.service-now.com) without a path."
			case strings.Contains(c.Detail, "required together"), strings.Contains(c.Detail, "require --notify-servicenow-url"):
				c.Fix = "Pass --notify-servicenow-url and --notify-servicenow-credentials-file together."
			case strings.Contains(c.Detail, "no such host"), strings.Contains(c.Detail, "connection refused"), strings.Contains(c.Detail, "timeout"):
				c.Fix = "The ServiceNow instance is not reachable from here. Check the URL, DNS and any proxy or firewall between K8G and the instance."
			default:
				c.Fix = "Check the ServiceNow URL is reachable from here and the credentials file is private (chmod 600)."
			}
		case "pagerduty":
			c.Fix = "Store the routing key alone in a file owned by this user with mode 600 (chmod 600 <file>); the key comes from a PagerDuty Events API v2 integration."
		default:
			c.Fix = staticFixes[c.Name]
		}
		checks[i] = c
	}
	return checks
}

func coverageNamespace(coverage []domain.Coverage) string {
	for _, c := range coverage {
		if c.Namespace != "" {
			return c.Namespace
		}
	}
	return "<namespace>"
}

func cniResourceNames() string {
	var flags []string
	for _, name := range collector.PolicyEngineDaemonSets() {
		flags = append(flags, "--resource-name="+name)
	}
	return strings.Join(flags, " ")
}
