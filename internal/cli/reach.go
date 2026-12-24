package cli

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/netreach"
	"github.com/spf13/cobra"
)

var reachKinds = map[string]string{"pod": "Pod", "deployment": "Deployment", "statefulset": "StatefulSet", "daemonset": "DaemonSet", "replicaset": "ReplicaSet", "job": "Job", "cronjob": "CronJob", "service": "Service", "svc": "Service"}

// parseEndpoint accepts kind/name or namespace/kind/name.
func parseEndpoint(raw, defaultNamespace string) (netreach.Endpoint, error) {
	parts := strings.Split(raw, "/")
	if len(parts) == 2 {
		if len(domain.SplitNamespaces(defaultNamespace)) != 1 {
			return netreach.Endpoint{}, fmt.Errorf("%q needs namespace/kind/name when -n lists several namespaces", raw)
		}
		parts = append([]string{defaultNamespace}, parts...)
	}
	if len(parts) != 3 || parts[0] == "" || parts[2] == "" {
		return netreach.Endpoint{}, fmt.Errorf("%q must be kind/name or namespace/kind/name", raw)
	}
	kind, ok := reachKinds[strings.ToLower(parts[1])]
	if !ok {
		return netreach.Endpoint{}, fmt.Errorf("unsupported kind %q (pod, deployment, statefulset, daemonset, replicaset, job, cronjob, service)", parts[1])
	}
	return netreach.Endpoint{Kind: kind, Namespace: parts[0], Name: parts[2]}, nil
}

// reachCommand answers "may this workload reach that one on this port"
// from NetworkPolicy evidence, without sending traffic.
func reachCommand(out io.Writer, output *string, collectNamespace *string, allNamespaces *bool, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	var file, protocol string
	var port int64
	cmd := &cobra.Command{
		Use:   "reach FROM TO",
		Short: "Check whether NetworkPolicies allow traffic between two workloads, from collected evidence",
		Long: `Tells you whether NetworkPolicies allow traffic from FROM to TO
on a port, and which policy decides it, without sending any traffic.
Use it when a connection times out and you suspect a policy.

FROM and TO are kind/name, in the namespace given with -n, or
namespace/kind/name. Workloads (Deployment, StatefulSet and so on) are
checked through their running Pods. When TO is a Service, --port is the
Service port, translated to each Pod's target port. When FROM and TO
are in different namespaces, list both with -n, use -A, or use a --file
that holds both.

The verdict is ALLOWED, DENIED, L7-RESTRICTED (allowed, but L7 rules
limit which requests pass) or INDETERMINATE, with one row per Pod pair.
Cilium, Calico and Antrea policies count when you add
--include-cilium-policies, --include-calico-policies or
--include-antrea-policies. See docs/network-reachability.md.`,
		Example: `# May web reach api on port 8080 in namespace shop?
k8g reach deployment/web deployment/api --port 8080 -n shop
# From a Pod in ops to a Service in shop, across namespaces
k8g reach ops/pod/probe-0 shop/service/api --port 80 -n ops,shop
# Also apply Cilium network policies
k8g reach deployment/web deployment/api --port 8080 -n shop --include-cilium-policies
# Check a UDP port
k8g reach deployment/web deployment/dns --port 53 --protocol UDP -n shop`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if port < 1 || port > 65535 {
				return fail(2, "--port must be 1..65535")
			}
			protocol = strings.ToUpper(protocol)
			if protocol != "TCP" && protocol != "UDP" && protocol != "SCTP" {
				return fail(2, "--protocol must be TCP, UDP or SCTP")
			}
			from, err := parseEndpoint(args[0], *collectNamespace)
			if err != nil {
				return fail(2, err.Error())
			}
			to, err := parseEndpoint(args[1], *collectNamespace)
			if err != nil {
				return fail(2, err.Error())
			}
			var b domain.Bundle
			if file != "" {
				b, err = evidence.Load(file)
			} else {
				if !*allNamespaces && (!domain.InScope(*collectNamespace, from.Namespace) || !domain.InScope(*collectNamespace, to.Namespace)) {
					return fail(2, "both endpoints' namespaces must be in -n (one name or a comma-separated list), or use --all-namespaces")
				}
				b, err = collect(cmd.Context())
			}
			if err != nil {
				return fail(1, "cannot obtain source evidence: "+err.Error())
			}
			r := netreach.Evaluate(b, func(resource string) bool { return collector.Complete(b, resource) }, netreach.Query{From: from, To: to, Port: port, Protocol: protocol})
			if *output == "json" || *output == "yaml" {
				return renderQueryResult(out, output, r)
			}
			fmt.Fprintf(out, "%s: %s -> %s %s/%d\n", strings.ToUpper(r.Verdict), from, to, protocol, port)
			if r.Enforcement != nil {
				fmt.Fprintf(out, "Enforcement: %s (%s)\n", r.Enforcement.Status, r.Enforcement.Source)
			}
			if r.Engine != "" && r.Engine != "kubernetes" {
				fmt.Fprintf(out, "Policy semantics: %s\n", r.Engine)
			}
			if len(r.Pairs) > 0 {
				w := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
				fmt.Fprintln(w, "FROM POD\tTO POD\tPORT\tEGRESS\tINGRESS\tDETAIL")
				for _, p := range reachPairRows(r.Pairs) {
					fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\n", p.FromPod, p.ToPod, p.TargetPort, p.Egress.Verdict, p.Ingress.Verdict, sideDetail(p))
				}
				if err := w.Flush(); err != nil {
					return err
				}
			}
			for _, l := range l7Notes(r) {
				fmt.Fprintln(out, "L7:", l)
			}
			for _, l := range r.Limitations {
				fmt.Fprintln(out, "Note:", l)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "Use a saved evidence file instead of reading the cluster")
	cmd.Flags().Int64Var(&port, "port", 0, "Destination port: the container port, or the Service port when TO is a Service (required)")
	cmd.Flags().StringVar(&protocol, "protocol", "TCP", "Protocol of the connection: TCP, UDP or SCTP")
	return cmd
}

func sideDetail(p netreach.PairResult) string {
	var parts []string
	for _, s := range []struct {
		name string
		side netreach.Side
	}{{"egress", p.Egress}, {"ingress", p.Ingress}} {
		switch {
		case s.side.Verdict == netreach.L7Restricted:
			parts = append(parts, s.name+" allowed at L3/L4 by "+strings.Join(s.side.AllowedBy, ",")+", restricted by L7 rules")
		case len(s.side.DeniedBy) > 0:
			parts = append(parts, s.name+" denied by "+strings.Join(s.side.DeniedBy, ","))
		case len(s.side.AllowedBy) > 0:
			parts = append(parts, s.name+" allowed by "+strings.Join(s.side.AllowedBy, ","))
		case s.side.Verdict != netreach.Allowed && len(s.side.Policies) > 0:
			parts = append(parts, s.name+" isolated by "+strings.Join(s.side.Policies, ","))
		case s.side.Verdict == netreach.Indeterminate && len(s.side.Reasons) > 0:
			parts = append(parts, s.name+": "+s.side.Reasons[0])
		}
	}
	if len(parts) == 0 {
		return "no policy isolates either Pod"
	}
	return strings.Join(parts, "; ")
}

// reachPairRows lists allowed pairs first, as doctor lists working checks,
// then denied, L7-restricted and indeterminate ones; within a verdict by
// source Pod, destination Pod and port.
func reachPairRows(pairs []netreach.PairResult) []netreach.PairResult {
	order := []string{netreach.Allowed, netreach.Denied, netreach.L7Restricted, netreach.Indeterminate}
	return sortedRows(pairs, func(a, b netreach.PairResult) int {
		return cmp.Or(
			cmp.Compare(rankOf(a.Verdict, order...), rankOf(b.Verdict, order...)),
			cmp.Compare(a.FromPod, b.FromPod),
			cmp.Compare(a.ToPod, b.ToPod),
			cmp.Compare(a.TargetPort, b.TargetPort),
		)
	})
}

// l7Notes lists each distinct L7 constraint once, by name.
func l7Notes(r netreach.Result) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range r.Pairs {
		for _, side := range []netreach.Side{p.Egress, p.Ingress} {
			for _, c := range side.L7 {
				if !seen[c] {
					seen[c] = true
					out = append(out, c)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}
