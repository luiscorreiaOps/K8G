package cli

import (
	"context"
	"fmt"
	"io"

	collector "github.com/luiscorreiaOps/K8G/internal/collect/kubernetes"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
	"github.com/luiscorreiaOps/K8G/internal/rbacauth"
	"github.com/spf13/cobra"
)

var rbacAsKinds = map[string]bool{"ServiceAccount": true, "User": true, "Group": true}

// rbacCommand answers "kubectl auth can-i" offline from collected RBAC
// evidence (live or --file) via internal/rbacauth.Effective, never a live
// SubjectAccessReview. It distinguishes an evidence-backed "no" from
// missing Role/Binding evidence.
func rbacCommand(out io.Writer, output *string, collectNamespace *string, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	root := &cobra.Command{Use: "rbac", Short: "Read-only RBAC effective-permission checks against collected evidence"}
	var file, asKind, asName, asNamespace, group string
	var clusterScoped bool
	canI := &cobra.Command{Use: "can-i verb resource [name]", Short: "Check whether a subject can perform verb on resource, using already-collected Role/Binding evidence", Args: cobra.RangeArgs(2, 3), RunE: func(cmd *cobra.Command, args []string) error {
		if !rbacAsKinds[asKind] {
			return fail(2, "--as-kind must be one of ServiceAccount, User, Group")
		}
		if asName == "" {
			return fail(2, "use --as to name the subject to check")
		}
		if asKind == "ServiceAccount" && asNamespace == "" {
			return fail(2, "--as-namespace is required when --as-kind=ServiceAccount")
		}
		if asKind != "ServiceAccount" && asNamespace != "" {
			return fail(2, "--as-namespace only applies to --as-kind=ServiceAccount")
		}
		resourceName := ""
		if len(args) == 3 {
			resourceName = args[2]
		}
		var b domain.Bundle
		var err error
		if file != "" {
			b, err = evidence.Load(file)
		} else {
			b, err = collect(cmd.Context())
		}
		if err != nil {
			return fail(1, "cannot obtain source evidence: "+err.Error())
		}
		// The request's namespace is the global -n/--namespace that also scopes
		// collection. --cluster-scoped checks a cluster-scoped request instead,
		// which only a ClusterRoleBinding can grant.
		namespace := *collectNamespace
		if clusterScoped {
			namespace = ""
		} else if len(domain.SplitNamespaces(namespace)) != 1 {
			return fail(2, "can-i checks one namespace: give -n a single name")
		}
		subject := domain.Subject{Kind: asKind, Name: asName, Namespace: asNamespace}
		d := rbacauth.Effective(b, func(resource string) bool { return collector.Complete(b, resource) }, subject, args[0], group, args[1], resourceName, namespace)
		if *output == "json" || *output == "yaml" {
			return renderQueryResult(out, output, d)
		}
		verdict := "DENIED"
		if !d.Known {
			verdict = "UNKNOWN"
		} else if d.Allowed {
			verdict = "ALLOWED"
		}
		_, werr := fmt.Fprintf(out, "%s: %s\n", verdict, d.Reason)
		return werr
	}}
	canI.Flags().StringVar(&file, "file", "", "Fresh source evidence bundle; otherwise collect read-only")
	canI.Flags().StringVar(&asKind, "as-kind", "ServiceAccount", "Subject kind to check: ServiceAccount, User or Group")
	canI.Flags().StringVar(&asName, "as", "", "Subject name to check (required)")
	canI.Flags().StringVar(&asNamespace, "as-namespace", "", "Subject namespace (required for --as-kind=ServiceAccount)")
	canI.Flags().StringVar(&group, "group", "", "apiGroup of the resource; empty means the core group")
	canI.Flags().BoolVar(&clusterScoped, "cluster-scoped", false, "Check a cluster-scoped request (only a ClusterRoleBinding can grant it) instead of one in the -n/--namespace namespace")
	root.AddCommand(canI)
	return root
}
