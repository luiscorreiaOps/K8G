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
	root := &cobra.Command{
		Use:   "rbac",
		Short: "Read-only RBAC effective-permission checks against collected evidence",
		Long: `Answers "may this subject do this?" for any ServiceAccount, user
or group, from the Roles, ClusterRoles and bindings K8G reads from the
cluster. It works like kubectl auth can-i --as, but needs no
impersonation permission and also works on a saved snapshot.

It only reads RBAC objects and never asks the API server to authorize a
request, so authorizers outside RBAC (webhooks, cloud IAM mappings) are
not seen. When K8G could not read all the RBAC it needs, the answer is
UNKNOWN rather than a guess.`,
		Example: `# May the checkout ServiceAccount list Secrets in shop?
k8g rbac can-i list secrets --as checkout --as-namespace shop -n shop`,
	}
	var file, asKind, asName, asNamespace, group string
	var clusterScoped bool
	canI := &cobra.Command{Use: "can-i VERB RESOURCE [NAME]", Short: "Check whether a subject may perform an action", Long: `Checks whether a subject may perform VERB on RESOURCE (optionally
one object NAME) in the namespace given with -n, or cluster-wide with
--cluster-scoped. Name the subject with --as, its kind with --as-kind and,
for a ServiceAccount, its namespace with --as-namespace. RESOURCE is
plural and lowercase, as in kubectl; use --group for resources outside
the core API group.

The answer is ALLOWED, DENIED or UNKNOWN, with the reason: the role and
binding that grant it, or what evidence was missing. Nothing is
changed and no request is made as the subject.`,
		Example: `# May the checkout ServiceAccount list Secrets in shop?
k8g rbac can-i list secrets --as checkout --as-namespace shop -n shop
# May user alice delete Deployments (API group apps) in shop?
k8g rbac can-i delete deployments --group apps --as-kind User --as alice -n shop
# May the group sre read Nodes (cluster-scoped)?
k8g rbac can-i get nodes --cluster-scoped --as-kind Group --as sre
# Check one named ConfigMap, using a saved snapshot
k8g rbac can-i get configmaps app-config --as checkout --as-namespace shop -n shop --file shop.json`, Args: cobra.RangeArgs(2, 3), RunE: func(cmd *cobra.Command, args []string) error {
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
	canI.Flags().StringVar(&file, "file", "", "Use a saved evidence file instead of reading the cluster")
	canI.Flags().StringVar(&asKind, "as-kind", "ServiceAccount", "Kind of subject: ServiceAccount, User or Group")
	canI.Flags().StringVar(&asName, "as", "", "Name of the subject to check (required)")
	canI.Flags().StringVar(&asNamespace, "as-namespace", "", "Namespace of the ServiceAccount (required for a ServiceAccount)")
	canI.Flags().StringVar(&group, "group", "", "API group of the resource, such as apps; empty: the core group")
	canI.Flags().BoolVar(&clusterScoped, "cluster-scoped", false, "Check a cluster-wide request, which only a ClusterRoleBinding can grant, instead of one in -n")
	root.AddCommand(canI)
	return root
}
