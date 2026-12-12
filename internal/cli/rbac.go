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

// rbacCommand exposes internal/rbacauth.Effective as a read-only CLI check
// against already-collected RBAC evidence (fresh or from --file), never a
// live SubjectAccessReview -- answering the same question
// "kubectl auth can-i" answers, but entirely offline against the exact
// evidence bundle this project's own RCA already works from, distinguishing
// an evidence-backed "no" from "the relevant Role/Binding evidence was
// never collected" rather than silently treating the latter as the former.
func rbacCommand(out io.Writer, output *string, collect func(context.Context) (domain.Bundle, error)) *cobra.Command {
	root := &cobra.Command{Use: "rbac", Short: "Read-only RBAC effective-permission checks against collected evidence"}
	var file, asKind, asName, asNamespace, group, namespace string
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
	canI.Flags().StringVar(&namespace, "namespace", "", "Target namespace of the check; empty means a cluster-scoped request (only a ClusterRoleBinding can grant it)")
	root.AddCommand(canI)
	return root
}
