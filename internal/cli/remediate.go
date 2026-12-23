package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/execgateway"
	"github.com/luiscorreiaOps/K8G/internal/incidentstore"
	"github.com/luiscorreiaOps/K8G/internal/k8sauth"
	"github.com/luiscorreiaOps/K8G/internal/localapi"
	"github.com/luiscorreiaOps/K8G/internal/logx"
	"github.com/luiscorreiaOps/K8G/internal/observability/prometheus"
	"github.com/luiscorreiaOps/K8G/internal/oidc"
	"github.com/luiscorreiaOps/K8G/internal/remediation"
	"github.com/spf13/cobra"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// parseTarget fetches and validates the live state of one --target entry,
// formatted as "Kind/Name:op1,op2" or, when "scale" or "raise-hpa-max" is
// allowed, "Kind/Name:op1,op2:min:max". Each target is read through its own
// narrowly scoped Connect. autoRemediate and slos map "Kind/Name" to that
// target's --auto-remediate operations and --slo entries.
func parseTarget(ctx context.Context, raw, namespace, executorPath, verifierPath, kubeContext, remoteEndpoint string, autoRemediate map[string][]string, slos map[string][]remediation.SLO) (remediation.Target, error) {
	fields := strings.Split(raw, ":")
	if len(fields) != 2 && len(fields) != 4 {
		return remediation.Target{}, fmt.Errorf("invalid --target %q: expected Kind/Name:operations[:min:max]", raw)
	}
	kindName := strings.SplitN(fields[0], "/", 2)
	if len(kindName) != 2 {
		return remediation.Target{}, fmt.Errorf("invalid --target %q: expected Kind/Name", raw)
	}
	kind, name := kindName[0], kindName[1]
	t := remediation.Target{Kind: kind, Name: name, Operations: strings.Split(fields[1], ",")}
	if auto, ok := autoRemediate[kind+"/"+name]; ok {
		t.AutoRemediate = auto
	}
	if declared, ok := slos[kind+"/"+name]; ok {
		t.SLOs = declared
	}
	if len(fields) == 4 {
		min, merr := strconv.ParseInt(fields[2], 10, 64)
		max, xerr := strconv.ParseInt(fields[3], 10, 64)
		if merr != nil || xerr != nil {
			return remediation.Target{}, fmt.Errorf("invalid --target %q: min/max must be integers", raw)
		}
		t.MinReplicas, t.MaxReplicas = min, max
	}
	c, err := remediation.ConnectRemote(executorPath, verifierPath, kubeContext, remoteEndpoint, remediation.TargetScope{Namespace: namespace, Kind: kind, Name: name})
	if err != nil {
		return remediation.Target{}, err
	}
	if err = c.VerifyIdentities(ctx, namespace); err != nil {
		return remediation.Target{}, err
	}
	var template corev1.PodTemplateSpec
	var labels map[string]string
	switch kind {
	case "HorizontalPodAutoscaler":
		h, gerr := c.Verifier.AutoscalingV2().HorizontalPodAutoscalers(namespace).Get(ctx, name, metav1.GetOptions{})
		if gerr != nil {
			return remediation.Target{}, gerr
		}
		if h.Labels["k8g.io/action-lab"] != "true" {
			return remediation.Target{}, fmt.Errorf("target %s/%s is not opted into the lab", kind, name)
		}
		t.TemplateDigest = remediation.HPASpecDigest(h.Spec)
		return t, nil
	case "Deployment":
		d, gerr := c.Verifier.AppsV1().Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if gerr != nil {
			return remediation.Target{}, gerr
		}
		template, labels = d.Spec.Template, d.Labels
	case "StatefulSet":
		s, gerr := c.Verifier.AppsV1().StatefulSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if gerr != nil {
			return remediation.Target{}, gerr
		}
		template, labels = s.Spec.Template, s.Labels
	case "DaemonSet":
		d, gerr := c.Verifier.AppsV1().DaemonSets(namespace).Get(ctx, name, metav1.GetOptions{})
		if gerr != nil {
			return remediation.Target{}, gerr
		}
		template, labels = d.Spec.Template, d.Labels
	default:
		return remediation.Target{}, fmt.Errorf("unsupported --target kind %q", kind)
	}
	if labels["k8g.io/action-lab"] != "true" {
		return remediation.Target{}, fmt.Errorf("target %s/%s is not opted into the lab", kind, name)
	}
	if err = remediation.SafeTemplate(template); err != nil {
		return remediation.Target{}, fmt.Errorf("%s/%s: %w", kind, name, err)
	}
	t.TemplateDigest = domain.Hash(template)
	return t, nil
}

// metricsBackend builds the optional SLOQuerier from --metrics-endpoint.
// An empty endpoint returns nil, which is valid only for targets without
// SLOs; checkSLOs fails closed at Execute time otherwise.
func metricsBackend(endpoint string) (remediation.SLOQuerier, error) {
	if endpoint == "" {
		return nil, nil
	}
	return prometheus.New(endpoint, 15*time.Second)
}

// auditSink builds the signed webhook audit sink from its flags; both empty
// means none.
func auditSink(rawURL, secretFile string) (remediation.AuditSink, error) {
	if rawURL == "" && secretFile == "" {
		return nil, nil
	}
	if rawURL == "" || secretFile == "" {
		return nil, errors.New("--audit-sink-url and --audit-sink-secret-file must be set together")
	}
	secret, err := readPrivateSecret(secretFile)
	if err != nil {
		return nil, fmt.Errorf("--audit-sink-secret-file: %w", err)
	}
	return remediation.NewAuditWebhook(rawURL, []byte(secret))
}

const signerConfigUsage = `Private JSON file ({"version":"k8g-signer-v1","command":["/abs/path",...],"publicKey":"<base64>","timeoutSeconds":30}) for a key held outside K8G (KMS, HSM, Vault): the command gets the exact bytes to sign on stdin and prints the base64 Ed25519 signature, which is verified against publicKey; alternative to --key`

func remediateCommand(out io.Writer, output *string, connectForAuth func() (*rest.Config, string, error)) *cobra.Command {
	root := &cobra.Command{Use: "lab-remediate", Short: "Explicit signed execution for an operator-allowlisted set of disposable lab targets only"}
	var labContext, labNode, remoteEndpoint string
	root.PersistentFlags().StringVar(&labContext, "lab-context", "kind-k8g-lab", "Kubeconfig context the executor/verifier credential files must use -- an explicit, operator-set scope authorization (never a hardcoded literal), so a differently-named disposable cluster works identically")
	root.PersistentFlags().StringVar(&remoteEndpoint, "allow-remote-endpoint", "", "Exact API server host (optionally host:port) of a non-loopback disposable cluster, such as a dev EKS/GKE/AKS endpoint, that the executor/verifier credentials may target; empty keeps execution restricted to a loopback lab API")
	var auditSinkURL, auditSinkSecretFile string
	root.PersistentFlags().StringVar(&auditSinkURL, "audit-sink-url", "", "Optional https URL that receives a signed copy (X-K8G-Signature) of every audit record as it is written; when set, a record that cannot be shipped stops the execution, as a local write failure does")
	root.PersistentFlags().StringVar(&auditSinkSecretFile, "audit-sink-secret-file", "", "File whose trimmed contents (at least 16 bytes) sign --audit-sink-url deliveries")
	// openState opens the policy's state and attaches the external audit
	// sink, when one is configured.
	openState := func(policy remediation.Policy) (*remediation.State, error) {
		sink, err := auditSink(auditSinkURL, auditSinkSecretFile)
		if err != nil {
			return nil, err
		}
		state, err := remediation.OpenState(policy)
		if err != nil {
			return nil, err
		}
		state.SetAuditSink(sink)
		return state, nil
	}
	root.PersistentFlags().StringVar(&labNode, "lab-node", "k8g-lab-control-plane", "Node name 'init' verifies as live-cluster identity confirmation and persists into the resulting policy for every later execute/preflight -- an explicit, operator-set scope authorization (never a hardcoded literal), so a differently-named disposable cluster works identically")
	var directory, initExecutor, initVerifier, namespace string
	var enable bool
	var targetFlags, autoFlags, sloFlags []string
	var autoCooldown, autoBudgetWindow time.Duration
	var autoBudgetMax int
	var enableBreakGlass, breakGlassBypassesQuorum bool
	var approverPublicKey, breakGlassPublicKey string
	var coApproverPublicKeys []string
	var requiredApprovals int
	init := &cobra.Command{Use: "init", Short: "Create NEW private lab approval authority and persistent state", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if !enable || directory == "" || initExecutor == "" || initVerifier == "" || namespace == "" || len(targetFlags) == 0 {
			return fail(2, "init requires --enable-lab, --directory, --namespace, separate executor/verifier kubeconfigs and at least one --target")
		}
		autoRemediate := map[string][]string{}
		for _, raw := range autoFlags {
			parts := strings.SplitN(raw, ":", 2)
			if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
				return fail(2, `invalid --auto-remediate: expected "Kind/Name:op1,op2"`)
			}
			autoRemediate[parts[0]] = strings.Split(parts[1], ",")
		}
		slos := map[string][]remediation.SLO{}
		for _, raw := range sloFlags {
			fields := strings.SplitN(raw, ":", 5)
			if len(fields) != 5 || fields[0] == "" || fields[1] == "" {
				return fail(2, `invalid --slo: expected "Kind/Name:slo-name:compare:threshold:promql-query"`)
			}
			threshold, perr := strconv.ParseFloat(fields[3], 64)
			if perr != nil {
				return fail(2, `invalid --slo: threshold must be a number`)
			}
			slos[fields[0]] = append(slos[fields[0]], remediation.SLO{Name: fields[1], Compare: fields[2], Threshold: threshold, Query: fields[4]})
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Second)
		defer cancel()
		envClients, err := remediation.ConnectRemote(initExecutor, initVerifier, labContext, remoteEndpoint, remediation.TargetScope{Namespace: namespace, Node: labNode})
		if err != nil {
			return fail(3, err.Error())
		}
		if err = envClients.VerifyIdentities(ctx, namespace); err != nil {
			return fail(3, err.Error())
		}
		var hpaTargets []string
		for _, raw := range targetFlags {
			if name, ok := strings.CutPrefix(strings.SplitN(raw, ":", 2)[0], "HorizontalPodAutoscaler/"); ok {
				hpaTargets = append(hpaTargets, name)
			}
		}
		if err = remediation.CheckInitEnvironment(ctx, envClients, namespace, labNode, hpaTargets); err != nil {
			return fail(3, err.Error())
		}
		targets := make([]remediation.Target, 0, len(targetFlags))
		for _, raw := range targetFlags {
			t, terr := parseTarget(ctx, raw, namespace, initExecutor, initVerifier, labContext, remoteEndpoint, autoRemediate, slos)
			if terr != nil {
				return fail(3, terr.Error())
			}
			targets = append(targets, t)
		}
		keys := remediation.AuthorityKeys{ApproverPublicKey: approverPublicKey, CoApproverPublicKeys: coApproverPublicKeys, RequiredApprovals: requiredApprovals, BreakGlassPublicKey: breakGlassPublicKey, BreakGlassBypassesQuorum: breakGlassBypassesQuorum}
		_, err = remediation.InitializeWithKeys(directory, envClients.Cluster, namespace, labNode, targets, autoCooldown, autoBudgetWindow, autoBudgetMax, enableBreakGlass, keys)
		if err != nil {
			return fail(1, "cannot initialize new lab authority: "+err.Error())
		}
		result := map[string]string{"policy": filepath.Join(directory, "policy.json"), "state": filepath.Join(directory, "state"), "scope": "disposable-lab-only"}
		if approverPublicKey == "" {
			result["signingKey"] = filepath.Join(directory, "approver-key.json")
		}
		if enableBreakGlass && breakGlassPublicKey == "" {
			result["breakGlassKey"] = filepath.Join(directory, "breakglass-key.json")
		}
		return json.NewEncoder(out).Encode(result)
	}}
	init.Flags().StringVar(&directory, "directory", "", "New authority directory (0700), never reused or overwritten")
	init.Flags().StringVar(&initExecutor, "executor-kubeconfig", "", "Explicit isolated executor ServiceAccount kubeconfig")
	init.Flags().StringVar(&initVerifier, "verifier-kubeconfig", "", "Explicit read-only verifier ServiceAccount kubeconfig")
	init.Flags().StringVar(&namespace, "namespace", "", "The single disposable lab namespace every target lives in")
	init.Flags().StringArrayVar(&targetFlags, "target", nil, `Repeatable: "Kind/Name:op1,op2" or, when "scale" or "raise-hpa-max" is allowed, "Kind/Name:op1,op2:min:max" (for raise-hpa-max, min/max bound the HPA's new maxReplicas)`)
	init.Flags().BoolVar(&enable, "enable-lab", false, "Explicitly enable only the dedicated disposable-lab policy")
	init.Flags().StringArrayVar(&autoFlags, "auto-remediate", nil, `Repeatable: "Kind/Name:op1,op2" -- opts a subset of that target's own already-allowed operations into automatic (no-human-approval) sign-and-execute via 'lab-remediate auto-execute', bounded by --auto-cooldown/--auto-budget-window/--auto-budget-max`)
	init.Flags().DurationVar(&autoCooldown, "auto-cooldown", 0, "Minimum time between two automatic remediation attempts for the same target; required if any --auto-remediate is set (minimum 1m)")
	init.Flags().DurationVar(&autoBudgetWindow, "auto-budget-window", 0, "Trailing window --auto-budget-max is counted over; required if any --auto-remediate is set (maximum 168h)")
	init.Flags().IntVar(&autoBudgetMax, "auto-budget-max", 0, "Maximum automatic attempts per target within --auto-budget-window; required if any --auto-remediate is set (maximum 20)")
	init.Flags().BoolVar(&enableBreakGlass, "enable-break-glass", false, "Generate a SEPARATE break-glass signing key for this authority (see 'lab-remediate break-glass-approve') -- disabled by default")
	init.Flags().StringVar(&approverPublicKey, "approver-public-key", "", "Base64 Ed25519 public key of an externally held approver key (KMS, HSM, Vault; see --signer-config); no local approver-key.json is generated")
	init.Flags().StringArrayVar(&coApproverPublicKeys, "co-approver-public-key", nil, "Repeatable: base64 Ed25519 public key of a further trusted approver (see 'lab-remediate keygen' and 'cosign')")
	init.Flags().IntVar(&requiredApprovals, "required-approvals", 0, "Distinct trusted approver keys that must sign each approval (default 1); more than 1 rules out --auto-remediate")
	init.Flags().StringVar(&breakGlassPublicKey, "break-glass-public-key", "", "Base64 Ed25519 public key of an externally held break-glass key; enables break-glass without generating breakglass-key.json")
	init.Flags().BoolVar(&breakGlassBypassesQuorum, "break-glass-bypasses-quorum", false, "Let a break-glass signature alone authorize an execution when --required-approvals is above 1; by default it counts as one signature and still needs approver co-signatures")
	init.Flags().StringArrayVar(&sloFlags, "slo", nil, `Repeatable: "Kind/Name:slo-name:compare:threshold:promql-query" (compare one of gte/gt/lte/lt/eq) -- gates that target's post-execution verification on this real service-level objective holding (queried against --metrics-endpoint at execute time) in addition to rollout health, since rollout health alone never proves the service itself recovered`)
	var planFile, policyFile, keyFile, signerConfigFile, confirm, approvalOut string
	var allowRollback bool
	approve := &cobra.Command{Use: "approve", Short: "Sign exact plan and policy with the trusted local approval key", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if planFile == "" || policyFile == "" || (keyFile == "") == (signerConfigFile == "") || confirm == "" || approvalOut == "" {
			return fail(2, "approve requires --plan, --policy, exactly one of --key or --signer-config, --confirm-plan and --out")
		}
		now := time.Now().UTC()
		plan, err := actionplan.Load(planFile, now)
		if err != nil {
			return fail(3, err.Error())
		}
		var policy remediation.Policy
		if err = remediation.ReadPrivate(policyFile, &policy); err != nil {
			return fail(3, err.Error())
		}
		signer, err := remediation.LoadSigner(keyFile, signerConfigFile, cmd.ErrOrStderr())
		if err != nil {
			return fail(3, err.Error())
		}
		approval, err := remediation.SignWith(cmd.Context(), plan, policy, signer, confirm, now, allowRollback)
		if err != nil {
			return fail(3, err.Error())
		}
		if err = remediation.WritePrivate(approvalOut, approval); err != nil {
			return fail(1, err.Error())
		}
		return json.NewEncoder(out).Encode(approval)
	}}
	approve.Flags().StringVar(&planFile, "plan", "", "Fresh draft plan")
	approve.Flags().StringVar(&policyFile, "policy", "", "Trusted private laboratory policy")
	approve.Flags().StringVar(&keyFile, "key", "", "Trusted private signing key; never needed by execute")
	approve.Flags().StringVar(&signerConfigFile, "signer-config", "", signerConfigUsage)
	approve.Flags().StringVar(&confirm, "confirm-plan", "", "Exact reviewed plan ID")
	approve.Flags().StringVar(&approvalOut, "out", "", "New private approval file")
	var csPlanFile, csPolicyFile, csApprovalFile, csKeyFile, csSignerConfigFile, csConfirm, csOut string
	cosign := &cobra.Command{Use: "cosign", Short: "Add this approver's signature to an existing approval of the same plan, for a policy that requires several distinct approvers (--required-approvals)", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if csPlanFile == "" || csPolicyFile == "" || csApprovalFile == "" || (csKeyFile == "") == (csSignerConfigFile == "") || csConfirm == "" || csOut == "" {
			return fail(2, "cosign requires --plan, --policy, --approval, exactly one of --key or --signer-config, --confirm-plan and --out")
		}
		now := time.Now().UTC()
		plan, err := actionplan.Load(csPlanFile, now)
		if err != nil {
			return fail(3, err.Error())
		}
		var policy remediation.Policy
		if err = remediation.ReadPrivate(csPolicyFile, &policy); err != nil {
			return fail(3, err.Error())
		}
		var approval remediation.Approval
		if err = remediation.ReadPrivate(csApprovalFile, &approval); err != nil {
			return fail(3, err.Error())
		}
		signer, err := remediation.LoadSigner(csKeyFile, csSignerConfigFile, cmd.ErrOrStderr())
		if err != nil {
			return fail(3, err.Error())
		}
		cosigned, err := remediation.Cosign(cmd.Context(), plan, policy, approval, signer, csConfirm, now)
		if err != nil {
			return fail(3, err.Error())
		}
		if err = remediation.WritePrivate(csOut, cosigned); err != nil {
			return fail(1, err.Error())
		}
		return json.NewEncoder(out).Encode(cosigned)
	}}
	cosign.Flags().StringVar(&csPlanFile, "plan", "", "The plan the approval was issued for; review it before co-signing")
	cosign.Flags().StringVar(&csPolicyFile, "policy", "", "Trusted private laboratory policy")
	cosign.Flags().StringVar(&csApprovalFile, "approval", "", "Approval from 'approve' or an earlier 'cosign'")
	cosign.Flags().StringVar(&csKeyFile, "key", "", "This approver's private signing key")
	cosign.Flags().StringVar(&csSignerConfigFile, "signer-config", "", signerConfigUsage)
	cosign.Flags().StringVar(&csConfirm, "confirm-plan", "", "Exact reviewed plan ID")
	cosign.Flags().StringVar(&csOut, "out", "", "New private approval file carrying the added co-signature")
	var keygenOut string
	keygen := &cobra.Command{Use: "keygen", Short: "Generate a new local Ed25519 approval key (for example a co-approver's) and print its public key for 'init --co-approver-public-key'", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if keygenOut == "" {
			return fail(2, "keygen requires --out")
		}
		key, public, err := remediation.GenerateSigningKey()
		if err != nil {
			return fail(1, err.Error())
		}
		if err = remediation.WritePrivate(keygenOut, key); err != nil {
			return fail(1, err.Error())
		}
		return json.NewEncoder(out).Encode(map[string]string{"key": keygenOut, "publicKey": public, "keyID": remediation.ApproverKeyID(public)})
	}}
	keygen.Flags().StringVar(&keygenOut, "out", "", "New private key file (0600), never overwritten")
	approve.Flags().BoolVar(&allowRollback, "allow-rollback", false, "Pre-authorize execute's own recovery path to roll this plan back if its apply outcome is unknown and, once independently re-observed, turns out to have diverged from both the expected and the prior state; has no effect on any other outcome")
	var autoSignerConfigFile string
	var autoPlanFile, autoPolicyFile, autoKeyFile, autoApprovalOut, autoExecutorPath, autoVerifierPath, autoMetricsEndpoint string
	autoApprove := &cobra.Command{Use: "auto-approve", Short: "Sign a plan automatically (no human review step) if and only if its target's own policy explicitly opted that operation into AutoRemediate, within its own cooldown/budget, and the target's current health (dependent Services, declared SLOs) does not already look like an active incident", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if autoPlanFile == "" || autoPolicyFile == "" || (autoKeyFile == "") == (autoSignerConfigFile == "") || autoApprovalOut == "" || autoExecutorPath == "" || autoVerifierPath == "" {
			return fail(2, "auto-approve requires --plan, --policy, exactly one of --key or --signer-config, --out, --executor-kubeconfig and --verifier-kubeconfig")
		}
		now := time.Now().UTC()
		plan, err := actionplan.Load(autoPlanFile, now)
		if err != nil {
			return fail(3, err.Error())
		}
		var policy remediation.Policy
		if err = remediation.ReadPrivate(autoPolicyFile, &policy); err != nil {
			return fail(3, err.Error())
		}
		signer, err := remediation.LoadSigner(autoKeyFile, autoSignerConfigFile, cmd.ErrOrStderr())
		if err != nil {
			return fail(3, err.Error())
		}
		scope, err := remediation.ScopeForPlan(plan, policy.Node)
		if err != nil {
			return fail(3, err.Error())
		}
		clients, err := remediation.ConnectRemote(autoExecutorPath, autoVerifierPath, labContext, remoteEndpoint, scope)
		if err != nil {
			return fail(3, err.Error())
		}
		if clients.Metrics, err = metricsBackend(autoMetricsEndpoint); err != nil {
			return fail(2, err.Error())
		}
		state, err := openState(policy)
		if err != nil {
			return fail(3, err.Error())
		}
		defer state.Close()
		ctx := cmd.Context()
		approval, err := remediation.AutoApproveWith(ctx, plan, policy, signer, state, clients.Verifier, clients.Metrics, now)
		if err != nil {
			return fail(4, "automatic remediation denied: "+err.Error())
		}
		if err = remediation.WritePrivate(autoApprovalOut, approval); err != nil {
			return fail(1, err.Error())
		}
		return json.NewEncoder(out).Encode(approval)
	}}
	autoApprove.Flags().StringVar(&autoPlanFile, "plan", "", "Fresh draft plan")
	autoApprove.Flags().StringVar(&autoPolicyFile, "policy", "", "Trusted private laboratory policy")
	autoApprove.Flags().StringVar(&autoKeyFile, "key", "", "Trusted private signing key")
	autoApprove.Flags().StringVar(&autoSignerConfigFile, "signer-config", "", signerConfigUsage)
	autoApprove.Flags().StringVar(&autoApprovalOut, "out", "", "New private approval file")
	autoApprove.Flags().StringVar(&autoExecutorPath, "executor-kubeconfig", "", "Trusted private executor credentials, used only to check the target's current health before authorizing")
	autoApprove.Flags().StringVar(&autoVerifierPath, "verifier-kubeconfig", "", "Trusted private verifier credentials, used to check the target's current health before authorizing")
	autoApprove.Flags().StringVar(&autoMetricsEndpoint, "metrics-endpoint", "", "Prometheus-compatible base URL queried for any SLOs this target declares; required if any are declared")
	var bgPlanFile, bgPolicyFile, bgKeyFile, bgSignerConfigFile, bgConfirm, bgReason, bgApprovalOut string
	breakGlassApprove := &cobra.Command{Use: "break-glass-approve", Short: "Sign a plan with the SEPARATE break-glass key and a mandatory, audited reason -- an authenticated, scope-limited emergency path, never a policy bypass", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if bgPlanFile == "" || bgPolicyFile == "" || (bgKeyFile == "") == (bgSignerConfigFile == "") || bgConfirm == "" || bgReason == "" || bgApprovalOut == "" {
			return fail(2, "break-glass-approve requires --plan, --policy, exactly one of --key or --signer-config, --confirm-plan, --reason and --out")
		}
		now := time.Now().UTC()
		plan, err := actionplan.Load(bgPlanFile, now)
		if err != nil {
			return fail(3, err.Error())
		}
		var policy remediation.Policy
		if err = remediation.ReadPrivate(bgPolicyFile, &policy); err != nil {
			return fail(3, err.Error())
		}
		signer, err := remediation.LoadSigner(bgKeyFile, bgSignerConfigFile, cmd.ErrOrStderr())
		if err != nil {
			return fail(3, err.Error())
		}
		approval, err := remediation.BreakGlassSignWith(cmd.Context(), plan, policy, signer, bgConfirm, bgReason, now)
		if err != nil {
			return fail(3, err.Error())
		}
		if err = remediation.WritePrivate(bgApprovalOut, approval); err != nil {
			return fail(1, err.Error())
		}
		return json.NewEncoder(out).Encode(approval)
	}}
	breakGlassApprove.Flags().StringVar(&bgPlanFile, "plan", "", "Fresh draft plan")
	breakGlassApprove.Flags().StringVar(&bgPolicyFile, "policy", "", "Trusted private laboratory policy")
	breakGlassApprove.Flags().StringVar(&bgKeyFile, "key", "", "Trusted private break-glass signing key (never the normal approver key)")
	breakGlassApprove.Flags().StringVar(&bgSignerConfigFile, "signer-config", "", signerConfigUsage)
	breakGlassApprove.Flags().StringVar(&bgConfirm, "confirm-plan", "", "Exact reviewed plan ID")
	breakGlassApprove.Flags().StringVar(&bgReason, "reason", "", "Mandatory, audited justification for bypassing the normal human-review channel")
	breakGlassApprove.Flags().StringVar(&bgApprovalOut, "out", "", "New private approval file")
	var autoRunSignerConfig string
	var autoRunPolicyPath, autoRunKeyPath, autoRunExecutor, autoRunVerifier, autoRunKind, autoRunName, autoRunDB, autoRunMetricsEndpoint string
	var autoRunTimeout time.Duration
	autoRun := &cobra.Command{Use: "auto-run", Short: "Detect, draft, automatically approve and execute one pre-authorized low-risk remediation for a single target, end to end -- today, exactly an OOMKilled container's own bump-memory-limit; never applies anything when the signal is ambiguous or absent", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if autoRunPolicyPath == "" || (autoRunKeyPath == "") == (autoRunSignerConfig == "") || autoRunExecutor == "" || autoRunVerifier == "" || autoRunKind == "" || autoRunName == "" || autoRunTimeout < time.Second || autoRunTimeout > 2*time.Minute {
			return fail(2, "auto-run requires --policy, exactly one of --key or --signer-config, --executor-kubeconfig, --verifier-kubeconfig, --kind and --name; --execution-timeout must be 1s..2m")
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(autoRunPolicyPath, &policy); err != nil {
			return fail(3, err.Error())
		}
		signer, err := remediation.LoadSigner(autoRunKeyPath, autoRunSignerConfig, cmd.ErrOrStderr())
		if err != nil {
			return fail(3, err.Error())
		}
		var target *remediation.Target
		for i := range policy.Targets {
			if policy.Targets[i].Kind == autoRunKind && policy.Targets[i].Name == autoRunName {
				target = &policy.Targets[i]
				break
			}
		}
		if target == nil {
			return fail(3, fmt.Sprintf("%s/%s is not a target in this policy", autoRunKind, autoRunName))
		}
		autoOK := false
		for _, op := range target.AutoRemediate {
			if op == "bump-memory-limit" {
				autoOK = true
			}
		}
		if !autoOK {
			return fail(4, fmt.Sprintf("%s/%s has not opted \"bump-memory-limit\" into --auto-remediate", autoRunKind, autoRunName))
		}
		ctx, cancel := context.WithTimeout(cmd.Context(), autoRunTimeout)
		defer cancel()
		objScope := remediation.TargetScope{Namespace: policy.Namespace, Kind: autoRunKind, Name: autoRunName}
		objClients, err := remediation.ConnectRemote(autoRunExecutor, autoRunVerifier, labContext, remoteEndpoint, objScope)
		if err != nil {
			return fail(3, err.Error())
		}
		if err = objClients.VerifyIdentities(ctx, policy.Namespace); err != nil {
			return fail(3, err.Error())
		}
		var obj runtime.Object
		var matchLabels map[string]string
		switch autoRunKind {
		case "Deployment":
			d, gerr := objClients.Verifier.AppsV1().Deployments(policy.Namespace).Get(ctx, autoRunName, metav1.GetOptions{})
			if gerr != nil {
				return fail(3, gerr.Error())
			}
			obj = d
			if d.Spec.Selector != nil {
				matchLabels = d.Spec.Selector.MatchLabels
			}
		case "StatefulSet":
			s, gerr := objClients.Verifier.AppsV1().StatefulSets(policy.Namespace).Get(ctx, autoRunName, metav1.GetOptions{})
			if gerr != nil {
				return fail(3, gerr.Error())
			}
			obj = s
			if s.Spec.Selector != nil {
				matchLabels = s.Spec.Selector.MatchLabels
			}
		case "DaemonSet":
			ds, gerr := objClients.Verifier.AppsV1().DaemonSets(policy.Namespace).Get(ctx, autoRunName, metav1.GetOptions{})
			if gerr != nil {
				return fail(3, gerr.Error())
			}
			obj = ds
			if ds.Spec.Selector != nil {
				matchLabels = ds.Spec.Selector.MatchLabels
			}
		default:
			return fail(2, "unsupported --kind "+autoRunKind)
		}
		if len(matchLabels) == 0 {
			return fail(3, autoRunKind+"/"+autoRunName+" has no pod selector to scope Pod detection to")
		}
		now := time.Now().UTC()
		bundle, err := remediation.BundleForTarget(obj, autoRunKind, objClients.Cluster, policy.Namespace, now)
		if err != nil {
			return fail(3, err.Error())
		}
		podSelector := remediation.PodSelectorForMatchLabels(matchLabels)
		detectScope := remediation.TargetScope{Namespace: policy.Namespace, Kind: autoRunKind, Name: autoRunName, PodSelector: podSelector}
		detectClients, err := remediation.ConnectRemote(autoRunExecutor, autoRunVerifier, labContext, remoteEndpoint, detectScope)
		if err != nil {
			return fail(3, err.Error())
		}
		if err = detectClients.VerifyIdentities(ctx, policy.Namespace); err != nil {
			return fail(3, err.Error())
		}
		operation, container, err := remediation.SuggestOperation(ctx, detectClients, policy.Namespace, podSelector, detectClients.Cluster)
		if err != nil {
			return fail(3, "detection failed: "+err.Error())
		}
		if operation == "" {
			return json.NewEncoder(out).Encode(map[string]any{"status": "no-action", "reason": "no actionable signal detected"})
		}
		var plan actionplan.Plan
		switch operation {
		case "bump-memory-limit":
			plan, err = actionplan.BuildBumpMemoryLimit(bundle, autoRunKind, autoRunName, container, now)
		default:
			return fail(1, "internal: unsupported suggested operation "+operation)
		}
		if err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		state, err := openState(policy)
		if err != nil {
			return fail(3, err.Error())
		}
		defer state.Close()
		execScope, err := remediation.ScopeForPlan(plan, policy.Node)
		if err != nil {
			return fail(3, err.Error())
		}
		execClients, err := remediation.ConnectRemote(autoRunExecutor, autoRunVerifier, labContext, remoteEndpoint, execScope)
		if err != nil {
			return fail(3, err.Error())
		}
		if execClients.Metrics, err = metricsBackend(autoRunMetricsEndpoint); err != nil {
			return fail(2, err.Error())
		}
		approval, err := remediation.AutoApproveWith(ctx, plan, policy, signer, state, execClients.Verifier, execClients.Metrics, now)
		if err != nil {
			return fail(4, "automatic remediation denied: "+err.Error())
		}
		reload := func() (remediation.Policy, error) {
			var p remediation.Policy
			err := remediation.ReadPrivate(autoRunPolicyPath, &p)
			return p, err
		}
		result, runErr := remediation.Execute(ctx, plan, policy, approval, execClients, state, reload, false)
		if autoRunDB != "" {
			planJSON, jerr := json.Marshal(plan)
			if jerr != nil {
				return fail(1, "cannot marshal plan for persistence: "+jerr.Error())
			}
			resultJSON, jerr := json.Marshal(result)
			if jerr != nil {
				return fail(1, "cannot marshal result for persistence: "+jerr.Error())
			}
			store, serr := incidentstore.Open(autoRunDB)
			if serr != nil {
				return fail(1, "cannot open remediation database: "+serr.Error())
			}
			var finishedAt *time.Time
			if !result.FinishedAt.IsZero() {
				t := result.FinishedAt
				finishedAt = &t
			}
			uerr := store.UpsertRemediation(cmd.Context(), incidentstore.RemediationRecord{
				PlanID: plan.ID, Operation: plan.Operation,
				ResourceKind: plan.Target.Kind, ResourceNamespace: plan.Target.Namespace, ResourceName: plan.Target.Name,
				Status: result.Status, Stage: result.Stage, StartedAt: result.StartedAt, FinishedAt: finishedAt,
				Plan: planJSON, Result: resultJSON, IncidentID: plan.IncidentID,
			})
			closeErr := store.Close()
			if uerr != nil {
				return fail(1, "cannot persist remediation record: "+storageError(uerr))
			}
			if closeErr != nil {
				return fail(1, "cannot close remediation database: "+closeErr.Error())
			}
		}
		if err = json.NewEncoder(out).Encode(result); err != nil {
			return fail(1, "cannot write execution report")
		}
		if runErr != nil {
			if result.Status == "denied" {
				return fail(4, fmt.Sprintf("lab action denied at %s: %s", result.Stage, runErr.Error()))
			}
			return fail(5, fmt.Sprintf("lab action %s at %s: %s", result.Status, result.Stage, runErr.Error()))
		}
		return nil
	}}
	autoRun.Flags().StringVar(&autoRunPolicyPath, "policy", "", "Trusted private lab policy")
	autoRun.Flags().StringVar(&autoRunKeyPath, "key", "", "Trusted private signing key")
	autoRun.Flags().StringVar(&autoRunSignerConfig, "signer-config", "", signerConfigUsage)
	autoRun.Flags().StringVar(&autoRunExecutor, "executor-kubeconfig", "", "Isolated executor credential file")
	autoRun.Flags().StringVar(&autoRunVerifier, "verifier-kubeconfig", "", "Independent read-only verifier credential file")
	autoRun.Flags().StringVar(&autoRunKind, "kind", "", "Target Kind (Deployment, StatefulSet or DaemonSet); must already be in --policy with bump-memory-limit in its own --auto-remediate")
	autoRun.Flags().StringVar(&autoRunName, "name", "", "Target Name")
	autoRun.Flags().DurationVar(&autoRunTimeout, "execution-timeout", 90*time.Second, "Total detect/draft/approve/execute/verify deadline (1s..2m)")
	autoRun.Flags().StringVar(&autoRunDB, "db", "", "Optional SQLite file: persist this plan and its result")
	autoRun.Flags().StringVar(&autoRunMetricsEndpoint, "metrics-endpoint", "", "Optional Prometheus-compatible base URL this target's own declared --slo entries (see 'init') are queried against at verification time; required only if the policy's target actually declares any")
	for _, name := range []string{"preflight", "execute"} {
		var planPath, policyPath, approvalPath, executorPath, verifierPath, dbPath, metricsEndpoint string
		var timeout time.Duration
		preflight := name == "preflight"
		command := &cobra.Command{Use: name, Short: map[bool]string{true: "Run live prechecks and server dry-run without applying", false: "Consume signed approval, apply once and verify independently"}[preflight], Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if planPath == "" || policyPath == "" || executorPath == "" || verifierPath == "" || (!preflight && approvalPath == "") || timeout < time.Second || timeout > 2*time.Minute {
				return fail(2, "explicit plan/policy/isolated kubeconfigs required; execute also requires approval; execution-timeout must be 1s..2m")
			}
			plan, err := actionplan.Load(planPath, time.Now().UTC())
			if err != nil {
				return fail(3, err.Error())
			}
			// An HPA raise is verified over about two minutes of controller
			// syncs; 45s would cut verification short.
			if plan.Operation == "raise-hpa-max" && !cmd.Flags().Changed("execution-timeout") {
				timeout = 2 * time.Minute
			}
			reload := func() (remediation.Policy, error) {
				var p remediation.Policy
				err := remediation.ReadPrivate(policyPath, &p)
				return p, err
			}
			policy, err := reload()
			if err != nil {
				return fail(3, err.Error())
			}
			state, err := openState(policy)
			if err != nil {
				return fail(3, err.Error())
			}
			defer state.Close()
			var approval remediation.Approval
			if !preflight {
				if err = remediation.ReadPrivate(approvalPath, &approval); err != nil {
					return fail(3, err.Error())
				}
			}
			scope, err := remediation.ScopeForPlan(plan, policy.Node)
			if err != nil {
				return fail(3, err.Error())
			}
			clients, err := remediation.ConnectRemote(executorPath, verifierPath, labContext, remoteEndpoint, scope)
			if err != nil {
				return fail(3, err.Error())
			}
			if clients.Metrics, err = metricsBackend(metricsEndpoint); err != nil {
				return fail(2, err.Error())
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			result, runErr := remediation.Execute(ctx, plan, policy, approval, clients, state, reload, preflight)
			if dbPath != "" {
				planJSON, jerr := json.Marshal(plan)
				if jerr != nil {
					return fail(1, "cannot marshal plan for persistence: "+jerr.Error())
				}
				resultJSON, jerr := json.Marshal(result)
				if jerr != nil {
					return fail(1, "cannot marshal result for persistence: "+jerr.Error())
				}
				store, serr := incidentstore.Open(dbPath)
				if serr != nil {
					return fail(1, "cannot open remediation database: "+serr.Error())
				}
				var finishedAt *time.Time
				if !result.FinishedAt.IsZero() {
					t := result.FinishedAt
					finishedAt = &t
				}
				uerr := store.UpsertRemediation(cmd.Context(), incidentstore.RemediationRecord{
					PlanID: plan.ID, Operation: plan.Operation,
					ResourceKind: plan.Target.Kind, ResourceNamespace: plan.Target.Namespace, ResourceName: plan.Target.Name,
					Status: result.Status, Stage: result.Stage, StartedAt: result.StartedAt, FinishedAt: finishedAt,
					Plan: planJSON, Result: resultJSON, IncidentID: plan.IncidentID,
				})
				closeErr := store.Close()
				if uerr != nil {
					return fail(1, "cannot persist remediation record: "+storageError(uerr))
				}
				if closeErr != nil {
					return fail(1, "cannot close remediation database: "+closeErr.Error())
				}
			}
			if err = json.NewEncoder(out).Encode(result); err != nil {
				return fail(1, "cannot write execution report")
			}
			if runErr != nil {
				// "denied" means the run stopped before any mutating call: exit
				// 4. Any other status means an apply was attempted and a live
				// effect may have happened, so it exits 5; silence is never
				// treated as success.
				if result.Status == "denied" {
					return fail(4, fmt.Sprintf("lab action denied at %s: %s", result.Stage, runErr.Error()))
				}
				return fail(5, fmt.Sprintf("lab action %s at %s: %s", result.Status, result.Stage, runErr.Error()))
			}
			return nil
		}}
		command.Flags().StringVar(&planPath, "plan", "", "Fresh typed plan")
		command.Flags().StringVar(&policyPath, "policy", "", "Trusted private lab policy")
		command.Flags().StringVar(&approvalPath, "approval", "", "Signed single-use approval (execute only)")
		command.Flags().StringVar(&executorPath, "executor-kubeconfig", "", "Isolated executor credential file")
		command.Flags().StringVar(&verifierPath, "verifier-kubeconfig", "", "Independent read-only verifier credential file")
		command.Flags().DurationVar(&timeout, "execution-timeout", 45*time.Second, "Total execution/verification deadline (1s..2m); raise-hpa-max plans default to 2m")
		command.Flags().StringVar(&dbPath, "db", "", "Optional SQLite file: persist this plan and its result")
		command.Flags().StringVar(&metricsEndpoint, "metrics-endpoint", "", "Optional Prometheus-compatible base URL this target's own declared --slo entries (see 'init') are queried against at verification time; required only if the target actually declares any")
		root.AddCommand(command)
	}
	root.AddCommand(init, approve, cosign, keygen, autoApprove, breakGlassApprove, autoRun, remediationsListCommand(out, output), remediationsShowCommand(out, output))
	for _, name := range []string{"status", "revoke"} {
		var policyPath string
		command := &cobra.Command{Use: name, Short: map[string]string{"status": "Inspect bounded local audit results and consumed approvals", "revoke": "Disable the policy and invalidate outstanding approvals"}[name], Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
			if policyPath == "" {
				return fail(2, "explicit --policy required")
			}
			var policy remediation.Policy
			var err error
			if cmd.Name() == "revoke" {
				policy, err = remediation.Revoke(policyPath)
			} else {
				err = remediation.ReadPrivate(policyPath, &policy)
			}
			if err != nil {
				return fail(3, err.Error())
			}
			state, err := openState(policy)
			if err != nil {
				return fail(3, err.Error())
			}
			defer state.Close()
			status, err := state.Status(policy)
			if err != nil {
				return fail(3, err.Error())
			}
			return json.NewEncoder(out).Encode(status)
		}}
		command.Flags().StringVar(&policyPath, "policy", "", "Private lab policy file")
		root.AddCommand(command)
	}
	var verifyAuditPolicyPath string
	verifyAudit := &cobra.Command{Use: "verify-audit", Short: "Re-derive the entire audit hash chain from disk and confirm it is unbroken: no gap, no duplicate sequence, no tampered historical record", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if verifyAuditPolicyPath == "" {
			return fail(2, "explicit --policy required")
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(verifyAuditPolicyPath, &policy); err != nil {
			return fail(3, err.Error())
		}
		state, err := openState(policy)
		if err != nil {
			return fail(3, err.Error())
		}
		defer state.Close()
		count, verr := state.VerifyChain()
		if verr != nil {
			_ = json.NewEncoder(out).Encode(map[string]any{"ok": false, "verifiedRecords": count, "error": verr.Error()})
			return fail(5, "audit hash chain verification failed: "+verr.Error())
		}
		return json.NewEncoder(out).Encode(map[string]any{"ok": true, "verifiedRecords": count})
	}}
	verifyAudit.Flags().StringVar(&verifyAuditPolicyPath, "policy", "", "Private lab policy file")
	root.AddCommand(verifyAudit)
	var gwAutoSignerConfig string
	var gwToken, gwPolicy, gwExecutor, gwVerifier, gwAutoKey, gwAddress, gwDB, gwMetricsEndpoint string
	var gwTimeout, gwIdentityBudgetWindow, gwNoProgressWindow time.Duration
	var gwAllowNonLoopback, gwServiceAccountAuth bool
	var gwIdentityBudgetMax, gwNoProgressMinAttempts int
	var gwOIDC oidcFlags
	gateway := &cobra.Command{Use: "serve-gateway", Short: "Serve POST /execute (and, with --auto-approve-key, POST /auto-execute) as an authenticated HTTP execution gateway for external agents -- a transport only, in front of the exact same Execute/AutoApprove this package's CLI commands already use", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if gwToken == "" || gwPolicy == "" || gwExecutor == "" || gwVerifier == "" {
			return fail(2, "serve-gateway requires --token-file, --policy, --executor-kubeconfig and --verifier-kubeconfig")
		}
		token, err := localapi.LoadToken(gwToken)
		if err != nil {
			return fail(2, err.Error())
		}
		connect := func(scope remediation.TargetScope) (remediation.Clients, error) {
			clients, err := remediation.ConnectRemote(gwExecutor, gwVerifier, labContext, remoteEndpoint, scope)
			if err != nil {
				return clients, err
			}
			clients.Metrics, err = metricsBackend(gwMetricsEndpoint)
			return clients, err
		}
		opts := execgateway.Options{
			Token: token, PolicyPath: gwPolicy, Connect: connect, Timeout: gwTimeout, AutoApproveKeyPath: gwAutoKey, AutoApproveSignerConfigPath: gwAutoSignerConfig,
			IdentityBudgetMax: gwIdentityBudgetMax, IdentityBudgetWindow: gwIdentityBudgetWindow,
			NoProgressMinAttempts: gwNoProgressMinAttempts, NoProgressWindow: gwNoProgressWindow,
		}
		sink, err := auditSink(auditSinkURL, auditSinkSecretFile)
		if err != nil {
			return fail(2, err.Error())
		}
		opts.AuditSink = sink
		if gwDB != "" {
			store, err := incidentstore.Open(gwDB)
			if err != nil {
				return fail(2, "cannot open --db: "+err.Error())
			}
			defer store.Close()
			opts.IncidentStore = store
		}
		var reviewers []func(context.Context, string) (string, error)
		if gwServiceAccountAuth {
			restCfg, namespace, err := connectForAuth()
			if err != nil {
				return fail(1, "cannot connect for --serviceaccount-auth: "+err.Error())
			}
			clientset, err := kubernetes.NewForConfig(restCfg)
			if err != nil {
				return fail(1, "cannot build Kubernetes client for --serviceaccount-auth: "+err.Error())
			}
			verifier, err := k8sauth.New(clientset, namespace)
			if err != nil {
				return fail(2, err.Error())
			}
			reviewers = append(reviewers, verifier.Verify)
		}
		oidcReviewer, err := gwOIDC.reviewer(logFor(cmd, "oidc"))
		if err != nil {
			return fail(2, err.Error())
		}
		if oidcReviewer != nil {
			reviewers = append(reviewers, oidcReviewer)
		}
		if len(reviewers) > 0 {
			opts.TokenReviewer = oidc.Chain(reviewers...)
		}
		log := logFor(cmd, "exec-gateway")
		opts.Logger = log
		handler, err := execgateway.New(opts)
		if err != nil {
			return fail(2, err.Error())
		}
		return runLogged(cmd, log, "lab-remediate gateway (execution gateway)", []logx.Field{logx.F("listen", gwAddress), logx.F("policy", gwPolicy), logx.F("timeout", gwTimeout), logx.F("auth", authSummary("token-file", gwServiceAccountAuth, gwOIDC.issuerURL)), logx.F("identity budget", fmt.Sprintf("%d per %s", gwIdentityBudgetMax, gwIdentityBudgetWindow)), logx.F("db", orOff(gwDB))}, func() error {
			if err := execgateway.Serve(cmd.Context(), gwAddress, handler, gwAllowNonLoopback, func(a string) { log.Infof("Authenticated execution gateway listening on %s", a) }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	gateway.Flags().StringVar(&gwToken, "token-file", "", "Private gateway token file (same format as 'k8g api-token')")
	gateway.Flags().StringVar(&gwPolicy, "policy", "", "Trusted private lab policy (re-read fresh on every request)")
	gateway.Flags().StringVar(&gwExecutor, "executor-kubeconfig", "", "Isolated executor credential file")
	gateway.Flags().StringVar(&gwVerifier, "verifier-kubeconfig", "", "Independent read-only verifier credential file")
	gateway.Flags().StringVar(&gwAutoKey, "auto-approve-key", "", "Enable POST /auto-execute, signing with this auto-approve key (held server-side only, never returned to a caller) -- omit to serve /execute only")
	gateway.Flags().StringVar(&gwAutoSignerConfig, "auto-approve-signer-config", "", "Like --auto-approve-key, but signs through the external signer this private config describes (see 'lab-remediate approve --signer-config')")
	gateway.Flags().StringVar(&gwAddress, "listen", "127.0.0.1:8096", "Literal loopback IP and port")
	gateway.Flags().DurationVar(&gwTimeout, "execution-timeout", 45*time.Second, "Total execution/verification deadline per request (1s..2m)")
	gateway.Flags().BoolVar(&gwAllowNonLoopback, "allow-nonloopback-bind", false, "Allow binding a non-loopback address; only the auth/rate-limit checks protect it then, not unreachability")
	gateway.Flags().BoolVar(&gwServiceAccountAuth, "serviceaccount-auth", false, "Additionally accept Kubernetes ServiceAccount tokens (TokenReview-verified), each mapped to its own distinct identity for the kill-switch/budget checks below -- alongside, never instead of, --token-file")
	gateway.Flags().StringVar(&gwOIDC.issuerURL, "oidc-issuer-url", "", "Additionally accept OIDC ID tokens from this issuer, each mapped to its own distinct identity -- alongside, never instead of, --token-file")
	gateway.Flags().StringVar(&gwOIDC.audience, "oidc-audience", "", "Required OIDC audience claim (with --oidc-issuer-url)")
	gateway.Flags().StringVar(&gwDB, "db", "", "Optional SQLite file: persist every execution attempt (plan, result, identity) and enable --no-progress-* automatic suspension")
	gateway.Flags().StringVar(&gwMetricsEndpoint, "metrics-endpoint", "", "Prometheus-compatible base URL queried for any SLOs a target declares; required if any are declared")
	gateway.Flags().IntVar(&gwIdentityBudgetMax, "identity-budget-max", 0, "Maximum /execute or /auto-execute requests one identity may make across ALL targets within --identity-budget-window; 0 disables this check")
	gateway.Flags().DurationVar(&gwIdentityBudgetWindow, "identity-budget-window", 0, "Trailing window --identity-budget-max is measured over; 0 disables this check")
	gateway.Flags().IntVar(&gwNoProgressMinAttempts, "no-progress-min-attempts", 0, "Automatically suspend (kill-switch) an identity once it has made this many remediation attempts against the same still-unresolved incident within --no-progress-window; requires --db; 0 disables this check")
	gateway.Flags().DurationVar(&gwNoProgressWindow, "no-progress-window", 0, "Trailing window --no-progress-min-attempts is measured over; requires --db; 0 disables this check")
	root.AddCommand(gateway)
	var suspendPolicy, suspendIdentity, suspendReason string
	suspend := &cobra.Command{Use: "suspend", Short: "Kill-switch: durably suspend an identity so every subsequent execgateway /execute and /auto-execute request from it is refused until 'resume'", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if suspendPolicy == "" {
			return fail(2, "explicit --policy required")
		}
		if suspendReason == "" {
			return fail(2, "explicit --reason required -- a kill switch without an audited reason is not reviewable later")
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(suspendPolicy, &policy); err != nil {
			return fail(3, err.Error())
		}
		state, err := openState(policy)
		if err != nil {
			return fail(3, err.Error())
		}
		defer state.Close()
		if err := state.Suspend(suspendIdentity, suspendReason, time.Now().UTC()); err != nil {
			return fail(3, err.Error())
		}
		_, err = fmt.Fprintf(out, "Suspended identity %q\n", suspendIdentity)
		return err
	}}
	suspend.Flags().StringVar(&suspendPolicy, "policy", "", "Private lab policy file")
	suspend.Flags().StringVar(&suspendIdentity, "identity", "", "Identity to suspend (\"\" is the shared static-token sentinel used when no TokenReviewer is configured)")
	suspend.Flags().StringVar(&suspendReason, "reason", "", "Mandatory, audited reason this identity is being suspended")
	root.AddCommand(suspend)
	var resumePolicy, resumeIdentity string
	resume := &cobra.Command{Use: "resume", Short: "Reverse 'suspend': let a previously kill-switched identity execute again", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if resumePolicy == "" {
			return fail(2, "explicit --policy required")
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(resumePolicy, &policy); err != nil {
			return fail(3, err.Error())
		}
		state, err := openState(policy)
		if err != nil {
			return fail(3, err.Error())
		}
		defer state.Close()
		if err := state.Resume(resumeIdentity); err != nil {
			return fail(3, err.Error())
		}
		_, err = fmt.Fprintf(out, "Resumed identity %q\n", resumeIdentity)
		return err
	}}
	resume.Flags().StringVar(&resumePolicy, "policy", "", "Private lab policy file")
	resume.Flags().StringVar(&resumeIdentity, "identity", "", "Identity to resume")
	root.AddCommand(resume)
	var suspendedPolicy, suspendedIdentity string
	suspended := &cobra.Command{Use: "suspended", Short: "Report whether one identity is currently kill-switched", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if suspendedPolicy == "" {
			return fail(2, "explicit --policy required")
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(suspendedPolicy, &policy); err != nil {
			return fail(3, err.Error())
		}
		state, err := openState(policy)
		if err != nil {
			return fail(3, err.Error())
		}
		defer state.Close()
		isSuspended, rec, err := state.Suspended(suspendedIdentity)
		if err != nil {
			return fail(3, err.Error())
		}
		return json.NewEncoder(out).Encode(map[string]any{"suspended": isSuspended, "record": rec})
	}}
	suspended.Flags().StringVar(&suspendedPolicy, "policy", "", "Private lab policy file")
	suspended.Flags().StringVar(&suspendedIdentity, "identity", "", "Identity to check")
	root.AddCommand(suspended)
	return root
}
