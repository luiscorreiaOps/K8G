package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/domain"
	"github.com/luiscorreiaOps/K8G/internal/evidence"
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

// adminAuditFailure describes an AuditAdmin error for an action that
// already took effect: a record written locally but not shipped to the
// audit sink is not the same as no record at all.
func adminAuditFailure(action string, err error) string {
	if errors.Is(err, remediation.ErrAuditNotShipped) {
		return "the " + action + " was written to the local audit log, but the audit sink refused it: " + err.Error()
	}
	return "the " + action + " was not recorded in the audit log: " + err.Error()
}

const signerConfigUsage = "Private signer config file for a key held in a KMS, HSM or Vault; use instead of --key"

// signerConfigHelp explains --signer-config in the Long of every command
// that signs.
const signerConfigHelp = `To keep the signing key outside K8G (KMS, HSM, Vault), pass --signer-config
instead of --key: a private JSON file naming a command that receives the
bytes to sign on stdin and prints a base64 Ed25519 signature, which K8G
verifies before writing anything. See docs/security/approval-keys.md.`

// auditSinkRequirement resolves --require-audit-sink with the config
// file's remediation.requireAuditSink. Both declaring different values is
// an error: neither overrides the other.
func auditSinkRequirement(flagValue string, cfg *config.Config) (string, error) {
	if flagValue != "" && flagValue != "on" && flagValue != "off" {
		return "", fail(2, `--require-audit-sink must be "on" or "off"`)
	}
	fileValue := ""
	if cfg != nil && cfg.Remediation != nil {
		fileValue = cfg.Remediation.RequireAuditSink
	}
	if flagValue != "" && fileValue != "" && flagValue != fileValue {
		return "", fail(2, fmt.Sprintf("--require-audit-sink %s conflicts with remediation.requireAuditSink %q in %s: neither overrides the other, so change one of them", flagValue, fileValue, cfg.Source))
	}
	if flagValue != "" {
		return flagValue, nil
	}
	return fileValue, nil
}

// checkAuditSinkRequirement refuses to run remediation against a
// non-loopback API server without an external audit sink, unless the
// operator declared the requirement off.
func checkAuditSinkRequirement(flagValue string, cfg *config.Config, remoteEndpoint string, sink remediation.AuditSink) error {
	declaration, err := auditSinkRequirement(flagValue, cfg)
	if err != nil {
		return err
	}
	required, err := remediation.AuditSinkRequired(declaration, remoteEndpoint != "")
	if err != nil {
		return fail(2, err.Error())
	}
	if !required || sink != nil {
		return nil
	}
	if declaration == "on" {
		return fail(2, "an external audit sink is required (declared \"on\"): set --audit-sink-url and --audit-sink-secret-file")
	}
	return fail(2, "an external audit sink is required when remediation reaches a non-loopback API server (--allow-remote-endpoint): the local audit log can be rewritten by anyone who controls this machine. Set --audit-sink-url and --audit-sink-secret-file, or declare --require-audit-sink=off (or remediation.requireAuditSink \"off\" in --config) to keep the log only here")
}

// clusterGuardRequirement resolves --require-cluster-guard with the config
// file's remediation.requireClusterGuard into whether Execute must find the
// policy's cluster guard applied. Both declaring different values is an
// error: neither overrides the other. Unset requires the guard only when
// remediation reaches a non-loopback API server.
func clusterGuardRequirement(flagValue string, cfg *config.Config, remoteEndpoint string) (bool, error) {
	if flagValue != "" && flagValue != "on" && flagValue != "off" {
		return false, fail(2, `--require-cluster-guard must be "on" or "off"`)
	}
	fileValue := ""
	if cfg != nil && cfg.Remediation != nil {
		fileValue = cfg.Remediation.RequireClusterGuard
	}
	if flagValue != "" && fileValue != "" && flagValue != fileValue {
		return false, fail(2, fmt.Sprintf("--require-cluster-guard %s conflicts with remediation.requireClusterGuard %q in %s: neither overrides the other, so change one of them", flagValue, fileValue, cfg.Source))
	}
	declaration := flagValue
	if declaration == "" {
		declaration = fileValue
	}
	required, err := remediation.ClusterGuardRequired(declaration, remoteEndpoint != "")
	if err != nil {
		return false, fail(2, err.Error())
	}
	return required, nil
}

// clusterGuardInstruction is what 'init' and 'cluster-guard' tell the
// operator after writing the guard.
func clusterGuardInstruction(path string) string {
	return "Cluster guard written to " + path + ".\n" +
		"A cluster administrator applies it once, in place of a hand-written executor Role:\n" +
		"  kubectl apply -f " + path + "\n" +
		"The API server then refuses any executor change this policy does not declare.\n"
}

func remediateCommand(out io.Writer, cfg *config.Config, output *string, connectForAuth func() (*rest.Config, string, error)) *cobra.Command {
	root := &cobra.Command{Use: "lab-remediate", Short: "Explicit signed execution for an operator-allowlisted set of disposable lab targets only"}
	root.Long = `Apply one reviewed remediation plan to a disposable lab cluster, under a
signed, single-use approval, and verify the result. This is the only part
of K8G that changes a cluster, and only for the targets and operations an
operator listed in a private lab policy.

The usual flow: create the policy and keys once with 'init'; draft a plan
with 'k8g plan <operation> ... --export plan.json' and review it; sign it
with 'approve'; check it with 'preflight'; apply it with 'execute'. Plans
expire 5 minutes after they are drafted. 'status', 'verify-audit' and
'revoke' inspect or shut down a policy.

Safety facts:
  - Every run re-checks the live target, does a server-side dry-run,
    applies once and verifies through a separate read-only credential.
  - Executor and verifier use their own kubeconfigs, pinned to
    --lab-context and to a loopback API server; --allow-remote-endpoint
    names a disposable non-loopback cluster explicitly.
  - Every step goes to a hash-chained audit log in the policy's state.
  - 'init' writes cluster-guard.yaml; once a cluster administrator applies
    it, the API server refuses any executor change the policy does not
    declare. With --allow-remote-endpoint, 'execute' refuses to act until
    it is applied (--require-cluster-guard).
  - Approval without a human ('auto-approve', 'auto-run', the gateway's
    /auto-execute) covers only operations a target opted into at 'init',
    with a cooldown and an attempt budget.

See docs/remediation-operations.md.`
	root.Example = `# Create a lab policy for one Deployment in the shop namespace
k8g lab-remediate init --enable-lab --directory ./lab --namespace shop \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --target Deployment/checkout:restart

# Draft a plan, review it, then sign it with the approver key
k8g plan restart deployment/checkout -n shop --export plan.json
k8g lab-remediate approve --plan plan.json --policy ./lab/policy.json \
  --key ./lab/approver-key.json --confirm-plan <plan-id> --out approval.json

# Apply the approved plan once and verify it
k8g lab-remediate execute --plan plan.json --policy ./lab/policy.json \
  --approval approval.json --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig`
	var labContext, labNode, remoteEndpoint string
	root.PersistentFlags().StringVar(&labContext, "lab-context", "kind-k8g-lab", "Kubeconfig context the executor and verifier credentials must use")
	root.PersistentFlags().StringVar(&remoteEndpoint, "allow-remote-endpoint", "", "API server host[:port] of a disposable non-loopback cluster to allow; empty allows only loopback")
	var auditSinkURL, auditSinkSecretFile, requireAuditSink string
	root.PersistentFlags().StringVar(&requireAuditSink, "require-audit-sink", "", `Require --audit-sink-url: "on" always, "off" never (the local log is declared enough); unset requires it only with --allow-remote-endpoint`)
	root.PersistentFlags().StringVar(&auditSinkURL, "audit-sink-url", "", "HTTPS URL that receives a signed copy of each audit record; a failed delivery stops the run")
	root.PersistentFlags().StringVar(&auditSinkSecretFile, "audit-sink-secret-file", "", "Private file (at least 16 bytes) that signs --audit-sink-url deliveries; set both together")
	var requireClusterGuard string
	root.PersistentFlags().StringVar(&requireClusterGuard, "require-cluster-guard", "", `Check before acting that the policy's cluster-guard.yaml is applied: "on" always, "off" never; unset checks only with --allow-remote-endpoint`)
	// guardRequired resolves the cluster guard requirement for commands
	// that change the cluster.
	guardRequired := func() (bool, error) {
		return clusterGuardRequirement(requireClusterGuard, cfg, remoteEndpoint)
	}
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
	// openExecState is openState for commands that reach the cluster to
	// change it: it also enforces the audit sink requirement.
	openExecState := func(policy remediation.Policy) (*remediation.State, error) {
		sink, err := auditSink(auditSinkURL, auditSinkSecretFile)
		if err != nil {
			return nil, err
		}
		if err := checkAuditSinkRequirement(requireAuditSink, cfg, remoteEndpoint, sink); err != nil {
			return nil, err
		}
		return openState(policy)
	}
	root.PersistentFlags().StringVar(&labNode, "lab-node", "k8g-lab-control-plane", "Node name 'init' checks to confirm it reached the lab cluster; stored in the policy")
	var directory, initExecutor, initVerifier, namespace string
	var enable bool
	var targetFlags, autoFlags, sloFlags []string
	var autoCooldown, autoBudgetWindow time.Duration
	var autoBudgetMax int
	var enableBreakGlass, breakGlassBypassesQuorum bool
	var approverPublicKey, breakGlassPublicKey, guardOut string
	var coApproverPublicKeys []string
	var requiredApprovals int
	init := &cobra.Command{Use: "init", Short: "Create a new lab policy, approval keys and state", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if !enable || directory == "" || initExecutor == "" || initVerifier == "" || namespace == "" || len(targetFlags) == 0 {
			return fail(2, "init requires --enable-lab, --directory, --namespace, separate executor/verifier kubeconfigs and at least one --target")
		}
		if guardOut != "" {
			if _, err := os.Lstat(guardOut); err == nil {
				return fail(2, "--cluster-guard-out "+guardOut+" already exists; init never overwrites a file")
			}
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
		policy, err := remediation.InitializeWithKeys(directory, envClients.Cluster, namespace, labNode, targets, autoCooldown, autoBudgetWindow, autoBudgetMax, enableBreakGlass, keys)
		if err != nil {
			return fail(1, "cannot initialize new lab authority: "+err.Error())
		}
		policyPath := filepath.Join(directory, "policy.json")
		guardPath := guardOut
		if guardPath == "" {
			guardPath = filepath.Join(directory, remediation.ClusterGuardFile)
		}
		if _, err = remediation.WriteClusterGuard(guardPath, policy); err != nil {
			return fail(1, "the policy was created but its cluster guard was not written ("+err.Error()+"); write it with 'k8g lab-remediate cluster-guard --policy "+policyPath+" --out <file>'")
		}
		fmt.Fprint(cmd.ErrOrStderr(), clusterGuardInstruction(guardPath))
		result := map[string]string{"policy": policyPath, "state": filepath.Join(directory, "state"), "clusterGuard": guardPath, "scope": "disposable-lab-only"}
		if approverPublicKey == "" {
			result["signingKey"] = filepath.Join(directory, "approver-key.json")
		}
		if enableBreakGlass && breakGlassPublicKey == "" {
			result["breakGlassKey"] = filepath.Join(directory, "breakglass-key.json")
		}
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(result)
	}}
	init.Long = `Create a new lab policy: the private file that lists which targets in one
disposable namespace may be changed, and with which operations. It also
creates the approver signing key and the audit state, and prints their
paths as JSON. Run it once per lab, before any other lab-remediate command.

Before writing anything, init connects with the executor and verifier
kubeconfigs, checks that they are separate identities, that they use the
--lab-context context and that the --lab-node node exists, and reads
every target.

Each --target is "Kind/Name:operations", for example
"Deployment/checkout:restart,fix-probe". When the operations include scale
or raise-hpa-max, add ":min:max" to bound the replica count (for
raise-hpa-max, the HPA's new maxReplicas). Operation names: scale, restart,
fix-probe, bump-memory-limit, bump-cpu-limit, bump-cpu-request,
bump-memory-request, raise-hpa-max.

Approval without a human is off by default. To allow it, list operations
in --auto-remediate and also set --auto-cooldown, --auto-budget-window
and --auto-budget-max.

Each --slo adds a PromQL check that must hold after a change, on top of
rollout health, for example
"Deployment/checkout:error-rate:lte:0.01:<promql-query>". The comparison
is one of gte, gt, lte, lt or eq; 'execute' then needs --metrics-endpoint.

init also writes cluster-guard.yaml (or --cluster-guard-out): the executor
Role, and an admission policy that lets the executor change only these
targets, only the way their operations do. A cluster administrator applies
it once with 'kubectl apply -f'. The API server then enforces the policy
even against someone who holds the lab directory and the executor token.

The directory must not exist; init never reuses or overwrites one. Keep it
private: approver-key.json signs approvals. To keep that key outside K8G,
pass --approver-public-key instead. For multi-person approval, add each
other approver with --co-approver-public-key and set --required-approvals.

See docs/remediation-operations.md and docs/security/approval-keys.md.`
	init.Example = `# Allow restart and fix-probe on one Deployment of a kind lab
k8g lab-remediate init --enable-lab --directory ./lab --namespace shop \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --target Deployment/checkout:restart,fix-probe

# Allow scaling between 1 and 5 replicas
k8g lab-remediate init --enable-lab --directory ./lab --namespace shop \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --target Deployment/checkout:scale:1:5

# Let bump-memory-limit run without a human, at most 3 times a day
k8g lab-remediate init --enable-lab --directory ./lab --namespace shop \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --target Deployment/checkout:bump-memory-limit \
  --auto-remediate Deployment/checkout:bump-memory-limit \
  --auto-cooldown 30m --auto-budget-window 24h --auto-budget-max 3

# Require two distinct approvers for every approval
k8g lab-remediate init --enable-lab --directory ./lab --namespace shop \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --target Deployment/checkout:restart \
  --co-approver-public-key <base64-public-key> --required-approvals 2`
	init.Flags().StringVar(&directory, "directory", "", "New directory (created 0700) for the policy, keys and state; never reused")
	init.Flags().StringVar(&initExecutor, "executor-kubeconfig", "", "Kubeconfig of the isolated executor ServiceAccount that applies changes")
	init.Flags().StringVar(&initVerifier, "verifier-kubeconfig", "", "Kubeconfig of a separate, read-only ServiceAccount that verifies results")
	init.Flags().StringVar(&namespace, "namespace", "", "The one disposable lab namespace that every target lives in")
	init.Flags().StringArrayVar(&targetFlags, "target", nil, `Target and its allowed operations; repeatable. Format: "Kind/Name:op1,op2[:min:max]"`)
	init.Flags().BoolVar(&enable, "enable-lab", false, "Required: confirm this policy is for a disposable lab")
	init.Flags().StringArrayVar(&autoFlags, "auto-remediate", nil, `Operations from a --target that may run without a human; repeatable. Format: "Kind/Name:op1,op2"`)
	init.Flags().DurationVar(&autoCooldown, "auto-cooldown", 0, "Minimum time between automatic attempts on one target, at least 1m; needed with --auto-remediate")
	init.Flags().DurationVar(&autoBudgetWindow, "auto-budget-window", 0, "Window --auto-budget-max counts over, at most 168h; needed with --auto-remediate")
	init.Flags().IntVar(&autoBudgetMax, "auto-budget-max", 0, "Most automatic attempts per target in the window, at most 20; needed with --auto-remediate")
	init.Flags().BoolVar(&enableBreakGlass, "enable-break-glass", false, "Also generate a separate break-glass key for emergency approvals")
	init.Flags().StringVar(&approverPublicKey, "approver-public-key", "", "Base64 Ed25519 public key of an approver key held outside K8G; no local key is created")
	init.Flags().StringArrayVar(&coApproverPublicKeys, "co-approver-public-key", nil, "Base64 Ed25519 public key of another trusted approver (see 'keygen'); repeatable")
	init.Flags().IntVar(&requiredApprovals, "required-approvals", 0, "Distinct approver signatures each approval needs (0 means 1); above 1 forbids --auto-remediate")
	init.Flags().StringVar(&breakGlassPublicKey, "break-glass-public-key", "", "Base64 Ed25519 public key of a break-glass key held outside K8G; enables break-glass")
	init.Flags().BoolVar(&breakGlassBypassesQuorum, "break-glass-bypasses-quorum", false, "Let one break-glass signature satisfy --required-approvals above 1")
	init.Flags().StringVar(&guardOut, "cluster-guard-out", "", "New file for the cluster guard manifest; default cluster-guard.yaml in --directory")
	init.Flags().StringArrayVar(&sloFlags, "slo", nil, `PromQL check that must hold after a change; repeatable. Format: "Kind/Name:name:op:value:query"`)
	var planFile, policyFile, keyFile, signerConfigFile, confirm, approvalOut string
	var allowRollback bool
	approve := &cobra.Command{Use: "approve", Short: "Sign a reviewed plan with the approver key", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(approval)
	}}
	approve.Long = `Sign one plan you have reviewed and write a single-use approval file that
'execute' needs. The approval is bound to the exact plan, the policy and a
short validity window; it cannot be reused or applied to anything else.

Read the plan file first. Pass its "id" to --confirm-plan: approve refuses
if it does not match, so you cannot sign a plan you did not look at. The
plan must still be fresh (plans expire 5 minutes after they are drafted).

If the policy requires several approvers, hand the approval to the next
approver for 'cosign'. --allow-rollback lets 'execute' undo the change if
the apply outcome is unknown and later found to differ from both the
expected and the previous state.

` + signerConfigHelp
	approve.Example = `# Sign a reviewed plan with the local approver key
k8g lab-remediate approve --plan plan.json --policy ./lab/policy.json \
  --key ./lab/approver-key.json --confirm-plan <plan-id> --out approval.json

# Sign through a key held in a KMS or Vault
k8g lab-remediate approve --plan plan.json --policy ./lab/policy.json \
  --signer-config signer.json --confirm-plan <plan-id> --out approval.json

# Also allow execute to roll the change back if it diverges
k8g lab-remediate approve --plan plan.json --policy ./lab/policy.json \
  --key ./lab/approver-key.json --confirm-plan <plan-id> \
  --allow-rollback --out approval.json`
	approve.Flags().StringVar(&planFile, "plan", "", "Plan file to sign, from 'k8g plan ... --export'; must not be expired")
	approve.Flags().StringVar(&policyFile, "policy", "", "Private lab policy file created by 'init'")
	approve.Flags().StringVar(&keyFile, "key", "", "Private approver key file; execute never needs it")
	approve.Flags().StringVar(&signerConfigFile, "signer-config", "", signerConfigUsage)
	approve.Flags().StringVar(&confirm, "confirm-plan", "", "ID of the plan you reviewed; must match the plan's id exactly")
	approve.Flags().StringVar(&approvalOut, "out", "", "New private file to write the approval to")
	var csPlanFile, csPolicyFile, csApprovalFile, csKeyFile, csSignerConfigFile, csConfirm, csOut string
	cosign := &cobra.Command{Use: "cosign", Short: "Add another approver's signature to an approval", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(cosigned)
	}}
	cosign.Long = `Add your signature to an approval another approver already signed, for a
policy created with --required-approvals above 1. 'execute' accepts the
approval only once it carries that many signatures from distinct trusted
keys.

Review the plan yourself and pass its "id" to --confirm-plan; cosign
refuses if the plan, policy or approval do not match. It writes a new
approval file and leaves the input unchanged.

` + signerConfigHelp
	cosign.Example = `# Second approver adds a signature with their own key
k8g lab-remediate cosign --plan plan.json --policy ./lab/policy.json \
  --approval approval.json --key ~/approver-2.json \
  --confirm-plan <plan-id> --out approval-2.json

# Co-sign through a key held in a KMS or Vault
k8g lab-remediate cosign --plan plan.json --policy ./lab/policy.json \
  --approval approval.json --signer-config signer.json \
  --confirm-plan <plan-id> --out approval-2.json`
	cosign.Flags().StringVar(&csPlanFile, "plan", "", "Plan the approval was issued for; review it before co-signing")
	cosign.Flags().StringVar(&csPolicyFile, "policy", "", "Private lab policy file created by 'init'")
	cosign.Flags().StringVar(&csApprovalFile, "approval", "", "Approval file from 'approve' or an earlier 'cosign'")
	cosign.Flags().StringVar(&csKeyFile, "key", "", "Your private approver key file")
	cosign.Flags().StringVar(&csSignerConfigFile, "signer-config", "", signerConfigUsage)
	cosign.Flags().StringVar(&csConfirm, "confirm-plan", "", "ID of the plan you reviewed; must match the plan's id exactly")
	cosign.Flags().StringVar(&csOut, "out", "", "New private file to write the co-signed approval to")
	var keygenOut string
	keygen := &cobra.Command{Use: "keygen", Short: "Generate an approver key and print its public key", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(map[string]string{"key": keygenOut, "publicKey": public, "keyID": remediation.ApproverKeyID(public)})
	}}
	keygen.Long = `Generate a new Ed25519 approver key, typically for a second approver, and
print its file path, public key and key ID as JSON. The private key is
written with mode 0600 and never overwrites an existing file.

Pass the printed public key to 'init --co-approver-public-key'; the new
approver then signs with 'cosign --key'. See
docs/security/approval-keys.md.`
	keygen.Example = `# Create a key for a second approver
k8g lab-remediate keygen --out ~/approver-2.json`
	keygen.Flags().StringVar(&keygenOut, "out", "", "New private key file (written 0600, never overwritten)")
	approve.Flags().BoolVar(&allowRollback, "allow-rollback", false, "Let execute roll the change back if its outcome is unknown and later found to diverge")
	var autoSignerConfigFile string
	var autoPlanFile, autoPolicyFile, autoKeyFile, autoApprovalOut, autoExecutorPath, autoVerifierPath, autoMetricsEndpoint string
	autoApprove := &cobra.Command{Use: "auto-approve", Short: "Sign a plan without review if the policy allows it", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(approval)
	}}
	autoApprove.Long = `Sign a plan with no human review, writing the same kind of approval file
'approve' does. It signs only when all of these hold, and exits 4 with the
reason otherwise:
  - the policy lists the plan's operation for that target in
    --auto-remediate (set at 'init');
  - the target is outside its cooldown and within its attempt budget;
  - the target does not already look like an active incident: its
    dependent Services have ready endpoints and its declared SLOs hold.

The kubeconfigs are used only to read the target's current health. Apply
the result with 'execute'. To detect, draft, approve and apply in one step,
use 'auto-run'.

` + signerConfigHelp
	autoApprove.Example = `# Sign a pre-authorized plan if the policy and live health allow it
k8g lab-remediate auto-approve --plan plan.json --policy ./lab/policy.json \
  --key ./lab/approver-key.json --out approval.json \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig

# Same, for a target that declares SLOs
k8g lab-remediate auto-approve --plan plan.json --policy ./lab/policy.json \
  --key ./lab/approver-key.json --out approval.json \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --metrics-endpoint http://prometheus.monitoring:9090`
	autoApprove.Flags().StringVar(&autoPlanFile, "plan", "", "Plan file to sign, from 'k8g plan ... --export'; must not be expired")
	autoApprove.Flags().StringVar(&autoPolicyFile, "policy", "", "Private lab policy file created by 'init'")
	autoApprove.Flags().StringVar(&autoKeyFile, "key", "", "Private approver key file")
	autoApprove.Flags().StringVar(&autoSignerConfigFile, "signer-config", "", signerConfigUsage)
	autoApprove.Flags().StringVar(&autoApprovalOut, "out", "", "New private file to write the approval to")
	autoApprove.Flags().StringVar(&autoExecutorPath, "executor-kubeconfig", "", "Executor kubeconfig; used here only to check the target's current health")
	autoApprove.Flags().StringVar(&autoVerifierPath, "verifier-kubeconfig", "", "Read-only verifier kubeconfig used to check the target's current health")
	autoApprove.Flags().StringVar(&autoMetricsEndpoint, "metrics-endpoint", "", "Prometheus-compatible base URL for the target's SLOs; required if it declares any")
	var bgPlanFile, bgPolicyFile, bgKeyFile, bgSignerConfigFile, bgConfirm, bgReason, bgApprovalOut string
	breakGlassApprove := &cobra.Command{Use: "break-glass-approve", Short: "Sign a plan in an emergency with the break-glass key", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(approval)
	}}
	breakGlassApprove.Long = `Sign a plan with the separate break-glass key when the normal approvers
are not available, and record a mandatory reason in the audit log. Use it
only for emergencies; every use is attributable and reviewable later.

Break-glass is not a policy bypass: the plan must still target an
operation the policy allows, and 'execute' runs every usual check. It
works only if 'init' was given --enable-break-glass or a break-glass key
with --break-glass-public-key. When the policy needs several approvers,
a break-glass signature counts as one of them unless 'init' was given
the --break-glass-bypasses-quorum flag.

` + signerConfigHelp
	breakGlassApprove.Example = `# Approve an emergency restart with the break-glass key
k8g lab-remediate break-glass-approve --plan plan.json \
  --policy ./lab/policy.json --key ./lab/breakglass-key.json \
  --confirm-plan <plan-id> --reason "checkout down, approvers offline" \
  --out approval.json`
	breakGlassApprove.Flags().StringVar(&bgPlanFile, "plan", "", "Plan file to sign, from 'k8g plan ... --export'; must not be expired")
	breakGlassApprove.Flags().StringVar(&bgPolicyFile, "policy", "", "Private lab policy file created by 'init'")
	breakGlassApprove.Flags().StringVar(&bgKeyFile, "key", "", "Private break-glass key file (never the normal approver key)")
	breakGlassApprove.Flags().StringVar(&bgSignerConfigFile, "signer-config", "", signerConfigUsage)
	breakGlassApprove.Flags().StringVar(&bgConfirm, "confirm-plan", "", "ID of the plan you reviewed; must match the plan's id exactly")
	breakGlassApprove.Flags().StringVar(&bgReason, "reason", "", "Required justification, at least 10 characters; recorded in the audit log")
	breakGlassApprove.Flags().StringVar(&bgApprovalOut, "out", "", "New private file to write the approval to")
	var autoRunSignerConfig string
	var autoRunPolicyPath, autoRunKeyPath, autoRunExecutor, autoRunVerifier, autoRunKind, autoRunName, autoRunDB, autoRunMetricsEndpoint string
	var autoRunTimeout time.Duration
	autoRun := &cobra.Command{Use: "auto-run", Short: "Detect and fix an OOMKilled target end to end", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if autoRunPolicyPath == "" || (autoRunKeyPath == "") == (autoRunSignerConfig == "") || autoRunExecutor == "" || autoRunVerifier == "" || autoRunKind == "" || autoRunName == "" || autoRunTimeout < time.Second || autoRunTimeout > 2*time.Minute {
			return fail(2, "auto-run requires --policy, exactly one of --key or --signer-config, --executor-kubeconfig, --verifier-kubeconfig, --kind and --name; --execution-timeout must be 1s..2m")
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(autoRunPolicyPath, &policy); err != nil {
			return fail(3, err.Error())
		}
		// A revoked policy stops here, before any cluster read: detection
		// on a lab that was switched off is not a run to report as clean.
		if err := policy.Validate(); err != nil {
			return fail(4, err.Error())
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
		ctx, cancel := context.WithTimeout(remediation.WithRequester(cmd.Context(), remediation.LocalRequester()), autoRunTimeout)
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
		// Detection counts only this workload's own Pods: another one's
		// Pods with the same labels are not its signal.
		owner := remediation.PodOwner{Kind: autoRunKind, Name: autoRunName}
		if m, ok := obj.(metav1.Object); ok {
			owner.UID = m.GetUID()
		}
		detectScope := remediation.TargetScope{Namespace: policy.Namespace, Kind: autoRunKind, Name: autoRunName, PodSelector: podSelector}
		detectClients, err := remediation.ConnectRemote(autoRunExecutor, autoRunVerifier, labContext, remoteEndpoint, detectScope)
		if err != nil {
			return fail(3, err.Error())
		}
		if err = detectClients.VerifyIdentities(ctx, policy.Namespace); err != nil {
			return fail(3, err.Error())
		}
		operation, container, err := remediation.SuggestOperation(ctx, detectClients, policy.Namespace, podSelector, owner, detectClients.Cluster)
		if err != nil {
			return fail(3, "detection failed: "+err.Error())
		}
		if operation == "" {
			return json.NewEncoder(evidence.JSONWriter(out)).Encode(map[string]any{"status": "no-action", "reason": "no actionable signal detected"})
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
		// The plan names the Pods detection judged, so execution can
		// confirm that an unavailable target is down because of this OOM.
		plan = actionplan.WithPodSelector(plan, podSelector)
		if err = actionplan.Validate(plan, now); err != nil {
			return fail(3, "cannot draft plan: "+err.Error())
		}
		state, err := openExecState(policy)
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
		if execClients.RequireClusterGuard, err = guardRequired(); err != nil {
			return err
		}
		// Checked before AutoApprove records the attempt, so a guard that
		// is not applied yet does not spend cooldown or budget.
		if err = remediation.CheckClusterGuard(ctx, execClients, policy); err != nil {
			return fail(4, "lab action denied at cluster-guard: "+err.Error())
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
		if err = json.NewEncoder(evidence.JSONWriter(out)).Encode(result); err != nil {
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
	autoRun.Long = `Run the whole remediation loop for one target with no human step: look
for a problem, draft a plan, approve it automatically and execute it, then
print the execution result as JSON. Today it handles one case: a
container killed for exceeding its memory limit (OOMKilled), fixed with
bump-memory-limit.

It does nothing unless the target is in the policy with bump-memory-limit
listed in its --auto-remediate at 'init'. If no clear OOMKilled signal is
found it prints status "no-action" and changes nothing. Every check of
'auto-approve' and 'execute' still applies: cooldown, attempt budget,
live health, dry-run, one apply and independent verification.

Exit codes: 4 when a check denied the run before any change, 5 when a
change was attempted and did not verify.

` + signerConfigHelp
	autoRun.Example = `# Fix an OOMKilled Deployment if the policy pre-authorized it
k8g lab-remediate auto-run --policy ./lab/policy.json \
  --key ./lab/approver-key.json \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --kind Deployment --name checkout

# Same, and record the plan and result in a database
k8g lab-remediate auto-run --policy ./lab/policy.json \
  --key ./lab/approver-key.json \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --kind Deployment --name checkout --db k8g.db`
	autoRun.Flags().StringVar(&autoRunPolicyPath, "policy", "", "Private lab policy file created by 'init'")
	autoRun.Flags().StringVar(&autoRunKeyPath, "key", "", "Private approver key file")
	autoRun.Flags().StringVar(&autoRunSignerConfig, "signer-config", "", signerConfigUsage)
	autoRun.Flags().StringVar(&autoRunExecutor, "executor-kubeconfig", "", "Kubeconfig of the isolated executor ServiceAccount that applies changes")
	autoRun.Flags().StringVar(&autoRunVerifier, "verifier-kubeconfig", "", "Kubeconfig of the separate, read-only ServiceAccount that verifies results")
	autoRun.Flags().StringVar(&autoRunKind, "kind", "", "Target kind: Deployment, StatefulSet or DaemonSet")
	autoRun.Flags().StringVar(&autoRunName, "name", "", "Target name; must be a policy target with bump-memory-limit in --auto-remediate")
	autoRun.Flags().DurationVar(&autoRunTimeout, "execution-timeout", 90*time.Second, "Deadline for the whole detect, approve, apply and verify run (1s to 2m)")
	autoRun.Flags().StringVar(&autoRunDB, "db", "", "SQLite file to record the plan and its result in (see 'lab-remediate list')")
	autoRun.Flags().StringVar(&autoRunMetricsEndpoint, "metrics-endpoint", "", "Prometheus-compatible base URL for the target's SLOs; required if it declares any")
	for _, name := range []string{"preflight", "execute"} {
		var planPath, policyPath, approvalPath, executorPath, verifierPath, dbPath, metricsEndpoint string
		var timeout time.Duration
		preflight := name == "preflight"
		command := &cobra.Command{Use: name, Short: map[bool]string{true: "Check a plan live and dry-run it without applying", false: "Apply an approved plan once and verify the result"}[preflight], Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
			state, err := openExecState(policy)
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
			if clients.RequireClusterGuard, err = guardRequired(); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(remediation.WithRequester(cmd.Context(), remediation.LocalRequester()), timeout)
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
			if err = json.NewEncoder(evidence.JSONWriter(out)).Encode(result); err != nil {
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
		if preflight {
			command.Long = `Check that a plan could be applied right now, without changing anything:
the live target is re-read and compared with the plan's baseline, the
policy and environment are re-validated, and the patch is sent as a
server-side dry-run. No approval is needed.

Run it before 'execute' to catch a stale plan or a policy mismatch early.
It prints the result as JSON and exits 4 when a check denies the plan.

See docs/remediation-operations.md.`
			command.Example = `# Dry-run a plan against the live lab before approving it
k8g lab-remediate preflight --plan plan.json --policy ./lab/policy.json \
  --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig`
		} else {
			command.Long = `Apply an approved plan exactly once and verify the result. It consumes
the signed approval (an approval works once), re-checks the live target
and the policy, does a server-side dry-run, applies the patch, then
verifies through the separate read-only credential that the rollout is
healthy, dependent Services have ready endpoints and declared SLOs hold.

It prints the execution result as JSON. Exit codes: 4 when a check denied
the plan before any change, 5 when a change was attempted but did not
verify (the change may be live; read the result). Every step is written
to the hash-chained audit log.

With --allow-remote-endpoint (or --require-cluster-guard=on), execute
first checks that the policy's cluster-guard.yaml is applied and current,
and exits 4 naming the fix otherwise. That check and the identity check
run before the approval is consumed, so the same approval works once the
fix is in place.

See docs/remediation-operations.md.`
			command.Example = `# Apply an approved plan and verify it
k8g lab-remediate execute --plan plan.json --policy ./lab/policy.json \
  --approval approval.json --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig

# Same, and record the plan and result in a database
k8g lab-remediate execute --plan plan.json --policy ./lab/policy.json \
  --approval approval.json --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig --db k8g.db

# Also check the target's declared SLOs in Prometheus
k8g lab-remediate execute --plan plan.json --policy ./lab/policy.json \
  --approval approval.json --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --metrics-endpoint http://prometheus.monitoring:9090`
		}
		command.Flags().StringVar(&planPath, "plan", "", "Plan file from 'k8g plan ... --export'; must not be expired")
		command.Flags().StringVar(&policyPath, "policy", "", "Private lab policy file created by 'init'")
		command.Flags().StringVar(&approvalPath, "approval", "", "Signed single-use approval file (execute only)")
		command.Flags().StringVar(&executorPath, "executor-kubeconfig", "", "Kubeconfig of the isolated executor ServiceAccount that applies changes")
		command.Flags().StringVar(&verifierPath, "verifier-kubeconfig", "", "Kubeconfig of the separate, read-only ServiceAccount that verifies results")
		command.Flags().DurationVar(&timeout, "execution-timeout", 45*time.Second, "Deadline for the run, including verification (1s to 2m); raise-hpa-max uses 2m")
		command.Flags().StringVar(&dbPath, "db", "", "SQLite file to record the plan and its result in (see 'lab-remediate list')")
		command.Flags().StringVar(&metricsEndpoint, "metrics-endpoint", "", "Prometheus-compatible base URL for the target's SLOs; required if it declares any")
		root.AddCommand(command)
	}
	var cgPolicy, cgOut string
	clusterGuard := &cobra.Command{Use: "cluster-guard", Short: "Write the cluster guard manifest of an existing lab policy", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if cgPolicy == "" || cgOut == "" {
			return fail(2, "cluster-guard requires --policy and --out")
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(cgPolicy, &policy); err != nil {
			return fail(3, err.Error())
		}
		g, err := remediation.WriteClusterGuard(cgOut, policy)
		if err != nil {
			return fail(1, err.Error())
		}
		fmt.Fprint(cmd.ErrOrStderr(), clusterGuardInstruction(cgOut))
		return json.NewEncoder(out).Encode(map[string]string{"clusterGuard": cgOut, "digest": g.Digest, "admissionPolicy": g.Policy.Name})
	}}
	clusterGuard.Long = `Write the cluster guard of a lab policy that 'init' already created, for
example one created before init wrote it. It is the same manifest init
writes: the executor Role and an admission policy that lets the executor
change only the policy's targets, only the way their operations do.

A cluster administrator applies it once with 'kubectl apply -f'. 'execute'
then checks that it is applied (always with --require-cluster-guard=on, and
by default with --allow-remote-endpoint). See docs/remediation-operations.md.`
	clusterGuard.Example = `# Write the guard of an existing policy and apply it
k8g lab-remediate cluster-guard --policy ./lab/policy.json --out cluster-guard.yaml
kubectl apply -f cluster-guard.yaml`
	clusterGuard.Flags().StringVar(&cgPolicy, "policy", "", "Private lab policy file created by 'init'")
	clusterGuard.Flags().StringVar(&cgOut, "out", "", "New file to write the manifest to (0600, never overwritten)")
	root.AddCommand(init, clusterGuard, approve, cosign, keygen, autoApprove, breakGlassApprove, autoRun, remediationsListCommand(out, output), remediationsShowCommand(out, output))
	for _, name := range []string{"status", "revoke"} {
		var policyPath string
		command := &cobra.Command{Use: name, Short: map[string]string{"status": "Show recent audit results and consumed approvals", "revoke": "Disable the policy and void outstanding approvals"}[name], Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
			if cmd.Name() == "revoke" {
				// The policy is already disabled; a record that cannot be
				// written is reported, never a reason to undo the revoke.
				if err := state.AuditAdmin(remediation.WithRequester(cmd.Context(), remediation.LocalRequester()), "revoke", "policy revision "+policy.Revision, "", time.Now()); err != nil {
					return fail(3, "policy revoked, but "+adminAuditFailure("revoke", err))
				}
			}
			status, err := state.Status(policy)
			if err != nil {
				return fail(3, err.Error())
			}
			return json.NewEncoder(evidence.JSONWriter(out)).Encode(status)
		}}
		if name == "status" {
			command.Long = `Show what a lab policy has done: recent audit results and the approvals
already consumed, as JSON. Read-only: it changes nothing. Use
'verify-audit' to check that the audit log was not tampered with, and
'list' to browse executions recorded with --db.`
			command.Example = `# Show recent results for a lab policy
k8g lab-remediate status --policy ./lab/policy.json`
		} else {
			command.Long = `Turn a lab policy off: it is marked disabled, so every later approve and
execute with it is refused, and approvals already issued stop working.
It then prints the policy's status as JSON. There is no command to
re-enable a policy; run 'init' with a new directory to start again.`
			command.Example = `# Stop all remediation under a lab policy
k8g lab-remediate revoke --policy ./lab/policy.json`
		}
		command.Flags().StringVar(&policyPath, "policy", "", "Private lab policy file created by 'init'")
		root.AddCommand(command)
	}
	var verifyAuditPolicyPath string
	verifyAudit := &cobra.Command{Use: "verify-audit", Short: "Check that the audit log's hash chain is intact", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		r, verr := state.VerifyChainReport()
		result := map[string]any{"ok": verr == nil, "verifiedRecords": r.Records}
		if r.Unlocked != "" {
			result["note"] = r.Unlocked
		}
		if verr != nil {
			result["error"] = verr.Error()
			_ = json.NewEncoder(evidence.JSONWriter(out)).Encode(result)
			return fail(5, "audit hash chain verification failed: "+verr.Error())
		}
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(result)
	}}
	verifyAudit.Long = `Re-read a lab policy's whole audit log from disk, recompute its hash chain
and compare its end with the head anchor that every append updates.
It changes nothing; it only holds the audit chain lock for a moment, so
the list of records and the anchor are read at the same point even while
an execution appends. It prints {"ok": true, "verifiedRecords": N} when they agree;
otherwise it prints the first problem found and exits 5. On a state
directory it cannot write (a read-only copy) and that has no lock file, it
verifies without the lock and adds "note": "verified without the chain
lock: <reason>".

What it catches: a record edited, reordered, duplicated or removed from
the middle; records removed from the end; a deleted anchor. What it
cannot catch: someone who can write every file in the state directory
can rewrite the records and the anchor consistently. Only an external
audit sink (--audit-sink-url), which keeps its own copy of each record,
is a witness against that; compare the two when it matters.`
	verifyAudit.Example = `# Check the audit log of a lab policy
k8g lab-remediate verify-audit --policy ./lab/policy.json`
	verifyAudit.Flags().StringVar(&verifyAuditPolicyPath, "policy", "", "Private lab policy file created by 'init'")
	root.AddCommand(verifyAudit)
	var adoptPolicyPath string
	adoptAuditHead := &cobra.Command{Use: remediation.AdoptAuditHeadAction, Short: "Anchor the audit log of a state directory created before the head anchor", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if adoptPolicyPath == "" {
			return fail(2, "explicit --policy required")
		}
		var policy remediation.Policy
		if err := remediation.ReadPrivate(adoptPolicyPath, &policy); err != nil {
			return fail(3, err.Error())
		}
		state, err := openState(policy)
		if err != nil {
			return fail(3, err.Error())
		}
		defer state.Close()
		count, err := state.AdoptAuditHead(remediation.WithRequester(cmd.Context(), remediation.LocalRequester()), time.Now())
		if err != nil {
			return fail(3, err.Error())
		}
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(map[string]any{"adopted": true, "anchoredRecords": count})
	}}
	adoptAuditHead.Long = `Write the audit head anchor (audit-head.json) for a state directory
created by a K8G version without it. Until then every execution and
every suspend, resume and revoke refuses to append to its log, and
'verify-audit' reports the anchor as deleted.

It first verifies the whole hash chain, and writes nothing if the chain
is broken or an anchor already exists. Then it writes an anchor naming
the current end of the log and appends an "adopt-audit-head" record with
who ran it. It prints {"adopted": true, "anchoredRecords": N}.

It cannot tell an old state directory from one whose anchor was deleted
together with the last records. Run it only for a directory you know
predates the anchor, after comparing its records with a backup or the
external audit sink.`
	adoptAuditHead.Example = `# Anchor the audit log of a policy created before the head anchor
k8g lab-remediate adopt-audit-head --policy ./lab/policy.json

# Then check it
k8g lab-remediate verify-audit --policy ./lab/policy.json`
	adoptAuditHead.Flags().StringVar(&adoptPolicyPath, "policy", "", "Private lab policy file created by 'init'")
	root.AddCommand(adoptAuditHead)
	var gwAutoSignerConfig string
	var gwToken, gwPolicy, gwExecutor, gwVerifier, gwAutoKey, gwAddress, gwDB, gwMetricsEndpoint string
	var gwTimeout, gwIdentityBudgetWindow, gwNoProgressWindow time.Duration
	var gwAllowNonLoopback, gwServiceAccountAuth bool
	var plain plaintextListen
	var gwIdentityBudgetMax, gwNoProgressMinAttempts int
	var gwOIDC oidcFlags
	gateway := &cobra.Command{Use: "serve-gateway", Short: "Serve an authenticated HTTP API that executes plans", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if gwToken == "" || gwPolicy == "" || gwExecutor == "" || gwVerifier == "" {
			return fail(2, "serve-gateway requires --token-file, --policy, --executor-kubeconfig and --verifier-kubeconfig")
		}
		token, err := localapi.LoadToken(gwToken)
		if err != nil {
			return fail(2, err.Error())
		}
		gwGuard, err := guardRequired()
		if err != nil {
			return err
		}
		connect := func(scope remediation.TargetScope) (remediation.Clients, error) {
			clients, err := remediation.ConnectRemote(gwExecutor, gwVerifier, labContext, remoteEndpoint, scope)
			if err != nil {
				return clients, err
			}
			clients.RequireClusterGuard = gwGuard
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
		if err := checkAuditSinkRequirement(requireAuditSink, cfg, remoteEndpoint, sink); err != nil {
			return err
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
		if err := plain.check(cmd, cfg, log, gwAddress, gwAllowNonLoopback); err != nil {
			return err
		}
		opts.Logger = log
		handler, err := execgateway.New(opts)
		if err != nil {
			return fail(2, err.Error())
		}
		return runLogged(cmd, log, "lab-remediate gateway (execution gateway)", []logx.Field{logx.F("listen", gwAddress), plain.tlsField(), logx.F("policy", gwPolicy), logx.F("timeout", gwTimeout), logx.F("auth", authSummary("token-file", gwServiceAccountAuth, gwOIDC.issuerURL)), logx.F("identity budget", fmt.Sprintf("%d per %s", gwIdentityBudgetMax, gwIdentityBudgetWindow)), logx.F("db", orOff(gwDB))}, func() error {
			if err := execgateway.Serve(cmd.Context(), gwAddress, handler, gwAllowNonLoopback, plain.tlsConfig(), func(a string) { log.Infof("Authenticated execution gateway listening on %s", a) }); err != nil {
				return fail(1, err.Error())
			}
			return nil
		})
	}}
	gateway.Long = `Serve an HTTP API that lets other tools and agents request a remediation
without holding cluster credentials. POST /execute takes a plan with its
signed approval (or "dryRun": true for a preflight); POST /auto-execute,
enabled only by --auto-approve-key or --auto-approve-signer-config, takes
a plan and approves it on the server under the same rules as
'auto-approve'. The signing key never leaves the server.

The gateway is only a transport: every request goes through the same
policy, approval, dry-run, verification and audit checks as 'execute',
and the policy file is re-read on every request.

Access: callers must present the --token-file bearer token (create one
with 'k8g api-token'). ServiceAccount and OIDC tokens can be accepted as
well, each as its own identity for budgets and 'suspend'. The server
listens on loopback only unless --allow-nonloopback-bind is set; plain
HTTP on another address also needs --allow-plaintext-listen (a mesh or
proxy encrypts the traffic).

See docs/remediation-operations.md.`
	gateway.Example = `# Serve /execute on loopback for a local agent
k8g api-token --file ~/.k8g/gateway.token
k8g lab-remediate serve-gateway --token-file ~/.k8g/gateway.token \
  --policy ./lab/policy.json --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig

# Also serve /auto-execute, limit each identity to 10 requests an hour
k8g lab-remediate serve-gateway --token-file ~/.k8g/gateway.token \
  --policy ./lab/policy.json --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig \
  --auto-approve-key ./lab/approver-key.json \
  --identity-budget-max 10 --identity-budget-window 1h

# Suspend an identity that keeps retrying the same incident
k8g lab-remediate serve-gateway --token-file ~/.k8g/gateway.token \
  --policy ./lab/policy.json --executor-kubeconfig executor.kubeconfig \
  --verifier-kubeconfig verifier.kubeconfig --db k8g.db \
  --no-progress-min-attempts 3 --no-progress-window 30m`
	gateway.Flags().StringVar(&gwToken, "token-file", "", "Private bearer token file callers must present (create it with 'k8g api-token')")
	gateway.Flags().StringVar(&gwPolicy, "policy", "", "Private lab policy file created by 'init'; re-read on every request")
	gateway.Flags().StringVar(&gwExecutor, "executor-kubeconfig", "", "Kubeconfig of the isolated executor ServiceAccount that applies changes")
	gateway.Flags().StringVar(&gwVerifier, "verifier-kubeconfig", "", "Kubeconfig of the separate, read-only ServiceAccount that verifies results")
	gateway.Flags().StringVar(&gwAutoKey, "auto-approve-key", "", "Approver key that enables POST /auto-execute; it stays on the server")
	gateway.Flags().StringVar(&gwAutoSignerConfig, "auto-approve-signer-config", "", "External signer config that enables POST /auto-execute; instead of --auto-approve-key")
	gateway.Flags().StringVar(&gwAddress, "listen", "127.0.0.1:8101", "IP and port to listen on; must be loopback unless --allow-nonloopback-bind")
	gateway.Flags().DurationVar(&gwTimeout, "execution-timeout", 45*time.Second, "Deadline per request, including verification (1s to 2m)")
	gateway.Flags().BoolVar(&gwAllowNonLoopback, "allow-nonloopback-bind", false, "Allow a non-loopback --listen address; then only authentication and limits protect it")
	plain.register(gateway)
	gateway.Flags().BoolVar(&gwServiceAccountAuth, "serviceaccount-auth", false, "Also accept Kubernetes ServiceAccount tokens (checked by TokenReview), one identity each")
	gateway.Flags().StringVar(&gwOIDC.issuerURL, "oidc-issuer-url", "", "Also accept OIDC ID tokens from this issuer, one identity each")
	gateway.Flags().StringVar(&gwOIDC.audience, "oidc-audience", "", "Audience OIDC tokens must carry; used with --oidc-issuer-url")
	gateway.Flags().StringVar(&gwDB, "db", "", "SQLite file to record every attempt in; required by the --no-progress-* flags")
	gateway.Flags().StringVar(&gwMetricsEndpoint, "metrics-endpoint", "", "Prometheus-compatible base URL for targets' SLOs; required if any target declares them")
	gateway.Flags().IntVar(&gwIdentityBudgetMax, "identity-budget-max", 0, "Most requests one identity may make, across all targets, per window; 0 is off")
	gateway.Flags().DurationVar(&gwIdentityBudgetWindow, "identity-budget-window", 0, "Window --identity-budget-max counts over; 0 is off")
	gateway.Flags().IntVar(&gwNoProgressMinAttempts, "no-progress-min-attempts", 0, "Suspend an identity after this many attempts on one unresolved incident; needs --db; 0 is off")
	gateway.Flags().DurationVar(&gwNoProgressWindow, "no-progress-window", 0, "Window --no-progress-min-attempts counts over; needs --db; 0 is off")
	root.AddCommand(gateway)
	var suspendPolicy, suspendIdentity, suspendReason string
	suspend := &cobra.Command{Use: "suspend", Short: "Block an identity from the execution gateway", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		now := time.Now().UTC()
		if err := state.Suspend(suspendIdentity, suspendReason, now); err != nil {
			return fail(3, err.Error())
		}
		// The identity is already blocked; a record that cannot be written
		// is reported, never a reason to lift the block.
		if err := state.AuditAdmin(remediation.WithRequester(cmd.Context(), remediation.LocalRequester()), "suspend", fmt.Sprintf("identity %q", suspendIdentity), suspendReason, now); err != nil {
			return fail(3, fmt.Sprintf("identity %q suspended, but %s", suspendIdentity, adminAuditFailure("suspension", err)))
		}
		_, err = fmt.Fprintf(out, "Suspended identity %q\n", suspendIdentity)
		return err
	}}
	suspend.Long = `Kill switch for the execution gateway: block one caller identity so
'serve-gateway' refuses all its /execute and /auto-execute requests until
'resume'. The block and its reason are stored in the policy's state, so
they survive gateway restarts.

Identities are ServiceAccount or OIDC subjects when the gateway accepts
those; callers using only the shared --token-file token are the empty
identity "". Check one with 'suspended'.`
	suspend.Example = `# Block an agent's ServiceAccount from executing remediations
k8g lab-remediate suspend --policy ./lab/policy.json \
  --identity system:serviceaccount:ops:remediation-agent \
  --reason "repeated restarts of checkout without effect"

# Block every caller that uses the shared token file
k8g lab-remediate suspend --policy ./lab/policy.json --identity "" \
  --reason "token may have leaked"`
	suspend.Flags().StringVar(&suspendPolicy, "policy", "", "Private lab policy file created by 'init'")
	suspend.Flags().StringVar(&suspendIdentity, "identity", "", `Identity to suspend; "" is everyone using the shared --token-file token`)
	suspend.Flags().StringVar(&suspendReason, "reason", "", "Required reason for the suspension, stored with it and shown by 'suspended'")
	root.AddCommand(suspend)
	var resumePolicy, resumeIdentity string
	resume := &cobra.Command{Use: "resume", Short: "Let a suspended identity use the gateway again", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		// Lifting a block is recorded first: if the record cannot be
		// written, or cannot be shipped to the audit sink, the identity
		// stays suspended.
		actor := remediation.WithRequester(cmd.Context(), remediation.LocalRequester())
		subject := fmt.Sprintf("identity %q", resumeIdentity)
		if err := state.AuditAdmin(actor, "resume", subject, "", time.Now()); err != nil {
			if !errors.Is(err, remediation.ErrAuditNotShipped) {
				return fail(3, fmt.Sprintf("identity %q stays suspended: the resume cannot be recorded in the audit log: %s", resumeIdentity, err.Error()))
			}
			// The local log now holds a resume that did not take effect;
			// the next record says so, with the same actor. Errors are
			// shown cut to 256 characters, so the cause comes last.
			abortErr := state.AuditAdmin(actor, "resume-aborted", subject, "the resume record was not shipped to the external audit sink; the identity stays suspended", time.Now())
			if abortErr != nil && !errors.Is(abortErr, remediation.ErrAuditNotShipped) {
				return fail(3, fmt.Sprintf("identity %q stays suspended: the resume record was written to the local audit log, the audit sink refused it and the resume-aborted record failed. Restore the sink and run 'resume' again. Causes: %s; %s", resumeIdentity, abortErr.Error(), err.Error()))
			}
			return fail(3, fmt.Sprintf("identity %q stays suspended: the resume record was written to the local audit log, the audit sink refused it, and a resume-aborted record follows. Restore the sink and run 'resume' again. Cause: %s", resumeIdentity, err.Error()))
		}
		if err := state.Resume(resumeIdentity); err != nil {
			return fail(3, err.Error())
		}
		_, err = fmt.Fprintf(out, "Resumed identity %q\n", resumeIdentity)
		return err
	}}
	resume.Long = `Undo 'suspend': let one identity send /execute and /auto-execute requests
to the execution gateway again. Budgets and every other check still apply.`
	resume.Example = `# Unblock an agent's ServiceAccount
k8g lab-remediate resume --policy ./lab/policy.json \
  --identity system:serviceaccount:ops:remediation-agent`
	resume.Flags().StringVar(&resumePolicy, "policy", "", "Private lab policy file created by 'init'")
	resume.Flags().StringVar(&resumeIdentity, "identity", "", "Identity to resume, as given to 'suspend'")
	root.AddCommand(resume)
	var suspendedPolicy, suspendedIdentity string
	suspended := &cobra.Command{Use: "suspended", Short: "Check whether an identity is suspended", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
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
		return json.NewEncoder(evidence.JSONWriter(out)).Encode(map[string]any{"suspended": isSuspended, "record": rec})
	}}
	suspended.Long = `Report whether one identity is blocked from the execution gateway, and if
so when and why, as JSON. Read-only.`
	suspended.Example = `# Check an agent's ServiceAccount
k8g lab-remediate suspended --policy ./lab/policy.json \
  --identity system:serviceaccount:ops:remediation-agent`
	suspended.Flags().StringVar(&suspendedPolicy, "policy", "", "Private lab policy file created by 'init'")
	suspended.Flags().StringVar(&suspendedIdentity, "identity", "", "Identity to check, as given to 'suspend'")
	root.AddCommand(suspended)
	return root
}
