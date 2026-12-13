package remediation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"k8s.io/client-go/kubernetes"
)

// AutoApprove signs plan with this Policy's own approver key WITHOUT a
// human running `lab-remediate approve` -- restricted to operations the
// plan's own target has explicitly opted into its AutoRemediate list, and
// bounded by this Policy's own AutoCooldown (minimum time since the last
// automatic attempt for this exact target) and AutoBudgetMax (maximum
// automatic attempts in the trailing AutoBudgetWindow), both enforced
// from durable State rather than an in-memory counter a process restart
// would reset. The attempt is recorded BEFORE signing, so a crash or
// signing failure never lets a retry exceed the budget.
//
// Before any of that, AutoApprove also requires the target's CURRENT
// (pre-change) state to look healthy by the same two signals Execute's own
// post-execution gate already checks (see checkDependentServices/checkSLOs
// in engine.go): every Service that selects this target must already have
// a ready Endpoints address, and every declared SLO must already hold. A
// target that is already unhealthy by either signal may be in a bigger
// incident than this pre-approved, unattended playbook was ever evaluated
// against -- that case is refused here and left to the break-glass/human
// review path (BreakGlassSign/Sign), which is never subject to this check.
// This intentionally does NOT examine whether the fix being requested is
// itself the thing that would resolve the unhealthy signal (e.g. a restart
// that would restore the missing endpoint) -- distinguishing "an
// unattended restart during a live incident is still safe" from "it isn't"
// is exactly the judgment call that requires a human.
//
// This is deliberately the entire safety model for "automatic"
// remediation: once AutoApprove returns a real Approval, Execute runs
// through the EXACT SAME precheck/dry-run/apply/verify pipeline as a
// human-approved plan -- there is no separate, weaker execution path for
// automatic attempts, only a different, more constrained way of
// obtaining the one Approval both paths require.
//
// The budget/cooldown check-then-record sequence below runs under this
// exact target's own State.Lock -- the SAME per-(cluster,kind,namespace,
// name) lock Execute itself holds for the whole of a real execution --
// held only for this brief read-then-write, not across Sign/Execute. Two
// concurrent AutoApprove calls for the same target (two CLI invocations,
// or two requests through execgateway) would otherwise both read the same
// attempt history before either records theirs, and both could pass a
// budget or cooldown check that should have let only one through. Sharing
// Execute's own lock also means AutoApprove correctly refuses to run at
// all while that exact target already has a real execution in flight.
func AutoApprove(ctx context.Context, plan actionplan.Plan, policy Policy, key SigningKey, state *State, verifier kubernetes.Interface, metrics SLOQuerier, now time.Time) (Approval, error) {
	var zero Approval
	if err := policy.Validate(); err != nil {
		return zero, err
	}
	if state == nil || state.id != policy.StateID {
		return zero, errors.New("state identity does not match policy")
	}
	t, err := policy.find(plan.Target.Kind, plan.Target.Name)
	if err != nil {
		return zero, err
	}
	if !containsString(t.AutoRemediate, plan.Operation) {
		return zero, errors.New("target does not permit automatic remediation for operation " + plan.Operation)
	}
	if verifier == nil {
		return zero, errors.New("automatic remediation requires a configured verifier client to check current target health before authorizing")
	}
	podLabels, err := targetPodLabels(ctx, verifier, policy.Namespace, plan.Target.Kind, plan.Target.Name)
	if err != nil {
		return zero, fmt.Errorf("cannot read current target health before authorizing automatic remediation: %w", err)
	}
	if depErr := checkDependentServices(ctx, verifier, policy.Namespace, podLabels); depErr != nil {
		return zero, fmt.Errorf("automatic remediation refused, requires human/break-glass review: %w", depErr)
	}
	if sloErr := checkSLOs(ctx, metrics, t.SLOs); sloErr != nil {
		return zero, fmt.Errorf("automatic remediation refused, requires human/break-glass review: %w", sloErr)
	}
	if policy.AutoCooldown < autoCooldownFloor || policy.AutoBudgetWindow <= 0 || policy.AutoBudgetMax < 1 {
		return zero, errors.New("policy has no valid automatic-remediation cooldown/budget configured")
	}
	unlock, err := state.Lock(policy.Cluster, plan.Target.Kind, policy.Namespace, plan.Target.Name)
	if err != nil {
		return zero, errors.New("cannot reserve automatic-remediation budget: " + err.Error())
	}
	count, last, err := state.autoAttemptsSince(policy.Cluster, plan.Target.Kind, policy.Namespace, plan.Target.Name, now.Add(-policy.AutoBudgetWindow))
	if err != nil {
		unlock()
		return zero, errors.New("cannot read automatic-remediation attempt history: " + err.Error())
	}
	if !last.IsZero() && now.Sub(last) < policy.AutoCooldown {
		unlock()
		return zero, errors.New("automatic remediation cooldown has not elapsed for this target")
	}
	if count >= policy.AutoBudgetMax {
		unlock()
		return zero, errors.New("automatic remediation budget exhausted for this target in the current window")
	}
	err = state.recordAutoAttempt(policy.Cluster, plan.Target.Kind, policy.Namespace, plan.Target.Name, now)
	unlock()
	if err != nil {
		return zero, errors.New("cannot durably record automatic remediation attempt; refusing to sign")
	}
	return Sign(plan, policy, key, plan.ID, now)
}
