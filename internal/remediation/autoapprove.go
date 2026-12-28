package remediation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/luiscorreiaOps/K8G/internal/actionplan"
	"k8s.io/client-go/kubernetes"
)

// AutoApprove signs plan with the policy's approver key without a human,
// for operations listed in the target's AutoRemediate. Attempts are bounded
// by AutoCooldown and AutoBudgetMax per AutoBudgetWindow, tracked in
// durable State so a restart does not reset them. The attempt is recorded
// before signing, so a crash or signing failure cannot exceed the budget.
//
// The target must already look healthy: every Service selecting it has a
// ready endpoint and every declared SLO holds. An unhealthy target may be
// part of a larger incident, so it is left to human or break-glass review.
//
// The returned Approval goes through the same Execute pipeline as a human
// one; automation only changes how the Approval is obtained.
//
// The budget check and record run under the target's State.Lock (the lock
// Execute holds), so concurrent callers cannot both pass the check, and
// AutoApprove refuses while an execution for the target is in flight.
func AutoApprove(ctx context.Context, plan actionplan.Plan, policy Policy, key SigningKey, state *State, verifier kubernetes.Interface, metrics SLOQuerier, now time.Time) (Approval, error) {
	return autoApprove(ctx, plan, policy, key.Signer, state, verifier, metrics, now)
}

// AutoApproveWith is AutoApprove with any Signer, such as an external
// CommandSigner. Policies requiring more than one approver never validate
// with AutoRemediate targets, so automation cannot satisfy a quorum.
func AutoApproveWith(ctx context.Context, plan actionplan.Plan, policy Policy, signer Signer, state *State, verifier kubernetes.Interface, metrics SLOQuerier, now time.Time) (Approval, error) {
	return autoApprove(ctx, plan, policy, staticSigner(signer), state, verifier, metrics, now)
}

func autoApprove(ctx context.Context, plan actionplan.Plan, policy Policy, signer func() (Signer, error), state *State, verifier kubernetes.Interface, metrics SLOQuerier, now time.Time) (Approval, error) {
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
	if !containsString(t.AutoRemediate, policyOperation(plan.Operation)) {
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
	return sign(ctx, plan, policy, signer, plan.ID, now, false, "", false)
}
