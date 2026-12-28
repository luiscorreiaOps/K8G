# Network reachability (`k8g reach`)

`k8g reach FROM TO --port N` decides from collected evidence whether network
policies allow traffic from one workload to another. It never sends traffic.
The verdict is one of:

| Verdict | Meaning |
|---------|---------|
| `allowed` | Every evaluated Pod pair is allowed in both directions. |
| `denied` | A policy denies the egress from the source or the ingress to the destination. |
| `l7-restricted` | L3/L4 rules allow the flow, but L7 rules further restrict which requests pass. The constraints are summarized (for example `HTTP method=GET path=/api/.*`). |
| `indeterminate` | The evidence cannot decide. Every reason is listed. A guess is never reported as allowed or denied. |

## Collection

Kubernetes NetworkPolicies are always collected. CNI-specific policies are
opt-in, because a scan that requests CRDs that are not installed would report
partial coverage:

| Flag | Chart value | Resources (`get`, `list`) |
|------|-------------|---------------------------|
| `--include-cilium-policies` | `ciliumPolicies.enabled` | `ciliumnetworkpolicies` (Role), `ciliumclusterwidenetworkpolicies` (ClusterRole), `cilium.io/v2` |
| `--include-calico-policies` | `calicoPolicies.enabled` | `networkpolicies` (Role), `globalnetworkpolicies` and `tiers` (ClusterRole), `crd.projectcalico.org/v1` |
| `--include-antrea-policies` | `antreaPolicies.enabled` | `networkpolicies` (Role), `clusternetworkpolicies` and `tiers` (ClusterRole), `crd.antrea.io/v1beta1` |

Calico is read through the `crd.projectcalico.org/v1` CRDs, which exist with
or without the Calico API server and have the same spec as
`projectcalico.org/v3`. Bundles that carry `projectcalico.org/v3` objects are
normalized the same way.

Like Pod labels, selector keys and values are hashed in the evidence. Calico
selector expressions are stored with hashed keys and values. Kubernetes label
selectors in Antrea policies are stored the same way. Pod IPs
(`status.podIPs`) are collected to match CIDR peers.

## Which engine decides

Only one network plugin enforces policy, so its semantics decide how policies
combine. The engine comes from the enforcement detection
(`networkPolicyInsight`: the plugin DaemonSets in `kube-system`, and
`calico-node` in `calico-system`, where Calico's operator runs it):

- `calico-node` or `canal`: Calico semantics.
- `antrea-agent`: Antrea semantics.
- `cilium`: Kubernetes NetworkPolicy plus Cilium.
- Any other enforcing plugin: Kubernetes NetworkPolicy only.

Without detection, K8G uses the only CNI engine whose policies were
collected and adds a note. If policies of several engines exist and none is
known to enforce, the verdict is `indeterminate`. Policies of an engine that
does not enforce in the cluster are ignored, and a note says so.

### Kubernetes NetworkPolicy and Cilium

A Pod selected for a direction by a policy is isolated. It allows the union of
the selecting policies' rules. Cilium deny rules (`ingressDeny`,
`egressDeny`) win over any allow. `enableDefaultDeny: false` stops a Cilium
policy from isolating. When the only rules that allow a flow carry
`toPorts[].rules` (`http`, `dns`, `kafka`, `l7proto`) or TLS constraints
(`serverNames`, `terminatingTLS`, `originatingTLS`, `listener`), the verdict
is `l7-restricted` with a summary of the constraints. Header values are never
copied. An allow without L7 rules for the same peer and port lifts the
restriction.

### Calico

Calico places Kubernetes NetworkPolicies in its `default` tier at order 1000,
next to Calico NetworkPolicies and GlobalNetworkPolicies. For each direction:

1. Tiers run in ascending `order`. The `default` tier is 1,000,000 when its
   Tier object was not collected.
2. Within a tier, policies run in ascending `order`. Policies without an order
   run last.
3. Within a policy, rules run in order:
   - `Allow` and `Deny` are final.
   - `Log` continues to the next rule.
   - `Pass` skips the rest of the tier.
4. If a tier's policies select the Pod but none acts, the tier's
   `defaultAction` applies: `Deny` by default, or `Pass`.
5. When no tier applies, or the last applicable tier passes, the Kubernetes
   namespace profile allows the traffic.

A policy applies to a direction listed in `types`. If `types` is unset, the
default follows from which of the ingress and egress rule lists are present.

The following are evaluated:

- Selectors: `==`, `!=`, `has()`, `!`, `in {}`, `not in {}`, `&&`, `||`,
  parentheses, `all()` and `global()`.
- `namespaceSelector`.
- `serviceAccounts.names`.
- `nets` and `notNets` against Pod IPs.
- `protocol` and `notProtocol`, `ipVersion`.
- Destination `ports` and `notPorts`: numbers, `a:b` ranges and named ports.
- Calico's own endpoint labels: `projectcalico.org/namespace`,
  `projectcalico.org/orchestrator` and `projectcalico.org/serviceaccount`.

### Antrea

For each direction:

1. Antrea-native policies run first, in every tier except `baseline`. Tiers
   run by priority: `emergency` 50, `securityops` 100, `networkops` 150,
   `platform` 200, `application` 250, and custom Tiers by their collected
   priority. Policies run by `priority`, and rules run in order.
   - `Allow` is final. It also skips Kubernetes NetworkPolicies.
   - `Drop` and `Reject` deny.
   - `Pass` skips to the Kubernetes NetworkPolicies.
2. Kubernetes NetworkPolicies run next. A Pod they select is isolated, and
   whatever none of their rules allows is dropped before the baseline tier.
3. The `baseline` tier runs last.
4. Otherwise the traffic is allowed. Antrea-native policies never isolate a
   Pod by themselves.

The following are evaluated:

- `appliedTo` at policy or rule level.
- `podSelector` and `namespaceSelector`, including `matchExpressions`. A bare
  `podSelector` means every namespace in a ClusterNetworkPolicy and the
  policy's own namespace in an Antrea NetworkPolicy.
- `namespaces.match: Self`.
- `ipBlock` with `except`, against Pod IPs.
- `serviceAccount`.
- `ports`: number, name and `endPort`.
- `nodeSelector` peers, which never match a Pod.
- `l7Protocols` on an `Allow` rule, which yields `l7-restricted`.

## What makes a verdict indeterminate

These fields are never treated as an allow or a deny. When one of them could
change the outcome, the verdict is `indeterminate` and the reason names it:

- Calico:
  - `http` matches, which need application layer policy.
  - `services` matches.
  - Source ports.
  - Selectors using `contains`, `starts with` or `ends with`, which hashed
    labels cannot answer.
  - Service account labels other than `projectcalico.org/name`.
  - A non-default tier whose Tier object was not collected, when several tiers
    apply.
- Antrea:
  - `group` (Group or ClusterGroup), `fqdn`, `toServices`, `scope`,
    `namespaces.sameLabels`, `service` appliedTo and `sourcePort`.
  - A custom tier that was not collected, when several tiers apply.
- Both:
  - Namespace labels other than `kubernetes.io/metadata.name` (and, for
    Calico, `projectcalico.org/name`), because Namespaces are not collected.
  - CIDR peers when the Pod IP was not collected.
  - Named ports the destination Pod does not declare.
  - Policies with the same precedence (Calico order or Antrea priority in one
    tier) that disagree. K8G does not model their tie-break.

The evaluation uses three-valued logic. A condition the evidence cannot decide
is explored both ways. A verdict is reported only when every branch agrees.
For example, a definite earlier `Deny` still yields `denied` even when a later
rule uses an unsupported field.

Service mesh authorization, Calico staged policies and Kubernetes
AdminNetworkPolicy are not considered.
