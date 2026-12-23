# ADR 0002: Stability policy for v1 schemas

Proposed. Needs a maintainer decision on the open points at the end.

## Context

Every contract in `schemas/` (bundle, report, plan, watch, comparison and the
lab documents) is `k8g.io/v1alpha1`. Alpha allows any change in any release.
Changes so far have been additive, but nothing guarantees it. Tools that
store bundles, parse reports in CI or consume `watch` output need a promise
before they can depend on these formats.

## Decision

1. **Identity.** A stable contract uses `schemaVersion: k8g.io/v1` and a new
   `$id`. Alpha and stable schemas are published side by side during the
   transition.
2. **Allowed within v1.** Only additive changes:
   - new optional properties;
   - new values in enums documented as open: analyzer IDs, runbook triggers,
     coverage reasons, Guardian categories, anomaly detectors, ranking
     scopes, ranking feature names and recent change kinds;
   - looser validation (longer limits, wider patterns).

   Consumers must ignore unknown properties and unknown values of open enums.
   The schemas keep `additionalProperties: false` because they describe what
   K8G produces, not what consumers must reject.
3. **Breaking changes need v2.** Removing or renaming a property, changing its
   type or meaning, making an optional property required, removing an enum
   value, or tightening validation.
4. **Deprecation.** A property scheduled for removal is marked
   `"deprecated": true` in the schema and listed in the changelog. It stays
   for at least two minor releases and at least six months, and K8G keeps
   producing it until it is removed in the next major version.
5. **Transition.** When v2 ships, `--schema-version` selects v1 or v2 output for
   at least one minor release. Commands that read stored data (`replay`,
   `compare`, `evaluate`) accept the current and the previous major version.
6. **Enforcement.** CI compares each schema with the one from the latest
   release tag and fails on any change listed in item 3 unless the major
   version changed. `scripts/validate-contracts.py` validates golden
   documents and `make schema-compat` runs the release comparison.

## Graduation criteria

A schema moves from v1alpha1 to v1 when:

- every property name and meaning has been reviewed, and properties kept only
  for compatibility with earlier alphas are removed;
- the open enums are listed in the schema description;
- golden documents cover every top-level property;
- the release comparison check from item 6 runs in CI.

`bundle` and `report` graduate first, because stored evidence and CI gates
depend on them. `plan`, `watch` and the lab documents follow. `comparison` is
derived from `report`.

## Open points

- Deprecation window: two minor releases and six months, or a different
  length.
- Whether `watch` output, which streams one document per sample, needs its own
  framing version in addition to the schema version.
- Whether evidence observation fields that hash labels (`labels`, `selector`
  and NetworkPolicy selectors) should state the hash algorithm in the schema,
  so a future algorithm change counts as breaking.

Licensed under Apache-2.0.
