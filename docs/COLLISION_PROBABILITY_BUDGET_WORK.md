# Collision probability budget component

This is a checked component inside **R10.4b.3**, which remains open.
The [receipt](benchmarks/collision-probability-budget-source-checkpoint.json)
pins 11 exact names in `CollisionProbabilityBudget`, its literal standard-axiom
query, imported source checks and measured Windows memory records.
It extends the checked finite-history counting in
[CollisionSearchProbability](../lean/CollisionSearchProbability.lean).

## Proved mathematical contract

For a finite population of size `S` with at least `m > 0` good choices
after every history, a block of `ceil(S/m)` uniform choices has failure
probability at most one half. Bernoulli's inequality proves this without
floating-point logarithms or empirical calibration. The adaptive finite
history count permits history-dependent bad sets with the same bound.

For `E` allocated events and target `2^-b`, define
`u = ceil(log2 E)` (zero for `E = 0`). The bridge budget is
`ceil(S/m) * (b + u)`. The integer count bound and its rational
probability corollary cover the union allocation, including exhaustion.
Use the number of occupied distinct cache states for `m`, rather than
the number of indices pointing into that cache. A singleton target is
allowed; no target-quality calibration or calibration rejection is needed.

A second theorem handles a per-attempt failure rate at most `2^-r`,
conditionally after every history. Its retry budget is
`ceil((b + u)/r)` for `r > 0`. The kernel checks the concrete substitution
`r = 6, E = 1024, b = 128`: **23 attempts**.

The exact exported statements are the eleven literal names in
[AuditCollisionProbabilityBudget](../lean/AuditCollisionProbabilityBudget.lean).
The allocation is an upper bound on the sum of event probabilities;
independence between the allocated events is not needed. The finite
per-history choice law remains an explicit premise.

## What still needs proof

This component does **not** establish the `1/64` rate for the implemented
cross search, uniformity of the first-hit parent, or freshness across retry
counter ranges. It does not attach an IID law to deterministic truncated
AES. Those are explicit next contracts in the
[R10.4b.3 worksheet](PURE_MATH_ROUNDS.md#r104b3-probability-completion-worksheet).
The proposed retry controller and changed native budgets are not yet
implemented or accepted. Existing native rejection/admission follow-ups
remain in [the earlier handoff](COLLISION_NATIVE_HANDOFF.md).

## Evidence and resumption

The current exact budget source first fails at OS 2048 MiB in 1.878
compiler seconds with `INTERNAL PANIC: out of memory`. The retry passes
at OS 3072 MiB, Lean internal 2048 MiB, in 9.470 seconds with zero
diagnostics, peaking at 2174.523 MiB including the controller. The final
exact-name query takes 8.539 seconds, peaks at 2171.992 MiB and reports
only standard axioms. Its larger initial cap reuses the contained budget
import's exact lower-cap failure; no exact-query 2048 attempt is claimed.
Earlier failed development records are retained separately and are not
mistaken for failures of the final source hash.

No native source ran or changed. No global combined endpoint count is
updated. The complete P16-P18 law/paper gate, R10.4b and A6e.2 remain open.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_probability_budget.py verify
```

Next: exact finite-stream avoidance and coordinate-agreement counts,
then cross-search exhaustion and selected-parent symmetry. Reuse this
component rather than reproving its amplification arithmetic.
