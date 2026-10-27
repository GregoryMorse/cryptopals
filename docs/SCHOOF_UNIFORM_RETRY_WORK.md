# Uniform retry bounds and once-only entry

This mathematics-only component closes the common-envelope and first-entry
proof obligations **A6d.2c.3c.1–2**. It does not close the remaining native
full-retry validation **A6d.2c.3c.3**, the classical counter/CRT composition,
SEA controller costs, or prime/degree/asymptotic bounds.

The proofs extend the [generated retry evaluator](SCHOOF_GENERATED_RETRY_WORK.md).
They use its computed children and retained runtime, rather than supplying
a successful split, an arithmetic price, or a successful trace as a premise.

The component has **58 exact theorem endpoints** across nine source/audit pairs.

| Source / audit | Endpoints | Derived result |
| --- | ---: | --- |
| [SchoofRetryBudgetShape](../lean/SchoofRetryBudgetShape.lean) / [audit](../lean/AuditSchoofRetryBudgetShape.lean) | 16 | Exact budget-shape congruences for every primitive, point branch, scalar/scan, prepared visit, initialization and split stage. |
| [SchoofFiniteBudgetCap](../lean/SchoofFiniteBudgetCap.lean) / [audit](../lean/AuditSchoofFiniteBudgetCap.lean) | 8 | Positive bounded pricing templates, finite maxima, actual-context domination and substitution of later uniform bounds without an extra width factor. |
| [SchoofRetryUniformBudget](../lean/SchoofRetryUniformBudget.lean) / [audit](../lean/AuditSchoofRetryUniformBudget.lean) | 13 | Both constructor caps, all proper/whole/sign split envelopes, actual-node domination, generated tree envelope and complete unsigned/general retry work. |
| [SchoofInitialRetryStep](../lean/SchoofInitialRetryStep.lean) / [audit](../lean/AuditSchoofInitialRetryStep.lean) | 5 | Actual once-only checks/first trace, derived failure domain, computed split action and exact terminal/split field recovery. |
| [SchoofRetryResumeWork](../lean/SchoofRetryResumeWork.lean) / [audit](../lean/AuditSchoofRetryResumeWork.lean) | 3 | Source-order consumption of the first action and stored children; complete work retains waiting siblings and separates the first price from the descendant price. |
| [SchoofInitialRetryWork](../lean/SchoofInitialRetryWork.lean) / [audit](../lean/AuditSchoofInitialRetryWork.lean) | 4 | Derived first-action envelope, complete once-only first-entry/descendant work, unsigned degree bound and returned-index bound. |
| [SchoofInitializedRetryWork](../lean/SchoofInitializedRetryWork.lean) / [audit](../lean/AuditSchoofInitializedRetryWork.lean) | 3 | One initialized root with derived domain and one initialization payment; complete normalized-context entry and unsigned weight. |
| [SchoofRawRetryWork](../lean/SchoofRawRetryWork.lean) / [audit](../lean/AuditSchoofRawRetryWork.lean) | 2 | Complete raw nonmonic normalization/initialization plus first-entry/retry work, including the actual raw-degree bound. |
| [SchoofInitialRetryCorrectness](../lean/SchoofInitialRetryCorrectness.lean) / [audit](../lean/AuditSchoofInitialRetryCorrectness.lean) | 4 | Exact first-check reference erasure, computed child geometry, unique terminal trace and exact complete initial-controller recovery. |


## The common price

Fix the prime field, coefficient-height bound `h`, and original raw-array
width `w`. Every reached context already proves positive degree at most
`w`. Operation prices depend on that degree and the host policy; their
congruence does not depend on the coefficient values or cached curve data.
The new congruence proofs preserve the existing exact budgets.

`SchoofFiniteBudgetCap.cap` takes a **maximum** over degrees `0..w` and
both host policies. Its pricing templates contain canonical zero arrays
and the original bounded cubic. They only evaluate numeric prices: no
template is passed to the curve algorithm, and no squarefreeness or curve
property of a template is assumed. Zero is clamped to the smallest valid
positive degree. Every actual context has an exactly matching template.

This construction handles the degree-96 fast-reducer dispatch without an
unproved monotonicity premise. Taking a maximum, rather than a sum over
all degrees, also avoids an artificial extra width factor when a later
polynomial upper bound is substituted using `cap_le`.

The constructor cap prices normalization, eager/lazy initialization and
the constructor's control work. The split envelope contains the norm/gcd
prefix, coefficient gcd, factor validation, sign validation, **both**
constructor caps and control work. Adding both validation alternatives is
a conservative bound on either actual branch. Proper factors, whole-norm
coefficient factors, and the two ordinate signs are all covered.

The common descendant price `U` is the finite maximum of

```text
retained trace arithmetic + complete query-cache price
  + split envelope + result/control price.
```

`node_uniform_bound` proves this bound for every node in the generated
mathematical domain. Structural induction supplies the actual tree's
envelope; no envelope assumption remains in `complete_cost`. For an
unsigned degree-`d` node, the result is

```text
reached work + retained final/waiting/abandoned potentials
  ≤ (4*d - 1)*U + initial node potential.
```

Global inherited-root width remains `w` even after the polynomial degree
decreases. No descendant is priced using an unjustifiably shortened root.

## The first entry occurs once

`SchoofInitialRetryStep.visit` executes the existing derivative/cubic checks
and the first trace on their actual reached state. A failure supplies its
proved reduced coordinate, nonunit condition, signed-coordinate invariant
and exact retained runtime to the same computed split dispatcher used by
the recursive evaluator.

`SchoofRetryResumeWork.execute` consumes that first action once. It evaluates
the already constructed left child, then the right child if required. It
does not repeat the first trace, either global check, or either child
constructor. If the left evaluation stops, the right child's paid
construction and potential remain in the output tree. Abandoned parent
states and every earlier subtree remain accounted for.

Let `F` be the first visit's check/trace/query allowance plus the split
envelope and result/control price. The first-entry theorem keeps that
once-only allowance separate from `U`:

```text
reached work + retained potentials
  ≤ F + (4*d - 2)*U + initial node potential.
```

`SchoofInitializedRetryWork` constructs the initial prepared node, derives
its domain, and pays initialization once against the initial potential.
`SchoofRawRetryWork` then composes the actual nonmonic normalization and
constructor from the original raw array. Its unsigned bound is

```text
raw constructor work + first-entry/retry work + retained potentials
  ≤ raw constructor allowance + F + (4*d - 2)*U,
where d = raw.values.length - 1.
```

These are arithmetic/control bit-work prices, not compiler, ABI, wall-clock
or native memory-use bounds. A later complexity theorem must still bound
the actual selected prime/degree parameters and substitute them into
these prices; a finite maximum alone is not the final asymptotic.

## Exact trace and explicit domain

On the squarefree/cubic-coprime domain the first checks preserve the
retained trace reference. `visit_erasure` proves that equality directly.
The computed first split preserves the same divisor/sign geometry as the
recursive evaluator. Its established torsion-order and Frobenius equation
therefore give the unique genuine trace for every terminal visit, and
`execute_correct` proves exact recovery by the complete first-entry
controller.

Prime field, nonzero two, accepted bounded initialized contexts, raw input
room, squarefreeness, cubic coprimality and stored-root congruences remain
explicit. The correctness theorem additionally retains the actual field
characteristic, oddness, elliptic curve, valid component, bounded trace and
torsion/Frobenius geometry over an algebraically closed extension. These
are mathematical hypotheses; no protocol or cryptographic distribution
claim is added.

## Validation and remaining exits

The [combined current-source audit](benchmarks/mathematics-first-proofs.json) passes **5,896 exact endpoints** across **2,281 local source/audit modules**, with **2,288 main pins** current. All nine new source/audit pairs use **2048 MiB** and only standard axioms. All **57 focused receipts**, **2,394 distinct focused pins** and seven audit-configuration tests pass. The [focused receipt](benchmarks/schoof-uniform-retry-work-proofs.json) lists the 58 exact theorem names and dependencies. Source checkpoint: `06a4d539`.

The new theorems compose the already audited manual arithmetic routes.
Existing primitive/constructor native receipts remain evidence for those
components. They are **not** represented as a new full native retry-tree
check. That remaining check must compare complete Python/C# arithmetic
traces and states, including repeated splits, both split kinds, degree-96
dispatch, long inherited roots, and stopped prefixes.

The ordered next exits are:

1. **A6d.2c.3c.3:** complete native arithmetic retry validation; the parent
   retry gate stays open until this passes.
2. **A6d.2d:** whole classical counter and CRT bit-work composition.
3. **A6d.2e:** whole SEA controller and deterministic fallback bit work.
4. **A6e.1:** actual auxiliary-prime search and selected-degree bounds.
5. **A6e.2:** the precise supported end-to-end asymptotic.

Protocol execution, distribution hypotheses and whole-challenge recovery
probability accounting stay in the separate delegated workstream.
