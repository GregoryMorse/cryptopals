# Constructed-child transport and partial retry work

This pure-mathematics checkpoint proves **53 endpoints** in five modules.
It closes **A6d.2c.3a**, the retained-visit, constructed-child transport and
partial-tree accounting prerequisites. **Complete generated retry cost
A6d.2c.3 remains open**: the recursive evaluator must still instantiate
the tree's local laws and its common arithmetic envelope.

| Source / audit | Endpoints | Mathematical result |
| --- | ---: | --- |
| [SchoofRetainedAttemptWork](../lean/SchoofRetainedAttemptWork.lean) / [audit](../lean/AuditSchoofRetainedAttemptWork.lean) | 12 | Visit already constructed values from any valid retained runtime; exact reference erasure, valid final state, query growth, returned-result bounds, canonical/reduced bounded failed payload, actual nonunit failure, signed-coordinate invariant and complete reached work. Fresh-child entry transfers its stored cubic potential without reinitialization. |
| [SchoofPreparedRootTransport](../lean/SchoofPreparedRootTransport.lean) / [audit](../lean/AuditSchoofPreparedRootTransport.lean) | 12 | Exact eager/lazy stored roots, optional sign kind, quotient-root congruence, positive-degree geometric validity, degree/sign weight, and point compatibility over arbitrary extension fields. |
| [SchoofPartialRetryWork](../lean/SchoofPartialRetryWork.lean) / [audit](../lean/AuditSchoofPartialRetryWork.lean) | 12 | Occurrence-based partial trees retain constructed but unvisited siblings. Positive conserved weights give created and visited counts at most `2*weight-1`, split count at most `weight-1`, exact binary-tree size, complete potential telescoping, and a uniform cost consequence. |
| [SchoofConstructedChildMeasure](../lean/SchoofConstructedChildMeasure.lean) / [audit](../lean/AuditSchoofConstructedChildMeasure.lean) | 10 | Actual normalized factor and sign children, after eager/lazy initialization, have positive weight, conserve parent weight and strictly decrease termination rank. The computed whole-norm report satisfies these equations in either branch. |
| [SchoofConstructedChildGeometry](../lean/SchoofConstructedChildGeometry.lean) / [audit](../lean/AuditSchoofConstructedChildGeometry.lean) | 7 | Parent root congruences, squarefreeness, cubic coprimality and divisibility pass through actual normalized factor construction. Both stored children of the computed whole-norm report satisfy the full geometric component invariant. |

## Retained values and arithmetic work

`SchoofRetainedAttemptWork.run` is the existing `afterRead` evaluator.
It consumes the child's prepared values and the supplied valid runtime;
it does not call `initializeValues`. Its checked specification holds for
arbitrary retained unit caches. For a newly constructed child the unit
cache starts empty, while its arithmetic cache is exactly the one already
produced and paid for by its constructor.

The failed coordinate is derived from the actual reached report. Its
canonicality, degree and coefficient bounds, nonzero/nonunit property and
signed zero-y property are conclusions, not input certificates. Work
before the failure and the resulting parent state remain in the report.

Python reduces a stored signed root modulo the child polynomial; C# keeps
the raw array. `prepared_valid`, `prepared_weight` and
`prepared_compatible` prove that both representations retain the same
quotient equation, sign kind, degree/sign weight and geometric points.
The compatibility theorem quantifies over extension fields, so it does
not rely on the child having a root in the prime field.

The child measure proofs use the actual normalized contexts and actual
stored prepared roots. Proper-factor children inherit their parent's
sign kind and partition its degree. Sign children retain the same degree
and each have one linear sign, partitioning the unsigned parent's weight.
Both kinds strictly decrease the existing termination rank.

## Partial-tree accounting theorem and its exact limit

A `Tree.waiting` node denotes a constructed child that has not been
visited. A split includes both subtrees even if evaluation of its left
child stops before its right child is entered. Nodes are occurrences in
an inductive tree; equal component values never collapse into one node.

The local split inequality is

```text
split fee + retained parent potential + left input potential
          + right input potential
  ≤ local budget + parent input potential.
```

The fee includes the reached parent visit and both child constructors.
Each child's continuation consumes its transferred potential and charges
its subsequent visit. The theorem sums these inequalities exactly:

```text
all reached work + all final/waiting/abandoned potentials
  ≤ sum of visited local budgets + root input potential.
```

For positive conserved weights, `created ≤ 2*weight-1`, including waiting
nodes. If every visited local budget is at most `B`, the complete sum is
at most `(2*weight-1)*B + root input potential`; an unsigned degree-`d`
root gives `(4*d-1)*B + root input potential`.

**The generic theorem keeps its local-law and common-envelope premises
explicit.** The subsequent [75-endpoint generated-evaluator component](SCHOOF_GENERATED_RETRY_WORK.md)
now derives the local law from the actual recursive visits and computed
splits, closing A6d.2c.3b. The subsequent [58-endpoint composition](SCHOOF_UNIFORM_RETRY_WORK.md)
derives the common envelope and once-only raw first-entry cost and exact
trace, closing A6d.2c.3c.1–2. [Complete native validation](SCHOOF_RETRY_VALIDATION.md)
now closes A6d.2c.3c.3 and the complete retry gate. Whole-counter/SEA
cost and parameter/asymptotic gates remain open.

## Retry composition status

1. **A6d.2c.3b — closed in 75 endpoints.** The
   [computed recursive evaluator](SCHOOF_GENERATED_RETRY_WORK.md) derives
   both child domains, geometric coverage, source-order execution and its
   complete local accounting law. Both siblings and abandoned parents are
   retained; exact trace correctness and source-reference equality follow.
2. **A6d.2c.3c.1–2 — closed in 58 endpoints.** A finite degree/host maximum
   derives the common envelope across the degree-96 switch, both split
   kinds/signs and global inherited-root width. Raw normalization,
   initialization and the first checks/trace are composed once with exact
   retained state and total geometric trace correctness.
3. **A6d.2c.3c.3 — closed by complete native validation.** The
   [62-case matrix](SCHOOF_RETRY_VALIDATION.md) checks both source streams,
   all retained state, repeated continuations, all three factor/sign
   branches, dispatch thresholds, inherited roots and stopped prefixes.

The complete retry exit is closed. Next are classical counter/CRT cost,
SEA controller/fallback cost, auxiliary-prime parameters and asymptotic substitution.
All are deterministic mathematics. The independently delegated protocol
and cryptographic distribution work is outside this checkpoint.

## Verification

The [combined current-source audit](benchmarks/mathematics-first-proofs.json) passes **5,896 exact endpoints** across **2,281 local source/audit modules**, with **2,288 main source pins** current. All five new source/audit pairs use **2048 MiB** and only standard axioms. All **57 focused receipts** are current; seven audit-configuration tests pass. The [focused receipt](benchmarks/schoof-retry-transport-work-proofs.json) lists the 53 exact theorem names and dependencies. Source checkpoint: `f75036a2`.

The existing [proper-factor checks](benchmarks/schoof-proper-split-work-checks.json)
and [whole-norm checks](benchmarks/schoof-whole-norm-work-checks.json) retain
the source-pinned native constructor/split evidence. This checkpoint adds
Lean transport and accounting theorems, with no Python/C# algorithm change.
It does not claim a new complete native retry-tree check.
