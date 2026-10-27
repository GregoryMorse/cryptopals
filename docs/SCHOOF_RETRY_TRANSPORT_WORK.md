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

**The local-law and common-envelope premises remain explicit.** The
generic theorem does not establish them for the recursive source
evaluator merely by naming that evaluator. The actual one-visit and
computed-child theorems above are the inputs to the next composition.
This checkpoint therefore does not close A6d.2c, whole-counter cost, SEA
cost or an asymptotic bound.

## Ordered remaining retry exits

1. **A6d.2c.3b — generated evaluator and local-law instantiation.** Compose
   the exact retained visit with the actual proper/whole split reports,
   derive each child's full domain and geometric coverage, and construct
   the reached tree in source order. Include both created siblings and
   every stopped or abandoned parent. Connect its value result to the
   established reference retry evaluator.
2. **A6d.2c.3c — common envelope and first-entry composition.** Derive a
   common arithmetic/query bound for every generated descendant, then
   instantiate the partial-tree cost theorem. Keep the global raw-input
   width and account for both reducer dispatch policies, including the
   degree-96 switch. Compose with the already-paid once-only prechecks
   and initial visit, and check complete native retry traces. Do not
   repeat the initial attempt or a child's constructor.

These two exits precede classical counter/CRT cost, SEA controller and
fallback cost, auxiliary-prime parameter bounds and asymptotic substitution.
All are deterministic mathematics. The independently delegated protocol
and cryptographic distribution work is outside this checkpoint.

## Verification

The [combined current-source audit](benchmarks/mathematics-first-proofs.json) passes **5,763 exact endpoints** across **2,233 local source/audit modules**, with **2,240 main source pins** current. All five new source/audit pairs use **2048 MiB** and only standard axioms. All **55 focused receipts** are current; seven audit-configuration tests pass. The [focused receipt](benchmarks/schoof-retry-transport-work-proofs.json) lists the 53 exact theorem names and dependencies. Source checkpoint: `f75036a2`.

The existing [proper-factor checks](benchmarks/schoof-proper-split-work-checks.json)
and [whole-norm checks](benchmarks/schoof-whole-norm-work-checks.json) retain
the source-pinned native constructor/split evidence. This checkpoint adds
Lean transport and accounting theorems, with no Python/C# algorithm change.
It does not claim a new complete native retry-tree check.
