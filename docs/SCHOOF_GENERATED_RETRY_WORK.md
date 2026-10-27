# Generated recursive retry work and exact trace

This pure-mathematics component closes **A6d.2c.3b** in **75 endpoints**.
The actual recursive evaluator now derives the local accounting law that
was an explicit premise of the earlier
[partial-tree theorem](SCHOOF_RETRY_TRANSPORT_WORK.md). Its complete work
is bounded by the sum of its computed visited-node budgets, and its answer
equals the established source retry result on the genuine geometric domain.

**Subsequent A6d.2c.3c.1–2 is closed in [58 endpoints](SCHOOF_UNIFORM_RETRY_WORK.md):**
the common descendant envelope and once-only raw first-entry cost and exact
trace correctness are derived. [Full native arithmetic validation](SCHOOF_RETRY_VALIDATION.md)
also closes A6d.2c.3c.3 and the complete retry gate. Whole counter/SEA
bit-cost and parameter/asymptotic gates remain open.

| Source / audit | Endpoints | Derived result |
| --- | ---: | --- |
| [SchoofConstructedProperReport](../lean/SchoofConstructedProperReport.lean) / [audit](../lean/AuditSchoofConstructedProperReport.lean) | 12 | The reached norm-factor prefix determines both actual constructed children; complete parent/child work, acceptance, geometry, squarefreeness, cubic coprimality and measure laws follow. |
| [SchoofConstructedCoverage](../lean/SchoofConstructedCoverage.lean) / [audit](../lean/AuditSchoofConstructedCoverage.lean) | 9 | Literal factor reconstruction and computed sign roots cover every parent point over arbitrary extension fields, including actual normalization and eager/lazy stored-root representations. |
| [SchoofRetryNodeDomain](../lean/SchoofRetryNodeDomain.lean) / [audit](../lean/AuditSchoofRetryNodeDomain.lean) | 8 | Both computed branches preserve initialized bounds, acceptance, raw input room, squarefreeness, nonzero two, cubic coprimality and the complete stored-root equation. |
| [SchoofReachedSplitReport](../lean/SchoofReachedSplitReport.lean) / [audit](../lean/AuditSchoofReachedSplitReport.lean) | 12 | A reached coordinate determines the actual proper/whole dispatcher. Unit rejection is excluded, signed whole failure is excluded, and both branches derive complete work, child domains, conserved weight, strict rank decrease and geometric coverage. |
| [SchoofRetainedRetryStep](../lean/SchoofRetainedRetryStep.lean) / [audit](../lean/AuditSchoofRetainedRetryStep.lean) | 6 | One retained visit either finishes or supplies the exact coordinate/state for a computed split. Work before failure, parent caches and both already constructed siblings compose. Proof fields are derived outputs, with no caller-supplied split or cost callback. |
| [SchoofRetryResultWork](../lean/SchoofRetryResultWork.lean) / [audit](../lean/AuditSchoofRetryResultWork.lean) | 10 | Actual unique-result decoding, two-child agreement, missing/unequal result rejection, returned-index bounds, left short-circuit and bit-length comparison/control prices. |
| [SchoofGeneratedRetryWork](../lean/SchoofGeneratedRetryWork.lean) / [audit](../lean/AuditSchoofGeneratedRetryWork.lean) | 11 | A well-founded recursive computation generates its own result, partial tree and accounting proof. Complete arithmetic work telescopes over its computed budgets; created/visited/split counts and bounded returned indices follow. The answer projection has the exact source-order functional equation. |
| [SchoofRetainedLeafCorrectness](../lean/SchoofRetainedLeafCorrectness.lean) / [audit](../lean/AuditSchoofRetainedLeafCorrectness.lean) | 3 | Stored prepared values have exact torsion/Frobenius trace semantics without reinitialization. Nonempty geometric components exclude wrong, missing or ambiguous terminal answers. |
| [SchoofGeneratedRetryCorrectness](../lean/SchoofGeneratedRetryCorrectness.lean) / [audit](../lean/AuditSchoofGeneratedRetryCorrectness.lean) | 4 | The computed local action preserves the global geometric component invariant and point coverage. Well-founded induction proves exact total trace recovery and equality with either established source backend. |

## Actual execution and its accounting law

`SchoofRetainedRetryStep.execute` calls the proved retained `afterRead`
visit on the already constructed child's prepared state and fresh unit
cache. A returned selection is retained directly. An error supplies its
actual reduced coordinate and actual reached runtime to
`SchoofReachedSplitReport.execute`; that dispatcher derives the proper or
whole branch and constructs both children before recursion.

Its proof-carrying `Action` is an output of this computation. Callers
supply the mathematical node domain and field/index/input bounds. They
supply neither a successful split, a proposed factor/inverse, a local
work inequality, nor a statement that the source returned the right trace.

The recursive `SchoofGeneratedRetryWork.execute` follows the derived
strict rank decrease. It visits the left stored child first. If that
visit fails, the right child remains a `waiting` occurrence, retaining
its construction and stored-state potential. Otherwise it visits the
right child and compares the two returned scalar residues. Equal
component values never merge tree occurrences or their histories.

The returned `Output.law` is constructed at every recursive step. It
instantiates the earlier generic local law with actual reports and yields

```text
all reached arithmetic work + final/waiting/abandoned potentials
  ≤ sum of computed visited-node budgets + root input potential.
```

Every visited-node budget contains the actual retained-visit arithmetic
envelope, its query-cache envelope, any actual computed split/child
envelope, and a controller allowance. The result-controller price model
charges six scalar/control units for a terminal decode; the stopped-left
tail costs two units, the stopped-right tail four, and a two-result merge
costs the two actual natural-number bit lengths plus eight. All tails
fit `2*indexBits + 16`. These are mathematical arithmetic/control prices,
not native compiler, ABI, wall-clock or memory-use claims.

Positive conserved child weight gives at most `2*weight-1` created and
visited nodes and at most `weight-1` splits, including stopped parents and
unvisited siblings. The exact binary-tree identity is unchanged. An
unsigned degree-`d` component has weight `2*d`, giving `4*d-1` as the
created/visited bound for this generated execution.

## Exact answer and mathematical premises

The source-order answer equation is proved by projecting the cost-bearing
execution itself. It does not substitute a separate successful reference
run for a failed or partial execution.

On the genuine domain, each nonempty valid component has a geometric
point over an algebraically closed extension. The supplied mathematical
torsion/Frobenius geometry gives that point exact auxiliary-prime order
and the trace equation. The retained trace scan therefore either requests
the exact split or returns the unique actual trace. The computed children
preserve this domain, so well-founded induction proves that both recursive
answers exist and agree. The resulting answer equals either established
source backend's retry answer under the same mathematical premises.

Prime-field, nonzero-two, squarefree/cubic-unit, coefficient/input bounds,
valid-component and torsion/Frobenius hypotheses remain explicit. The
reference-comparison theorem additionally retains the established
reference's global cubic Bezout certificate. No cryptographic distribution
or recovery-probability hypothesis is introduced here.

## Original exit A6d.2c.3c and subsequent status

Items 1–2 below are closed by [the 58-endpoint composition](SCHOOF_UNIFORM_RETRY_WORK.md).
Item 3 is closed by [the complete native validation](SCHOOF_RETRY_VALIDATION.md).

1. Bound every computed descendant budget by a justified common expression
   in the original height, global raw input width, original degree and
   field/index bit bounds. Preserve both reducer policies and the
   degree-96 dispatch change; do not assume budget monotonicity through it.
2. Compose the once-only initial derivative/cubic checks and initial trace
   on their actual retained state. If that trace splits, splice its exact
   error and reached state into the split report and continue on the stored
   children. Do not call the initial visit or a child constructor again.
3. Validate complete native retry traces and state/work correspondence for
   both hosts, including both split kinds, repeated splits and stopped
   prefixes. Existing constructor-only fixtures are not this full check.

Classical counter/CRT cost, SEA controller/fallback cost, selected-prime
and degree bounds, and asymptotic substitution follow this exit in order.

## Verification

The [combined current-source audit](benchmarks/mathematics-first-proofs.json) passes **5,896 exact endpoints** across **2,281 local source/audit modules**, with **2,288 main source pins** current. All nine new source/audit pairs use **2048 MiB** and only standard axioms. All **57 focused receipts** are current; seven audit-configuration tests pass. The [focused receipt](benchmarks/schoof-generated-retry-work-proofs.json) lists all 75 exact theorem names and dependencies. Source checkpoints: `22867401`, `0ff7407f`.

The [earlier proper-factor](benchmarks/schoof-proper-split-work-checks.json)
and [whole-norm constructor](benchmarks/schoof-whole-norm-work-checks.json)
receipts remain source-pinned evidence for those local native components.
This earlier component changed Lean proofs and audit/documentation only.
The subsequent [complete native check](SCHOOF_RETRY_VALIDATION.md) supplies
the full retry-tree validation and closes the parent retry gate.
