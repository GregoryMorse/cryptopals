# SEA: complete selected-prefix controller cost

Current milestone: **R7 / A6d.2e.5 is source-closed** in the
[complete controller map](SEA_CONTROLLER_WORK.md), with a fresh full
358-name standard-axiom audit. Continue with the next selector/parameter round in
[the ordered plan](PURE_MATH_ROUNDS.md). The component details below
record their earlier checkpoint; selection, parameters, complexity and
whole-challenge reliability retain their explicit boundaries.

Checkpoint: 2026-11-13. **R7.4c is source-closed in 19 endpoints across six
modules.** All sources have zero diagnostics; a fresh exact-name query
checks standard axioms only. The receipt pins 2,573 prerequisite sources:
[controller-total checkpoint](benchmarks/sea-controller-total-source-checkpoint.json).
The full R7 milestone audit/reforecast **R7.5 is now closed**; its
358-name receipt supersedes that earlier component boundary.
Continue R8.3b in [the detailed plan](PURE_MATH_ROUNDS.md).

## What is now composed

The actual first-return collection loop, actual pending-index refinement
loop and actual final certification have a single finite arithmetic
budget. Each induction derives the next state domain from the actual
transition. It does not assume a successful transcript, a useful sampled
point, a favorable auxiliary type, positive matching budget or a free
exact-residue callback. Work and retained retry work are both included.

Write `N` for the original selected length and `P = min p p.size` for the
proved sampled-point count cap. The matching potential is
`spent + remaining.length * (P * limit) <= 2 * N * (P * limit)`.
Refinement also carries `refinements + remaining.length <= N`.
The final state envelopes and all point/counter bounds are proved from
the original configuration and selected auxiliaries.

For collection, current observation moduli followed by remaining selected
moduli equal the original selected moduli. This exact equality derives
the next modulus prefix, readiness and original state envelope at each
advance. The total price sums `transitionPrice(step) + 3` over the
original selected list, with one possible finish and the terminal fee.

Refinement uses the actual computed unique, in-bounds pending indices.
A generic weighted-index theorem bounds their auxiliary-specific price
sum by the original selected list's price sum, independently of sorting
and early return. It does **not** charge the entire selected work sum
again for every pending index. Each unit price includes the proved
refinement call, an outer source-slot read and administration. The
per-call bound conservatively reserves finish work even for a declined
call; it does not assert that the source executes those unused finishes.
Pending preparation/sorting/copies are added once.

`SEAControllerTotalWork.budget` joins the collection budget, refinement
budget, final certified-tail allowance and outer administration. Collection
already pays manual root/bound construction and point/normalized-curve
preparation once. Refinement and the final tail reuse those values.
Unused branch allowances are conservative upper bounds, not fresh work
claimed to have happened.

## Once-only original entry and exact public boundary

`SEAControllerOriginalEntry.compute` follows original validation order:
curve/discriminant guard, manual field predicate, matching-limit default
or explicit-limit guard, then the selected-prefix controller. Its entry
report is the existing original-entry report. The field predicate runs
exactly once after the curve guard, and rejected/aborted entry runs no
core. Default-limit arithmetic and negative-limit rejection are charged.

`complete_cost` covers arbitrary sampler byte tables of the specified
word width, including sampler abort and field-predicate rejection.
`accepted_completes` states actual curve cardinality **under explicit
entry acceptance**, selected-prefix readiness and sufficient width.
Actual primality is the mathematical domain; no theorem infers it from
the field-predicate Boolean. A valid prime can still hit a bounded
sampler abort on an arbitrary table. Its probability and the complete
host/protocol reliability composition remain delegated.

The selected-prefix core's `completes_with_budget` has no sampler-acceptance
premise: it returns the actual finite curve cardinality with complete
work plus retained work on its ready/wide mathematical domain, for both
policies. The wrong-or-no-result event of that deterministic core is
empty there. This is not yet a whole-challenge probability assertion.

The selector is still an explicit boundary: R8 must generate the typed
selected list, prove ready/wide and pay all actual prime tests, skips and
stopping work. This package does not silently charge selection zero or
pretend that paying original entry has already paid the selector. R9
then eliminates selected size/height parameters in favor of original
field and raw signed coefficient sizes. Complexity is R10.

## Exact source map

| Module | Endpoints | Checked contract |
| --- | ---: | --- |
| [SEAControllerWeightedIndices](../lean/SEAControllerWeightedIndices.lean) | 4 | Full-range sum, unique in-bounds sub-sum, generic selected weights and exact successful index lookup. |
| [SEAControllerCollectionDomain](../lean/SEAControllerCollectionDomain.lean) | 3 | Initial domain, exact current/remaining length and actual advance-preserved domain. |
| [SEAControllerCollectionTotalWork](../lean/SEAControllerCollectionTotalWork.lean) | 2 | Actual first-return loop and once-only manual-root/point entry cost. |
| [SEAControllerRefinementTotalWork](../lean/SEAControllerRefinementTotalWork.lean) | 3 | Actual refinement loop, computed unique pending list and original reached-phase total cost. |
| [SEAControllerTotalWork](../lean/SEAControllerTotalWork.lean) | 2 | Entire selected-prefix computation cost and actual-cardinality completion with that budget. |
| [SEAControllerOriginalEntry](../lean/SEAControllerOriginalEntry.lean) | 5 | Exact entry report, once-only field predicate, rejected-entry behavior, complete original-entry cost and accepted-entry actual cardinality. |

## Evidence and continuation

Lean is **4.35.0-rc3**. Four weighted-index endpoints pass at 2048 MiB;
the other fifteen pass at 3072 MiB. Exact-hash 2048 MiB memory failures
are retained except for the collection-cost final revision: its earlier
revision failed the smaller cap, and a proof-only arithmetic normalization
then passed at 3072 MiB. The receipt records both hashes and explicitly
states that the final revision had no separate 2048 MiB attempt.
The fresh query uses 3072 MiB for that checked heavy import closure.

No Python/C# arithmetic changed. The complete source and checker closure
matches the existing 432 C# / 864 Python controller-case receipt, so those
fixtures are reused as corroboration, not a new run. All six delegated
file hashes match. No protected host/protocol draft was compiled.

R7 now has **358 checked component endpoints in 68 modules**. This is an
accumulated inventory, not a new combined 358-name build. The published
combined baseline remains **8,691** until R11. Continue with R7.5, then
the ordered remaining rounds in [PURE_MATH_ROUNDS.md](PURE_MATH_ROUNDS.md).
The entire 1–66 goal and full R7 milestone remain open.
