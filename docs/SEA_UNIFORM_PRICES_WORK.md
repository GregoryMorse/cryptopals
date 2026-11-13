# SEA controller: uniform prices for every paid call

Current milestone: **R7 / A6d.2e.5 is source-closed** in the
[complete controller map](SEA_CONTROLLER_WORK.md), with a fresh full
358-name standard-axiom audit. Continue with the next selector/parameter round in
[the ordered plan](PURE_MATH_ROUNDS.md). The component details below
record their earlier checkpoint; selection, parameters, complexity and
whole-challenge reliability retain their explicit boundaries.

Checkpoint: 2026-11-13. **R7.4b is source-closed in 65 endpoints across
twelve modules**, with zero-diagnostic source checks, a fresh exact-name
standard-axiom query and 2,550 matching prerequisite pins. See
[the uniform-price receipt](benchmarks/sea-uniform-prices-source-checkpoint.json).
Next is **R7.4c**, the actual whole-controller sum and once-only entry.

## Public price parameters and source contract

The original configuration, typed selected auxiliary list and declared
matching limit determine every controller-call price. Write `N` for
selected length, `M` for maximum selected auxiliary (default one), and
`W = 1+N*M.size`. The original manual-root entry supplies the Hasse trace
width; `P = min p p.size` bounds the once-only sampled point list.

No generated observation/candidate array, cache width, current counter or
favorable successful transcript is a price parameter. The source-derived
[R7.4a invariant](SEA_CONTROLLER_ENVELOPE_WORK.md) supplies each reached
call's domains and widths. Generic helper prices accept count/maximum/width
envelopes, which the public controller wrappers instantiate from original
inputs. Fresh exact Schoof work retains its already proved original
configuration/auxiliary budget, including retained retry work.

`SEAUniformControllerCalls` exports these complete contracts:

| Price / endpoint | Actual paid work covered |
| --- | --- |
| `resolvePrice` / `resolve_call`, `collection_resolve_call` | Every verified/certified gate, singleton CRT, full modulus loop, centering, no-point/insufficient-width deferral, complete/aborted matching and additional-point filtering. |
| `finishPrice` / `finish_call` | Actual tighter Hasse guard, literal normalized-residue membership, fresh modulus construction and raw order subtraction. The original Hasse theorem supplies trace width. |
| `transitionPrice` / `transition_prefix_cost` | Collector work plus retained work, actual following resolve and counter increment. Source-derived input/next-state invariants and public counter envelope are explicit. |
| `refinementPrice` / `refinement_call` | Actual paid cache read or complete fresh manual Schoof, index read/update, both counter increments, following resolve and possible finish, including retained exact work. |
| `tailPrice` / `final_tail_cost` | Actual final certified resolve and finish on the all-singleton/wide state supplied by R7.3. |

Pending-list preparation, sorting, copies and outer index reads also have
uniform public prices. R7.4c must accumulate these actual calls and the
once-only entry; per-call closure is not yet a whole-controller bound.

## Preserve the actual precheck before pricing construction

`SEACrtPreparationWork.budget` is a valid older all-outcome bound, but its
unconditional expression includes construction terms using full computed
candidate counts even when the source rejects before construction. Simply
bounding those counts by an enormous hypothetical product would obscure
the implemented public-limit guard and weaken later complexity claims.

The new `SEAUniformCrtPreparation.complete_cost` instead follows the
actual `work_schedule`. Sorting, smaller-product partitioning and the raw
count precheck are always charged. Only the accepted precheck branch
constructs Cartesian CRT lists and signed representatives; the source
inequality then bounds both construction counts by the declared limit.
Rejected candidate products incur their actual paid prefix. Both host
policies and repeated per-element manual inversions remain covered.

The complete matching preparation uses that guarded bound, then prices
the actual three scalar calls and ordered full-point bucket construction.
The collision scan derives concrete lookup fees from generated tables,
includes every colliding entry and preserves all work on abort. Additional
point filters charge incoming candidate counts even when none survive.
There is no ideal constant-time hash or free callback premise.

## Exact source map

| Module | Endpoints | Contract |
| --- | ---: | --- |
| [SEAUniformAdministration](../lean/SEAUniformAdministration.lean) | 8 | Original-selected pending/cache/slot/read/counter prices and complete collector transition price. |
| [SEAUniformRows](../lean/SEAUniformRows.lean) | 12 | Raw row bounds, filters/computed groups, width sums/products/counts and canonical singleton-CRT parameters. |
| [SEAUniformScalarPrices](../lean/SEAUniformScalarPrices.lean) | 5 | Explicit monotone signed normalization, manual inverse, CRT step and signed-list prices. |
| [SEAUniformFinishPrices](../lean/SEAUniformFinishPrices.lean) | 8 | Literal restriction scans, raw modulus loop and all-outcome guard/order/finish prices. |
| [SEAUniformSingletonPrices](../lean/SEAUniformSingletonPrices.lean) | 6 | Actual singleton-CRT induction with remaining-width potential, centering and resolve guards. |
| [SEAUniformCrtPreparation](../lean/SEAUniformCrtPreparation.lean) | 8 | Sort/partition/precheck and conditional Cartesian/signed construction, including every rejected prefix. |
| [SEAUniformGroupPrices](../lean/SEAUniformGroupPrices.lean) | 6 | Scalar/setup, full-point table/lookup and additional-point filter monotonicity under actual manual affine budgets. |
| [SEAUniformMatchingPreparation](../lean/SEAUniformMatchingPreparation.lean) | 1 | Complete guarded CRT → three-scalars → left bucket-table preparation price. |
| [SEAUniformMatchingScan](../lean/SEAUniformMatchingScan.lean) | 3 | Raw candidate/bucket/right-loop prices and full complete/aborted generated matching scan. |
| [SEAUniformResolvedMatching](../lean/SEAUniformResolvedMatching.lean) | 1 | Matching plus every reached additional-point filter and singleton selection. |
| [SEAUniformResolvePrices](../lean/SEAUniformResolvePrices.lean) | 1 | The actual entire resolver, including cheap gates, discarded matching, no points and exact centering. |
| [SEAUniformControllerCalls](../lean/SEAUniformControllerCalls.lean) | 6 | Source-derived public prices for actual collection, refinement, resolve, finish and final certification calls. |

These are explicit formulas assembled from actual operation schedules,
not a maximum over an enumerated space of hypothetical states. The row
and product envelopes apply to filters and computed partitions; an
observed favorable group size is not supplied. Zero matching budget,
empty point lists, failed inversions/guards and discarded scans remain
within their stated generated domains and complete cost formulas.

## Evidence and remaining boundaries

Source checks use Lean **4.35.0-rc3**, one compiler at a time. Eleven
endpoints (scalar and group price modules) pass at 2048 MiB; the remaining
54 pass at 3072 MiB with retained 2048 MiB memory-exception evidence.
For corrected revisions, the receipt identifies earlier failed and final
successful hashes, the proof/interface normalization and whether the final
hash itself had a 2048 MiB attempt. Quiet live builds were polled without
being restarted on observation timeouts.

The group composition initially reached the tactic heartbeat limit.
Keeping previously proved affine budgets locally opaque allowed their
monotonicity contracts to compose without repeatedly expanding the large
cost expressions. Source price formulas and mathematical targets did not
change. Final source checks have zero diagnostics.

No Python/C# arithmetic changed. The existing
[432 C# / 864 Python native receipt](benchmarks/sea-refinement-routes.json)
is reusable only with its full source and checker dependency closure
matched. The six delegated hashes are preserved. General cost bounds are
Lean proofs; the native fixtures are corroboration.

Per-call invariants, readiness and bounded running counters are the proved
R7.1–R7.4a interfaces; R7.4c must discharge them along the actual source
loops and sum all retained work and once-only entry. R8 still derives
original selected-prefix premises, R9 substitutes original field and raw
coefficient sizes, R10 establishes supported asymptotics/paper scope and
R11 performs fresh combined publication. Delegated protocol/distribution/
host reliability and whole-challenge 2^-128 acceptance remain outside this
component claim.

R7 now has **339 checked component endpoints in 62 modules**. This is an
accumulated component inventory, not a fresh combined 339-name audit. The
published combined baseline stays **8,691** until R11. The complete R7
milestone and full 1–66 goal remain open.
