# SEA controller: complete mathematical milestone

Checkpoint: 2026-11-13. **R7 / A6d.2e.5 is source-closed.** The full
milestone has **358 distinct endpoints in 68 modules**, a fresh exact-name
standard-axiom query, 2,511 prerequisite source pins and pinned artifacts.
See [the milestone receipt](benchmarks/sea-controller-source-checkpoint.json).
R8 is also source-closed: the [complete 236-endpoint auxiliary/entry
milestone](CURVE_AUXILIARY_PARAMETERS_WORK.md) joins actual generated
selection and original admission. R9.1 is [source-closed](CURVE_AUXILIARY_SUBSTITUTION_WORK.md), as are
[R9.2a generator prices](CURVE_GENERATOR_INPUT_BOUNDS_WORK.md) and
[R9.2b complete per-auxiliary prices](CURVE_RESIDUE_INPUT_BOUNDS_WORK.md).
The latter has 407 endpoints in 38 modules. [R9.3 global state/core prices](CURVE_STATE_INPUT_BOUNDS_WORK.md)
closes 41 endpoints in four modules. [R9.4 original-entry budgets](CURVE_COUNTER_FINITE_BUDGETS_WORK.md)
closes 37 more endpoints in four modules, both signed/canonical finite
prices and explicit domains. Continue **R9.5** in the
[detailed remaining plan](PURE_MATH_ROUNDS.md): 15 acceptance rounds remain.
The full producer-graph acceptance still belongs to R9; A6e.1/A6e.2 and
whole SEA/1-66 acceptance remain open.

This closes the actual selected-prefix controller's value and complete
arithmetic cost. It does not close selection/parameter/asymptotic gates,
probabilistic original-entry acceptance, whole-challenge reliability or
the separate fresh combined mathematical publication.

## Complete result and source correspondence

`SEAControllerTotalWork.completes_with_budget` pairs the actual finite
curve-cardinality result with a complete work-plus-retained-work bound.
Its computation follows collection → first return or refinement → first
return or verified final certification. The root and point preparation
are computed at original entry and reused. Actual observations, cache
contents, pending order, slot updates and counters generate each reached
domain. Caller-supplied successful states are unnecessary.

Both values of `verifyObservations` and both host arithmetic schedules
are covered through the original configuration. Other declared coefficient
and recovery settings stay explicit. Source correspondence is algorithmic
mathematical refinement, not formal verification of Python/.NET runtimes.

The read-only source audit follows
[Python `count_points_sea`](../Python/Set8/sea.py) and
[C# `SeaPointCount.Count`](../CSharp/Set8/SeaPointCount.cs):

| Actual source phase | Checked mathematical producer |
| --- | --- |
| Original curve/field/default-budget guards | R3 original entry and `SEAControllerOriginalEntry`: guards paid once, no core on rejection/abort. |
| Manual root and Hasse bound | `SEAControllerCollectionEntry`: exact manual root, actual Hasse interval and original prelude cost. |
| Auxiliary prefix selection | `SEAControllerGeneratedEntry` now computes the raw/typed prefix and derives ready/wide at original entry, adding the actual selector cost to this R7 controller. See the R8.4 component receipt. |
| Normalized curve and bounded point scan | R5 point entry, included once in collection entry, shared by every later call. |
| Each observation, certification/cache and ordinary witness | R3 collector, R7.1 interleaved schedule and R7.4 original-state envelopes. |
| Resolve → counter → optional finish at each reached prefix | R7 resolve and collection/refinement call-price packages, including every abandoned matching attempt. |
| Computed ambiguous indices and in-place singleton refinement | R7.2 unique pending/slot/cache semantics; R7.4c weighted accumulation charges each auxiliary-specific price once. |
| Verified final certified resolve; unchecked earlier return | R7.3 final singleton/product completion and last-actual-resolve contradiction. |
| Full retained and administrative work | R7.4a–c envelopes, per-call prices and actual loop sums, with all early/rejected/declined paths retained. |

## Premise audit and exact boundaries

| Public premise / setting | Origin and remaining obligation |
| --- | --- |
| `Fact (Nat.Prime p)` | Mathematical prime-field domain. No Boolean field predicate is used as a proof of actual primality. Probabilistic validation remains delegated. |
| `Configuration.accepted` | Original nonsingular-curve domain; the original guard is still executed and paid. R3 independently prices arbitrary invalid raw curves. |
| Typed selected auxiliaries, original skeleton `PrimeReady` and sufficient product | Explicit premises of the R7 selected-prefix interface; the R8.4 generated-entry component now derives them and pays selection at original SEA entry. Whole R8/source-domain acceptance remains open. |
| Entry acceptance in `SEAControllerOriginalEntry.accepted_completes` | Explicit actual sampler/field/matching-entry result. Cost covers all rejection/abort outcomes; completion is conditional on acceptance. Sampler false rejection/exhaustion is not assigned zero risk. |
| Raw sampler word width for original-entry cost | An input-shape premise only, not a favorable byte table or accepted witness. |
| Original selected list, raw coefficients and public settings in finite prices | R9 must substitute all generated counts/degrees/heights/storage/modulus sizes by original field/signed coefficient sizes. |
| Host fixed-width counters, external progress callbacks and runtime | Source numerical-domain/representability composition remains explicit for R8/R9 and delegated runtime work. Arbitrary callback body/ABI/CPU time is outside the arithmetic-core model. |

No useful point, positive matching budget, favorable prime-type frequency,
successful match, supplied exact-residue oracle or free group operation
is a correctness or cost premise. The actual precheck precedes any
matching construction allowance. A rejected candidate product pays its
real prefix; a collision scan includes every bucket entry and all aborts.

The deterministic selected-prefix core's wrong-or-no-result event is empty
on this domain. The outer entry is conditional as above. Neither statement
silently settles whole-challenge 2^-128 probability composition, including
field/sampler rejection, no answer and exhaustion.

## Complete inventory and evidence scope

| Component | Endpoints | Modules | Exact contract/map |
| --- | ---: | ---: | --- |
| Initial resolve | 70 | 13 | [Actual resolver and accepted trace](SEA_RESOLVE_WORK.md) |
| R7.1 collection | 63 | 11 | [Interleaving, first returns and original root entry](SEA_COLLECTION_SCHEDULE_WORK.md) |
| R7.2 refinement | 80 | 15 | [Computed pending indices, cache and singleton updates](SEA_REFINEMENT_WORK.md) |
| R7.3 completion | 21 | 5 | [Exact final certification and actual cardinality](SEA_COMPLETION_WORK.md) |
| R7.4a envelope | 40 | 6 | [Generated original-selected state/storage/counters](SEA_CONTROLLER_ENVELOPE_WORK.md) |
| R7.4b prices | 65 | 12 | [Every paid call, guarded construction and collision scan](SEA_UNIFORM_PRICES_WORK.md) |
| R7.4c total | 19 | 6 | [Weighted whole-controller sum and once-only original entry](SEA_CONTROLLER_TOTAL_WORK.md) |
| **Distinct complete R7 inventory** | **358** | **68** | All names compared literally; definition-only roots included. |

The 68 zero-diagnostic source checks are reused from the seven component
receipts only after matching their current roots and complete import-source
closure. Their final successful compiler time totals **1,849.016 seconds**;
their previous exact-name query time totals **418.245 seconds**. These are
compiler durations, not complete active development time. Some earlier
development logs/timings are unavailable; the receipts label that limit.

R7.5 adds a **fresh full 358-name standard-axiom query**, with root artifact
hashes pinned before and after the query. It does not relabel those reused
source checks as a new 68-module source rebuild. R11 still performs the
fresh combined mathematical source build across all unpublished packages,
including those older than R7.

Lean is **4.35.0-rc3**. Source checks cover 128 endpoints at the configured
2048 MiB cap and 230 at 3072 MiB, with memory/revision evidence retained by
the components. The full query uses 3072 MiB for that heavy closure. These
are Lean configured caps, not claims about whole-process resident memory.
One owned compiler is used at a time; quiet live builds are polled.

No native arithmetic changed. The entire current source/checker closure
matches the existing **432 C# / 864 Python** controller cases. Reuse is
explicit; no new native run is claimed. All six delegated hashes match,
and their unfinished host/protocol drafts are excluded from compilation.

The combined published baseline remains **8,691**. This milestone's fresh
358-name query is not a fresh combined 1–66 build, and receipt counts must
not be added without deduplicating the complete release inventory.

## Continue in order

Follow [PURE_MATH_ROUNDS.md](PURE_MATH_ROUNDS.md): R8 selector → R9 complete
original-input substitutions → R10 supported complexity/all paper subsets/
errata → R11 fresh combined publication. There are **26 remaining execution
rounds in four milestones**. The R7.5 forecast records known compiler time,
unknown past development time and future build waits separately. The full
1–66 goal stays active with its delegated parent requirements intact.
