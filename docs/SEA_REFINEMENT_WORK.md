# SEA refinement: actual indices, exact residues and in-place updates

Current milestone: **R7 / A6d.2e.5 is source-closed** in the
[complete controller map](SEA_CONTROLLER_WORK.md), with a fresh full
358-name standard-axiom audit. Continue with the next selector/parameter round in
[the ordered plan](PURE_MATH_ROUNDS.md). The component details below
record their earlier checkpoint; selection, parameters, complexity and
whole-challenge reliability retain their explicit boundaries.

Checkpoint: 2026-11-13. **R7.2 is source-closed in 80 new endpoints across
fifteen modules**, with zero-diagnostic source checks, a fresh 80-name
standard-axiom query and 2,523 matching prerequisite pins. See
[the packet receipt](benchmarks/sea-refinement-source-checkpoint.json).
The preceding [R7.1 collection package](SEA_COLLECTION_SCHEDULE_WORK.md)
remains closed for its documented source snapshot.

## Actual mathematical contract

The phase constructs the source's actual pending indices from ambiguous
observations. Verified mode retains source order; unchecked mode uses
stable descending candidate count, preserving equal-key index order.
Pending indices are complete, unique and in bounds, with each sort row
linked to its original observation. Temporary index tags never become CRT
moduli.

Each reached slot uses a paid exact-residue map read in verified mode or
one fresh complete manual Schoof call otherwise. Cache presence comes from
the actual collector, and its value is proved to be the canonical actual
trace residue. Singleton replacement preserves all moduli, every other
slot, cache data and ordinary witness. Unvisited pending slots keep their
original contents; therefore every reached refinement still begins with
an ambiguous observation.

The actual traversal resolves after each update and stops at its first
accepted order. That order is the actual original curve cardinality.
Generated-domain calls cannot propagate an error. A declined traversal has
visited its entire pending list. Refinement/resolve counts are exact;
verified mode adds no new Schoof calls, while unchecked mode adds exactly
one per visited slot. Accumulated matching work is bounded in the declared
per-attempt limit and pending/point counts.

The original-input entry computes collection and reaches refinement only
when collection declines. Its domain, cache coverage and Hasse interval
come from the computed collection/root entry, not a supplied observation
transcript, successful cache read or exact-residue oracle.

This closes the refinement phase's contract. The subsequent
[R7.3 package](SEA_COMPLETION_WORK.md) now closes final singleton/certification
completion and deterministic actual cardinality. The uniform
original-selected envelope is now source-closed in
[R7.4a](SEA_CONTROLLER_ENVELOPE_WORK.md), and
[R7.4b](SEA_UNIFORM_PRICES_WORK.md) now closes uniform reached-call pricing.
The whole-controller sum remains R7.4c. The milestone audit/reforecast
remains R7.5. Complete R7/SEA/1–66
closure is not claimed here.

## Exact source contracts

| Module | Endpoints | Proved contract |
| --- | --- | --- |
| `SEAObservationCacheReadWork` | 6 | Actual ordered-map lookup, all visited key comparisons and value copies, missing-key characterization, returned-entry/width meaning and complete price. |
| `SEAPendingIndexProgram` | 6 | Actual ambiguity scan and index-tag construction, stable sort/verified skip, complete tagged membership, permutation and length, verified source order. |
| `SEAPendingIndexMeaning` | 8 | Exact pending-index membership, bounds, no duplicates, unchecked descending order, equal-count stability and original observation/key correspondence. |
| `SEAPendingIndexWork` | 4 | Original-array scan, all sort comparisons/array reads and copies, complete price from original observation length and candidate-count widths. |
| `SEARefinementSlotWork` | 9 | Actual slot read/singleton update, missing/valid outcomes, length, updated and untouched slots, all moduli, generic predicate preservation and complete price. |
| `SEARefinementResidueWork` | 8 | Actual verified-cache/fresh-manual selection, exact canonical residue/width, cache presence, exact call counts and complete work-plus-retained price. |
| `SEARefinementState` | 7 | Immutable auxiliary/current-slot alignment; singleton/state soundness, cache coverage, readiness and all moduli preserved; source-derived residue completeness. |
| `SEARefinementStepProgram` | 2 | Actual residue/update/counter/resolve/finish execution with paid failures/deferrals; typed auxiliary comes from the same original slot. |
| `SEARefinementStepMeaning` | 6 | Exact updated state and counters, preserved soundness, no propagated error and accepted actual order/cardinality, including the computed-slot wrapper. |
| `SEARefinementLoopProgram` | 1 | Actual pending traversal, first return and accumulated work/counters; preparation computes the pending order rather than receiving it. |
| `SEARefinementLoopMeaning` | 7 | Reached-domain preservation, no error, accepted actual cardinality, finite visit bound and actual collector-to-refinement domain. |
| `SEARefinementStepWork` | 2 | Complete reached-step price: cache/fresh residue, access/update, both counters, actual resolve and possible finish, with retained work. |
| `SEARefinementLoopCounts` | 5 | Exact refinement/resolve/Schoof counts, finite refinement bound and lower/upper accumulated matching limits. |
| `SEARefinementEntry` | 5 | Computed collection/decline branch, actual refinement state/order, no propagated error, accepted actual cardinality and bound by original selected length. |
| `SEARefinementUnvisited` | 4 | Every future slot is untouched, every actual reached head is still ambiguous, actual computed schedule and complete visitation on decline. |

## Native manual and reference routes

[sea_refinement.py](../Python/Set8/sea_refinement.py) and
[SeaRefinement.cs](../CSharp/Set8/SeaRefinement.cs) add explicit pending-index
insertion sorting and insertion-ordered exact-residue maps. The controllers
use these when `manual_ordering`/`manualOrdering` and
`manual_tables`/`manualTables` are enabled. The efficient host sort and
dictionary alternatives remain available and are checked alongside them.

This fills two native manual-route gaps: pending sorting previously used
the library regardless of the manual ordering flag, and the exact-residue
map always used the host dictionary. The manual map mirrors the already
proved R3 ordered-map update and this packet's paid read semantics.

[The isolated checker](../scripts/check_sea_refinement_routes.py) and its
[independent fixtures](../scripts/_sea_refinement_fixture.py) pass:

- **78,124 pending-order cases per host**, covering every candidate-count
  vector in 0–4 of length 0–6, both policies and both implementation routes.
  The expected order uses an explicit candidate-count/index ordering.
- **20,170 cache reads per host**, including every write-key sequence in
  0–2 of length 0–5, every prefix, repeated replacement, absence, zero and
  signed/32-bit-boundary data. Expected reads scan prior writes backwards.
- **432 C# / 864 Python controller cases**, with independent exhaustive
  cardinalities and exact progress, cross-check, refinement, matching-work
  and point-attempt agreement. Both coefficient, ordering/table and Python
  group routes are covered. There are 184 C# cases with refinement and a
  maximum of two refinements, including `p=1009, a=7, b=11`.

Cross-host primitive transcript hashes agree. The
[native receipt](benchmarks/sea-refinement-routes.json) pins all compiled/
imported sources and both fixture dependencies. Only isolated arithmetic
sources are compiled, excluding every challenge runner/protected draft.
Older native receipts retain their historical snapshots; this packet's
receipt supplies the current native closure after these route additions.

## Price and evidence boundaries

Pending preparation has a complete original-observation bound. Each
refinement transition has a complete price in its actual generated state;
both the cached read and fresh manual Schoof implementations are priced.
The loop records all discarded/deferred calls and exact finite counts.
Replacing every generated-state price with uniform original-prefix/field
envelopes and summing the final complete controller is still R7.4/R9.

The prime field, accepted smooth original curve and typed selected prefix
remain explicit mathematical inputs. `PrimeReady` for its original modulus
skeleton remains the R8 selector boundary. This packet neither assumes
fast-path availability nor discharges separately delegated primality,
protocol or cryptographic distribution laws.

The 80 source endpoints use Lean 4.35.0-rc3: **33 at 2048 MiB and 47 at
3072 MiB**, with retained 2048 MiB memory-exception evidence. Five larger-cap
final revisions have small proof-only repairs after the failed revision;
the final receipt records both hashes and the exact reason, without
pretending the final hash had a separate 2048 MiB trial. The fresh 80-name
query imports that checked heavy closure at 3072 MiB. All **2,523
prerequisite source pins** match existing checked evidence.

The accumulated R7 component inventory is **213 endpoints across 39
modules** after this packet. Its 80-name query and the older 70/63-name
queries have distinct receipt boundaries. The published combined baseline
remains **8,691 endpoints** until R11; these are not completion percentages
or a fresh combined publication claim. The six delegated hashes remain
untouched.

## Next execution

Continue **R7.3**: prove the final declined state
is entirely singleton, preserve the original complete modulus product,
execute the final verified `certifiedComplete=true` call and exclude the
source's terminal failure. Include the unchecked already-complete/empty-
pending boundary. Reuse this actual traversal, its visitation/count/slot
invariants and the R7.1 exact-singleton resolve theorem.
