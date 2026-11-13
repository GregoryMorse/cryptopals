# SEA matching: current proof map

Checkpoint: 2026-11-13. **R6 is source-closed in 81 endpoints across
fifteen modules**, with zero-diagnostic exact-source checks and a fresh
81-name standard-axiom query, all at 2048 MiB under Lean 4.35.0-rc3.
All 1,425 prerequisite source pins match. One older complete-collision
budget module absent from prior source receipts was checked separately
at 2048 MiB; the other prerequisites reuse pinned passing evidence.
See [the complete receipt](benchmarks/sea-matching-source-checkpoint.json).
All five R6 packets pass. [Five rounds and 25 packets remain](PURE_MATH_ROUNDS.md),
starting with R7.

## Complete round contract

The main set theorem is
`SEAMatchCandidateValidity.returned_exact_candidates`. A complete result
contains exactly the integers in the declared Hasse interval that satisfy
the literal retained restrictions, singleton-base congruence and point
annihilator equation. This is universal over every bounded compatible
integer, not just the distinguished actual trace. It derives both signed
representative classes from the actual CRT lists and retains every
colliding member before stable result deduplication.

The domain is explicit: positive base, prime-ready observations, canonical
candidate arrays, canonical base trace and a total CRT period wider than
twice the bound. R3/R4/R7 provide these entry invariants. No accepted
candidate, successful point search, supplied table, inverse, unique
collision or favorable hash law is a premise.

`SEAMatchGeneratedScanWork.complete_cost` starts with the actual
CRT/scalar/table preparation and includes on-demand right images, manual
lookup, every raw signed operation, Hasse/restriction comparison, duplicate
test and copy. It bounds complete, restriction-error and budget-deferral
outcomes in original attempt inputs and the public limit. Canonical group
coefficients, prime-ready observations and nonempty arrays are its stated
cost domain. The separately proved canonical invariant excludes the
restriction error; the cost proof does not omit that branch.

| Module | Endpoints | Complete source contract |
| --- | --- | --- |
| `SEAIntegerSetWork` | 8 | Literal membership and stable manual integer insertion, membership/uniqueness/width preservation and complete price. |
| `SEAMatchRestrictionWork` | 7 | Actual short-circuit literal restriction checks, canonical transfer, complete price and host agreement. |
| `SEAMatchCandidateWork` | 9 | Raw candidate widths and arithmetic price before Hasse filtering; exact accepted/error semantics, accepted widths and all-outcome candidate price. |
| `SEAMatchRightLookupWork` | 7 | Generated on-demand scalar/key/lookup, exact complete collision list, returned widths/lengths and paid lookup. |
| `SEAMatchBucketScanWork` | 5 | Actual collision-member counter guards, complete-set membership, result invariants, sufficient budget and all-outcome loop price. |
| `SEAMatchCongruence` | 5 | Every generated signed pair satisfies the original canonical literal restrictions, independently of collision and Hasse acceptance. |
| `SEAMatchScanWork` | 4 | Actual right-loop counters, complete membership/invariants and all-outcome arithmetic price. |
| `SEAMatchScanCompletion` | 4 | No restriction errors on safe generated members; sufficient whole-scan budget and worst-case collision allowance. |
| `SEAMatchGeneratedScanWork` | 5 | Actual preparation/scan composition, original parameters, all-outcome attempt cost and generated error exclusion. |
| `SEAMatchFullMeaning` | 4 | Complete paid scan erases to the full signed mathematical matching list, with exact membership. |
| `SEAMatchCompleteCandidates` | 2 | Every bounded compatible integer survives both signed comprehensions and every completed generated scan. |
| `SEAMatchScanAbort` | 6 | Exact complete/aborted counters and iff classification by the actual total collision visits. |
| `SEAMatchGeneratedCompletion` | 5 | Public counter bound, returned uniqueness/widths, computed sufficient limit and exhaustion after preparation. |
| `SEAMatchHostAgreement` | 6 | Candidate, bucket, right-loop, table, preparation and generated value/counter agreement between the arithmetic schedules. |
| `SEAMatchCandidateValidity` | 4 | Forward range/restriction/congruence/annihilator validity and exact two-sided candidate-set equality. |

An aborted scan returns no partial set. After preparation it stops at
exactly the counter limit; preparation deferral has counter zero and keeps
all preparation work. A successful counter equals the initial left count
plus one visit per right and per collision member, including duplicates.
The original-input sufficient limit uses all Cartesian pairs, so it does
not assume that buckets are small. This proves a sufficient completion
condition for matching; R7 still handles every smaller declared budget by
the actual exact refinement/fallback schedule.

The expanded [isolated native check](../scripts/check_sea_matching_routes.py)
passes **6,456 C# and 12,912 Python matching cases**. It includes every
integer budget through completion, both ordering/table routes, both Python
group routes, empty and modulus-one groups, repeated candidates,
two-torsion points and negative/zero/positive candidates. Completed sets
are checked by independent bounded congruence/group enumeration.
There are 5,112 C# deferrals and 1,344 completed results. Empty candidate
arrays are extra native edge checks, outside the nonempty generated-array
premise of the preparation-price theorem. See
[the native receipt](benchmarks/sea-matching-routes.json).

## Next round boundary

R7 must schedule the once-only bounded point entry and every repeated or
skipped resolve, additional-point filter, cached/fresh exact refinement and
first return. Reuse the R6 exact set and all-outcome price directly. R8/R9
derive selector/original-field parameter bounds, R10 reconciles supported
complexity and paper scope, and R11 performs fresh combined publication.
The published combined baseline remains 8,691 endpoints. Whole SEA cost
and complete 1-66 acceptance remain open.

## Historical checked candidate-helper packet — 2026-11-05

Two modules supply 15 endpoints. Both sources pass with zero diagnostics
under Lean 4.35.0-rc3 at 2048 MiB. The exact-name standard-axiom query and
1,134 unchanged prerequisite source pins are recorded in
[the helper receipt](benchmarks/sea-candidate-helpers-source-checkpoint.json).
This is an intermediate receipt, not the planned complete
`sea-matching-source-checkpoint.json`.

| Source | Endpoints | Proved contract |
| --- | --- | --- |
| `SEAIntegerSetWork` | `member_found`, `member_complete_cost`, `insert_value`, `insert_membership`, `insert_length`, `insert_nodup`, `insert_widths`, `insert_complete_cost` | Literal integer membership; stable insertion changes membership exactly by the inserted integer, preserves uniqueness and widths, and has a complete finite price. |
| `SEAMatchRestrictionWork` | `row_accepted`, `scan_accepted`, `checks_all`, `checks_from_retains`, `row_complete_cost`, `complete_cost`, `host_agreement` | Once-normalized literal candidate comparisons, short-circuit acceptance, canonical-array transfer from retained congruences, host value agreement and all-outcome helper prices. |

The candidate helper's cost domain supplies explicit input/stored integer
widths and capacity. The restriction helper supplies positive moduli and
an input-width bound, with candidate widths read from the original arrays.
These intermediate interfaces are now discharged by the actual computed
CRT state, raw candidate arithmetic and accepted Hasse range in the full
source package above.
The canonical-array premise is required only for the transfer from
`Retains` to literal membership, not for the general restriction checker.

The source routes are
[Python candidate helpers](../Python/Set8/sea_candidates.py),
[C# candidate set](../CSharp/Set8/SeaCandidateSet.cs) and
[C# restriction checks](../CSharp/Set8/SeaCandidateChecks.cs).
`manual_tables=True` / `manualTables: true` selects explicit integer
deduplication and raw restriction scanning as well as manual point buckets.
The reference set and restriction routes remain available. The controller
uses the new set interface for subsequent point filters and singleton
selection; their full schedule/price remains R7.

## Native evidence

[check_sea_candidate_routes.py](../scripts/check_sea_candidate_routes.py)
builds only an isolated arithmetic source project, never a challenge
runner or delegated draft. Its
[current receipt](benchmarks/sea-candidate-routes.json) pins the script,
compiled C# closure and imported Python closure.

- 30 insertion/filter/singleton checks per host across both routes,
  including duplicate, negative and wide signed integers.
- 378 literal restriction checks per host across both routes, including
  empty observations/candidate lists, noncanonical and repeated candidates,
  modulus one, large positive moduli and wide signed inputs.
- 904 C# and 1,808 Python bounded-matching cases, crossing both ordering
  and table routes and both Python group routes.
- 744 C# deferrals and 160 completed results, checked at each integer
  budget through completion for each fixture. Completed sets are checked
  against independent bounded congruence/point-annihilator enumeration;
  duplicates are included in source candidate arrays.

These historical helper tests are finite arithmetic tests. This native receipt
supersedes affected R5 **whole-file native pins** because `sea.py` and
`SeaPointCount.cs` changed. The earlier R5 Lean source receipt remains
evidence for its unchanged formal source contracts.

## Historical helper handoff, superseded by the source package above

1. Connect R5's generated context/table to on-demand paid right images
   and exact lookup. Finish the complete R6.1 interface; helper insertion
   alone does not close it.
2. Model raw candidate arithmetic and short-circuit Hasse checks before
   applying accepted-range widths. Prove the literal assertion succeeds
   for every generated candidate using the collector's canonical arrays,
   complete CRT congruences and computed inverse domains. Compose both
   signed representative classes and complete-set meaning (R6.2).
3. Execute the nested right/bucket loops with their actual counter guards.
   Retain counter and work on complete, budget-deferral and restriction-error
   outcomes; prove the latter unreachable on the generated valid domain.
   Reuse the existing sufficient-budget and collision lemmas (R6.3).
4. Compose original-input preparation and all visited arithmetic, lookup,
   copy and deduplication costs on every outcome (R6.4). R7 must charge the
   point-entry scan once and schedule all repeated/skipped matching calls.
5. Audit the **whole** signed-matching contract, all new sources/endpoints
   and dependencies; save its complete receipt and isolated commit (R6.5).

The five tasks above record the historical helper handoff. The complete
source package and full-name audit now close all five packets. It does not change the published
combined baseline or the complete goal status.
