# SEA matching: current proof map

Checkpoint: 2026-11-05. **R6 is in progress, not source-closed.** R0-R5
remain closed for their documented domains. Follow
[the six-round execution plan](PURE_MATH_ROUNDS.md); all 30 remaining
packets retain their full exit criteria.

## Checked candidate-helper packet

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
These are intermediate interfaces: R6 must derive them from the actual
computed CRT state, raw candidate arithmetic and accepted Hasse range.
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

These are finite arithmetic tests, not a proof of whole-controller
termination or of the complete R6 contract. This current native receipt
supersedes affected R5 **whole-file native pins** because `sea.py` and
`SeaPointCount.cs` changed. The earlier R5 Lean source receipt remains
evidence for its unchanged formal source contracts.

## Exact next proof and remaining R6 work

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

No free group callback, successful point search, unique collision,
hash-distribution assumption or observed-success size closes these tasks.
R7 controller/cardinality, R8/R9 parameters, R10 complexity/papers and R11
fresh combined publication remain open. The published combined baseline
is still 8,691 endpoints; this packet changes neither that count nor the
complete 1-66 goal status.
