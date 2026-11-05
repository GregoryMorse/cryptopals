# SEA CRT preparation: complete R4 source checkpoint

**R4 is source-closed in 95 exact-name endpoints across ten modules.**
Every source has zero diagnostics at 2048 MiB. The fresh 95-name query
passes at the same cap, with only the allowed standard axioms and 1,132
unchanged prerequisite source pins. See the
[complete receipt](benchmarks/sea-crt-preparation-source-checkpoint.json).

All five R4 packets in the [execution plan](PURE_MATH_ROUNDS.md) pass.
**Next is R5**, bounded points, group prechecks and actual table construction.
Seven rounds R5-R11 and 35 unfinished packets remain. This checkpoint does
not close complete SEA, its asymptotic, or the overall 1-66 objective; the
published combined baseline remains 8,691 endpoints pending R11.

## Exact source and theorem map

| Source | Endpoints | Completed contract |
| --- | --- | --- |
| `SEACrtStepWork` | 7 | Actual signed CRT arithmetic with computed manual composite inverse; canonical output, raw temporary bounds, both host values and complete cost, including the period multiplication before failed inversion. |
| `SEACrtSingletonWork` | 6 | One input-order pass, actual singleton selection and restriction append, retained prior work on abort, source fold/actual residue and host agreement. |
| `SEACrtOrderingWork` | 14 | Manual descending stable insertion, exact permutation/length, every equal-key subsequence, comparison count and complete copy/iterator cost. |
| `SEACrtPartitionWork` | 14 | Actual smaller-product partition, left on ties, exact groups/counts, counter-bit potential, quantitative balance and paid sort/partition composition. |
| `SEACrtCombinationWork` | 20 | Actual one-inverse-per-observation Cartesian rows, exact source order and multiplicity, all-outcome price in original prefix counts, every compatible residue, and the tighter nonempty/precheck bound. |
| `SEACrtSignedWork` | 10 | Per-value computed inverse, strict left centering, both right representatives, exact source lists and length, every earlier fee on abort and full arithmetic/copy price. |
| `SEACrtCombinationState` | 6 | Returned modulus, lengths and canonical range even on general successful prefixes; full CRT soundness and exact canonical solution-set equivalence. |
| `SEACrtPreparationProgram` | 8 | Computed partition/domain, sort-before-precheck schedule, both Cartesian calls before signed loops, literal returned lists, exact guard/length meaning and host agreement. |
| `SEACrtPreparationWork` | 4 | Original-observation preparation budget, derived value widths and nonempty group domains, all reached construction work and paid precheck rejection. |
| `SEACrtPreparationEntry` | 6 | Computed singleton state supplies preparation trace/modulus; remaining prime domain and nonempty candidates are derived; actual singleton residue, full composition price and host agreement. |

Key final contracts are `SEACrtCombinationState.exact_canonical_set`,
`SEACrtPreparationProgram.prepared_result`, `accepted_lengths`,
`SEACrtPreparationWork.complete_cost` and
`SEACrtPreparationEntry.prepared_meaning` / `complete_cost`.
The receipt gives every fully qualified theorem name and exact source hash.

## Mathematics and boundary cases

CRT inverses are derived from the actual computed partition and prefix
coprimality using the proved Euclidean routine; accumulated moduli are
composite. No inverse witness or cheap inverse callback is supplied.
The `PrimeReady` selector contract remains explicit until R8. R3's
arbitrary typed list alone does not imply distinct selected primes.

The Cartesian theorem characterizes **every canonical solution** of the
input restrictions, and proves that every emitted value satisfies them.
List erasure and exact lengths preserve source order and repeated input
candidates, even though the mathematical solution-set statement identifies
equal integers. Empty input groups have modulus one and value list `[0]`.

Inversion occurs once per observation before constructing its rows, even
after an earlier empty candidate array. Prices retain all earlier prefix
allocations and all inverse attempts. A small final output is never used
to bound an earlier prefix in the general theorem. The tighter bound is
derived from nonempty candidate arrays and the actual public precheck;
R3's trace-retention contract supplies that nonemptiness.

Signed inversions are priced **once per value**, matching both hosts.
The left comparison is strict, so an exact half-period tie keeps its
nonnegative representative. Both right copies survive, including `[0,-1]`
at modulus one. Empty groups, negative/unreduced candidates, repeated
candidates, failed inverses and the actual left-on-tie partition are
included in the checked contracts. Raw products and differences are priced
before normalization. The final preparation budget includes the three
sort/partition composition operations as well as all later control fees.

## Native routes and reproducibility

Python `sea_ordering.order_restrictions` and C# `SeaObservationOrdering.Order`
keep an explicit manual stable route beside the efficient reference sort.
The counter entries expose `manual_ordering` / `manualOrdering`, defaulting
to the existing efficient route. The manual route is the algorithm proved
in Lean; reference and manual returns are compared.

[The isolated route checker](../scripts/check_sea_crt_routes.py) passes
147 CRT cases, 58 group/ordering cases and 48 complete controller cases
per host. Independent closed CRT and direct finite-field point counts
corroborate the results. Both ordering routes are observed in actual Python
controller execution. The receipt pins every explicitly compiled C# source
and the actually imported Python arithmetic closure. No challenge solution
or global runner is compiled/imported by that check, and the six reserved
delegated file hashes remain unchanged. See the
[native evidence](benchmarks/sea-crt-preparation-routes.json).

The new native evidence supersedes affected R3 whole-file pins after the
optional ordering route was added. Older receipts still describe their
original source revisions; unchanged Lean prerequisites reuse their
passing source evidence. This is a fresh component source/axiom audit,
not the fresh repository-wide combined build assigned to R11.

## Remaining boundaries and next round

This package constructs arithmetic matching inputs when preparation is
reached. Its optional rejection is a fast-path deferral; it is not a total
recovery failure. R7 supplies the actual resolve/point/first-return schedule
and composes skipped or repeated preparation calls with exact fallback.
R4 does not claim that every controller call always reaches preparation.

Continue R5.1-R5.5: actual bounded coordinate/root generation, every reached
group precheck, constructed tables and duplicate insertions, complete
preparation price, then source/name/axiom/hash evidence. R6 handles full
and aborted collision scans; R7 closes controller/cardinality/cost; R8-R9
substitute actual selector and original-field parameters; R10 reconciles
the supported asymptotic and research-paper scope/errata; R11 publishes the
fresh combined audit. No protocol/recovery/distribution obligation is
silently absorbed into this mathematical checkpoint.
