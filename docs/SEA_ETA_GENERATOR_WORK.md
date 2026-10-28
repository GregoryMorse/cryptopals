# Whole eta-generator mathematics

The pure-mathematics **A6d.2e.2d** gate is closed in **142 endpoints
across thirteen modules**, completing parent **A6d.2e.2** (853 endpoints).
All direct and registered compilations pass at **2048 MiB** with zero
diagnostics on Lean 4.35.0-rc3. The combined current-source audit passes
**7,436 exact endpoints**, retaining every preceding name with only standard
axioms, **2,991 local source/audit modules**, **2,998 current main pins**
and **74 current focused receipts**. See [the proof receipt](benchmarks/sea-eta-generator-proofs.json).
The complete SEA cost and asymptotic gates remain open.

The preceding [actual-input composition](SEA_ETA_NEWTON_COMPOSITION.md)
closed both complete eta cores. This extension composes the real public
entry, its validation and every final returned-data transformation.

## Verified mathematical contracts

- Manual signed level validation derives primality, first-factor rejection,
  exact scan prefixes and finite counts. CSharp's division guard and Python's
  product guard have the same mathematical domain. Square root appears only
  in the bound; the executable prime scan does not call it.
- Lazy checks preserve each host's validation order and first failure. Failed
  checks skip later work. Checked data and coefficient-context validity come
  from those checks, with no second prime scan or external certificate.
- Eager manual denominator validation derives exactly the required unit
  denominators, including composite coefficient moduli, before preparation.
- Original eta parameters bound every returned row's width and height.
  Trimming preserves every coefficient; CSharp's prefix scan and Python's
  pops agree exactly. Prices include all scans, copies, capacity moves and
  reversal, using no measured output-height premise.
- The final array is low-first in both X and Y. X degree `x` corresponds to
  Newton stage `ell+1-x`. Both recovery orders return the integral norm rows
  or their canonical modular images; the leading X row is exactly `[1]`.
- The full guarded entry returns exactly when the signed arguments are valid
  and every Newton denominator is a unit. Every return has exact metadata,
  `verification+1` checked positive terms, canonical modular coefficients,
  and the correct norm polynomial. Host agreement and complete prices are
  proved from original inputs, including all rejected prefixes.

The complete implementation model computes each expensive phase once:
entry validation, denominator validation, cached core, then normalization.
The `normalized` and `outputView` helpers are mathematical result views;
the actual entry passes the cached returned rows between phases.

## Model audit correction

The initial WIP trial-price model missed CSharp's `for` increment after a
factor is discovered. The source sets `prime=false`, increments `d`, then
short-circuits the next loop condition. Python returns immediately. The
corrected price explicitly pays the dead final increment; the existing
step allowance still suffices. All dependent entry proofs were recompiled.
No published 7,073-endpoint scope included that initial WIP model.

The first combined bounds/output file reached the 2048 MiB interpreter cap.
Splitting bounds from returned-data proofs kept the full theorem scope and
all final direct compilations at the same 2048 MiB cap.
The initial 1,093-endpoint combined eta axiom query also exhausted 2048 MiB.
The audit now uses three module-preserving queries of 496, 498 and 99
endpoints, retaining every exact name at the same cap. A regression test
checks name/order preservation and rejects an oversized module.

## Native interpretation

`NativeDomain limit input` states original signed-word bounds and the
expanded-precision allocation bound, with `288 <= limit`. For CSharp's
32-bit parameters use `limit = 2^31-1`. Caller domains derive all reached
scale products, exponents, stage/index bounds and final metadata arithmetic.
The native division guard never requires its stopping square to fit a word.
Mathematical correctness is over unbounded integers; its interpretation as
native CSharp execution uses this explicit representable-input domain.

The [source-pinned native checker](benchmarks/sea-eta-generator-checks.json)
passes with byte-stable replay. It covers literal public generators,
manual prime prefixes, conflicting invalid arguments, denominator rejection
without preparation, both recovery orders and every trim/copy observation.
Two native overflow probes are kept separate from supported-domain cases;
Python must not allocate their enormous coefficient arrays. Prices are
mathematical arithmetic/control/container units, not wall-clock or GC data.

## Exact audit scope

| Module | Endpoints |
| --- | ---: |
| [SEAEtaLevelTrial](../lean/SEAEtaLevelTrial.lean) | 12 |
| [SEAEtaLevelWork](../lean/SEAEtaLevelWork.lean) | 14 |
| [SEAEtaLevelGuard](../lean/SEAEtaLevelGuard.lean) | 10 |
| [SEAEtaTrim](../lean/SEAEtaTrim.lean) | 15 |
| [SEAEtaTrimWork](../lean/SEAEtaTrimWork.lean) | 13 |
| [SEAEtaNormalizeWork](../lean/SEAEtaNormalizeWork.lean) | 11 |
| [SEAEtaEntryChecks](../lean/SEAEtaEntryChecks.lean) | 13 |
| [SEAEtaEntryData](../lean/SEAEtaEntryData.lean) | 8 |
| [SEAEtaEntryDomains](../lean/SEAEtaEntryDomains.lean) | 11 |
| [SEAEtaNormalizedBounds](../lean/SEAEtaNormalizedBounds.lean) | 6 |
| [SEAEtaNormalizedCore](../lean/SEAEtaNormalizedCore.lean) | 8 |
| [SEAEtaGeneratorWork](../lean/SEAEtaGeneratorWork.lean) | 7 |
| [SEAEtaGeneratorResults](../lean/SEAEtaGeneratorResults.lean) | 14 |

Each companion `Audit` module names every public theorem explicitly.
The combined audit retains all 7,073 earlier names. All 12 audit-configuration
tests and owned lint/format checks pass. The native matrix has 2,063 level
calls and 458 public calls per host: 318 ordered guard rejections, 72 eager
denominator rejections and 68 successes. Successful arrays and metadata
agree exactly across hosts and both recovery orders. It checks 1,044
denominators, 936 trim guards, 140 trailing pops, 1,432 copied cells and 796
reversed rows per host. The two native-only overflow probes are outside the
proved representable-input domain and are reported separately.

Generated full-entry work is 23,976,096,158 units for Python and
24,006,385,110 for CSharp, below the common original-input allowance
102,893,770,819,976,763. This is a deliberately loose proved model budget,
not a wall-clock prediction or final asymptotic theorem.

## Next mathematical gates

1. **A6d.2e.3:** Elkies coefficient heights and complete arithmetic costs.
2. **A6d.2e.4:** Atkin coefficient/cache heights and complete arithmetic costs.
3. **A6d.2e.5:** SEA controller and deterministic fallback costs.
4. **A6e.1:** actual auxiliary-prime search and selected-degree bounds.
5. **A6e.2:** substitute bounds and prove the supported final asymptotic.

This workstream remains deterministic mathematics. The separately delegated
protocol files are preserved.

## Current Elkies continuation

Scalar partials **A6d.2e.3a** are closed in [148 endpoints](SEA_ELKIES_COST_WORK.md):
all raw/reduced scalar routes, complete original-input costs, general-ring
iterated derivatives and actual eta caller/native bounds.
The complete target, Elkies and SEA cost gates remain open.

Scalar inverse/division and literal tangent operation bodies **3b.1** are
now closed in [73 endpoints](SEA_FIELD_TANGENT_WORK.md). Quotient-polynomial
bodies, complete sparse tangent/quotient partials and all target-program
cost compositions remain the next **3b.2** boundary.
