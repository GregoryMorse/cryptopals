# Exact Euler, Eisenstein and j-unit generation

**A6d.2e.2a closes 134 mathematical endpoints in nine modules.** This is
the seed-generation part of the eta coefficient-cost gate. It proves
actual coefficients, every intermediate integer bound, complete arithmetic
work and equality of canonical Python/C# results. The parent generator
gate A6d.2e.2 remains open.

At the seed checkpoint, the aggregate audit passed **6,496 exact endpoints** across **2,541
local source/audit modules**, with **2,548 main pins** current. All previous
6,362 names and all 134 new names are retained. Only `propext`, `Quot.sound`
and `Classical.choice` occur. All 65 focused receipts and 2,678
distinct focused pins are current. Eleven configuration tests and owned
Python lint/format pass; native replay is byte-stable. Every new compiler
and the series axiom query retain 2048 MiB. Existing dependency owners,
build requirements and historical memory exceptions are preserved.
Source checkpoint: `b5ab614d`.

## Proof map

| Module | Endpoints | Mathematical exit |
| --- | ---: | --- |
| [SEAEtaEulerBounds](../lean/SEAEtaEulerBounds.lean) | 15 | Exact pentagonal stopping, reached indices, raw 64-bit products, coefficient-prefix bounds and constant one. |
| [SEAEtaEulerWork](../lean/SEAEtaEulerWork.lean) | 15 | Repeated lower-index evaluation, final failed guard, exact writes, formal Euler coefficients and complete generated cost. |
| [SEAEtaSubstituteWork](../lean/SEAEtaSubstituteWork.lean) | 18 | Distinct host schedules, every partial output, reads, final unused advance, formal substitution and complete cost. |
| [SEASeriesUnitConstants](../lean/SEASeriesUnitConstants.lean) | 13 | Actual raw leading coefficients through product, binary power and inverse; derives acceptance of the source inverse guard. |
| [SEAEtaE4Schedule](../lean/SEAEtaE4Schedule.lean) | 11 | Exact divisor/multiple visits, unique updates, final advances, floor-sum counts and representable native indices. |
| [SEAEtaE4Values](../lean/SEAEtaE4Values.lean) | 20 | Actual divisor sums, inner and outer prefixes, raw additions and the derived quartic coefficient envelope. |
| [SEAEtaE4Work](../lean/SEAEtaE4Work.lean) | 14 | Both cube evaluation orders, all raw operands, complete divisor-loop prices and output bounds. |
| [SEAEtaJUnitWork](../lean/SEAEtaJUnitWork.lean) | 14 | Complete E4/Euler/powers/inverse/product pipeline, derived reached heights, raw-one guard, output bounds and full cost. |
| [SEAEtaJUnitSemantics](../lean/SEAEtaJUnitSemantics.lean) | 14 | Actual formal quotient coefficients, integer/modular maps, canonical outputs and exact host-array equality. |

Each adjacent audit prints every exact theorem name and its axioms. The
[focused receipt](benchmarks/sea-eta-seed-work-proofs.json) records the
source hashes, direct compiler results and aggregate queries.

## Derived arithmetic bounds

For precision `P > 0`, the Euler generator enters `r = cutoff(P)-1`
rounds, with `r² < P`. Every unreduced `k*(3*k±1)` through the final
guard is at most `10P`. Thus its `long` products are safe when precision
fits the positive C# `int` domain. Every coefficient prefix has magnitude
at most one. The cost includes the lower index recalculated in the body
and the final unsuccessful guard; the formal stream equals the Euler
product.

Substitution has `floor((P-1)/d)+1` reads. C# visits multiples of `d`;
Python scans every position and tests divisibility. Both schedules have
their own complete budget, including C#'s unused final advance. All reads
are in bounds for a supplied full input prefix. When `d` divides `P`, the
final multiple is exactly `P`.

For E4, the source adds `240*d³` to each positive multiple of `d` below
`P`. Every completed or partial coefficient is nonnegative and at most
`240P⁴+1`. The exact update count is the sum of `floor((P-1)/d)`; the
complete bound uses at most `P²` updates. C#'s left-associated
`240*d*d*d` and Python's cube-then-multiply operands are bounded before
reduction. Last advances are retained; the native index theorem uses
`3P <= Int32.MaxValue`.

The j-unit pipeline computes E4, Euler, Euler to power 24, E4 to power 3,
the guarded inverse, then the final product. Its budget is the sum of all
six actual component costs and dispatch controls. Integer heights come
from the original precision and inputs; modular heights are canonical.
The inverse guard accepts because the raw leading coefficient is exactly
one. The resulting arrays equal the formal quotient coefficients and
each other, over integers and prime or composite coefficient rings.
No already-computed output bound is assumed.

These are arithmetic-core theorems. Positive precision/degree, full input
prefixes and the stated representable native index domain are explicit.
Deriving those domains at the whole-generator entry is a subsequent
composition task. Compiler/ABI correctness and allocation latency are
outside the arithmetic model.

## Native evidence

The [offline checker](../scripts/check_sea_eta_seeds.py) passes **277 calls
per host**. Including nested seed invocations, the totals are 111 Euler,
102 E4, 130 substitution and 66 j-unit calls. All 277 boundary outputs per language are checked against
independent finite Euler products, direct divisor sums and dense
repeated-power/inverse references. The literal implementation and proof
routes remain manual.

Each host performs 291 Euler rounds, 402 guards, 550 Euler writes, 5,424
E4 updates, 844 substitution reads, 132 binary powers, 660 series product
calls and 12,162 inverse coefficient products. Python scans 2,530
substitution positions; C# visits 844. The matrix reaches 171-bit j-unit
coefficients, exercises a 1,025-bit copied coefficient, and includes
integer, prime and composite moduli. Ordered observations, every raw
addition/product and the derived original-input budgets are checked.
The checker is integrated into `scripts/check.py`.

## Remaining mathematical exits

**A6d.2e.2b** now closes selected parameters, quotient/unit/reciprocal
heights and weighted sums in [166 endpoints](SEA_ETA_POWER_SUM_WORK.md).
Next **2c** covers both Newton orders and
descending j-extraction, including every residual. **2d** composes the
whole generator, validation, rejection and canonicalization costs.
Elkies, Atkin, complete controller costs, actual prime/degree bounds and
supported asymptotics follow in [the ordered map](SCHOOF_COUNTER_COST_GAPS.md).
