# Exact coefficient division and denominator validation

**A6d.2e.1c closes 73 mathematical endpoints in seven modules.** Exact
integer division, both actual modular Euclidean starts, unreduced signed
temporaries and complete accepted/rejected costs now compose with eager
denominator validation. Together with the preceding product and loop
proofs, this closes the coefficient-series-ring gate A6d.2e.1. Eta
generation/extraction is the following parent obligation; its
[seed foundation](SEA_ETA_SEED_WORK.md) is now closed, with weighted sums next.

The fresh aggregate audit passes **6,362 exact endpoints** across **2,521
local source/audit modules**, with **2,528 main pins** current. All previous
6,289 names and all 73 new names are retained. Only `propext`, `Quot.sound`
and `Classical.choice` occur. All 64 focused receipts and 2,656
distinct focused pins are current. Eleven audit-configuration tests and
owned Python lint/format pass. Native replay is byte-stable. Every new
source/audit and the separate series axiom query retains 2048 MiB;
existing dependency owners, build-order requirements and caps, including
historical 2304 MiB SEA dependencies, are preserved. Source checkpoint:
`673e43c1`.

## Exact proof map

| Module | Endpoints | Mathematical exit |
| --- | ---: | --- |
| [SEASeriesExactDivision](../lean/SEASeriesExactDivision.lean) | 11 | Actual floor versus truncating quotients/remainders; exactness/rejection equivalence; reconstructed numerator; both output heights and complete accepted/rejected work. |
| [SEASeriesEuclidStart](../lean/SEASeriesEuclidStart.lean) | 11 | Unreduced and reduced starts reach the same state after one transition. Every later remainder/coefficient is derived bounded; the actual terminal signed coefficient, gcd, modular identity, first-step cost and whole raw-loop budget are proved. |
| [SEASeriesModularDivision](../lean/SEASeriesModularDivision.lean) | 16 | Exact unit/nonunit decision over prime or composite moduli; canonical outputs; actual raw/canonical coefficient maps; multiplication identity, zero-numerator rejection and cross-language equality. |
| [SEASeriesModularWork](../lean/SEASeriesModularWork.lean) | 5 | Complete host-specific Euclidean entry, initial/final reductions, gcd guard, unreduced product and final normalization costs; rejected work and monotone budgets. |
| [SEASeriesDivisionWork](../lean/SEASeriesDivisionWork.lean) | 10 | Complete coefficient-ring dispatch, original-input budget, derived output heights, exact host agreement, zero-call behavior and compatibility of accepted integer/modular answers. |
| [SEASeriesDenominatorValidation](../lean/SEASeriesDenominatorValidation.lean) | 12 | Generated first-failing prelude, exact successful check count, every paid attempt and complete bound, prefix witness for first failure, exact range validity and acceptance when prime characteristic exceeds the denominator range. |
| [SEASeriesContextValidation](../lean/SEASeriesContextValidation.lean) | 8 | Signed modulus guard, exact acceptance/rejection before denominator work, returned modulus/domain/height and complete comparison cost. |

Each adjacent audit prints every exact theorem name and axiom set. The
[focused receipt](benchmarks/sea-series-division-work-proofs.json) records
source pins, direct compilations, aggregate queries and native evidence.

## Actual signed arithmetic

Python uses Euclidean division by a positive denominator; C# uses
truncation toward zero. These quotient/remainder pairs can differ for
negative, inexact numerators. Both reject exactly the nondivisible inputs;
after acceptance their quotients agree and multiply back to the original
numerator. Both quotient magnitudes are bounded by the input magnitude,
including rejected calls. The remainder widths and all division/guard
prices are retained.

C# starts Euclid at `(d,m,1,0)`; Python first reduces `d` and starts at
`(d mod m,m,1,0)`. The first transitions coincide even when `d` greatly
exceeds `m`, because their coefficient update multiplies the first quotient
by zero. The raw C# first step is charged using the original denominator
width. All subsequent states satisfy the existing opposite-sign/weighted
absolute-value invariant. The terminal coefficient has magnitude at most
`m`, without a coprimality or successful-inverse premise.

C# multiplies by that unreduced signed coefficient. Python reduces it
before multiplication. Both actual temporaries are bounded before their
final remainders, and both normalize to the same answer. A nonunit is
rejected even for numerator zero; validation therefore pays full inverse
work rather than treating zero numerators as free.

For original numerator bound `h`, denominator bound `b` and modulus width
`k`, the modular entry allowance contains one quadratic raw-entry price
and the established cubic Euclidean budget in `k`. Its final product has
at most `h+k` bits. The `N`-denominator prelude costs at most
`N*(divisionBudget(0,bitlength(N))+4)+1`, with the first failing attempt
included. Every state, output and price is derived from original inputs;
no successful transcript or precomputed coefficient bound is supplied.

These claims concern arithmetic cores. Source divisors are positive;
native denominators fit C# `int` and validation counts are representable
nonnegative integers. The signed-modulus guard handles all integers.
Native compiler/ABI correctness, allocation latency, outer primality/search
fees and the whole generator/controller remain separate obligations.

## Native evidence

The [division receipt](benchmarks/sea-series-division-checks.json) passes
**719 boundary calls per host**, including 63 validation ranges and eight
invalid signed-modulus calls. The literal classes agree on statuses and
outputs; each host's distinct ordered Euclidean states, quotients,
terminal coefficients, raw products and integer remainder pairs match its
generated report. Independent gcd and modular-inverse library references
check results only; the literal implementation and proof-route algorithms
remain manual.

The matrix includes 1,016 attempted divisions and 368 validation checks
per host, 40 inexact-integer rejections, 74 nonunit rejections and 20 failed
validation ranges. C# uses 380 negative factors. Actual raw products reach
769 bits. Numerators are signed and reach 514 bits; positive source
denominators reach `Int32.MaxValue`. Integer, small/large prime and
composite-modulus cases, zero numerators and empty validation ranges are
included. All complete budgets depend only on original inputs. The
checker is integrated into `scripts/check.py` and runs offline.

## Remaining mathematical exits

**A6d.2e.2a** now closes Euler, substitution, E4 and j-unit seeds in
[134 endpoints](SEA_ETA_SEED_WORK.md). **A6d.2e.2b** now closes selected
parameters and weighted sums in [166 endpoints](SEA_ETA_POWER_SUM_WORK.md).
Next **2c** covers both Newton/extraction orders; **2d** covers whole-
generator/rejection composition. Elkies, Atkin and complete
SEA controller/fallback costs follow. Actual prime/degree/modulus
parameters and supported asymptotics remain A6e.1–2. See
[the ordered cost map](SCHOOF_COUNTER_COST_GAPS.md).
