# Exact weighted eta power-sum construction

**A6d.2e.2b closes 166 mathematical endpoints in fourteen modules.** The
actual selected parameters, Euler quotient/unit/reciprocal, retained
sequential powers and complete weighted matrix now have derived values,
integer bounds and arithmetic costs. The parent eta-generator gate stays
open for both Newton/extraction orders and whole-entry composition.

The fresh aggregate audit passes **6,662 exact endpoints** across **2,817
local source/audit modules**, with **2,824 main pins** current. All previous
6,496 names and all 166 new names are retained. Only `propext`, `Quot.sound`
and `Classical.choice` occur. All 66 focused receipts and 2,956
distinct focused pins are current. Eleven configuration tests and owned
Python lint/format pass; native replay is byte-stable. Every new compiler
and the series axiom query retain 2048 MiB. Existing dependency owners,
build requirements and historical memory exceptions are preserved.
Source checkpoint: `6fcb1b09`.

## Exact proof map

| Module | Endpoints | Mathematical exit |
| --- | ---: | --- |
| [SEAEtaParameterBounds](../lean/SEAEtaParameterBounds.lean) | 21 | Least multiplier, pole/precision/weight domains, signed guard and index identities, exact substitution exit and native temporary safety from checked expanded precision. |
| [SEAEtaParameterWork](../lean/SEAEtaParameterWork.lean) | 12 | Actual finite first-success search, every failed and successful test, selected arithmetic and complete weight-array cost. |
| [SEAEtaQuotientBounds](../lean/SEAEtaQuotientBounds.lean) | 23 | Every quotient/unit/prefix/reciprocal length and height, actual raw leading one and both derived inverse-guard acceptances. |
| [SEAEtaQuotientWork](../lean/SEAEtaQuotientWork.lean) | 10 | Complete seed/substitution/inverse/product/power/prefix/inverse work, retaining both guards and the copied prefix. |
| [SEASeriesSequentialWork](../lean/SEASeriesSequentialWork.lean) | 12 | Actual retained products, exact multiplication count, generated full work and every unreduced product prefix; integer heights linear in stage and fixed modular heights. |
| [SEASeriesSequentialSemantics](../lean/SEASeriesSequentialSemantics.lean) | 6 | Formal power coefficients, actual finite source recurrence and concrete integer/ZMod coefficient maps. |
| [SEAEtaQuotientSemantics](../lean/SEAEtaQuotientSemantics.lean) | 12 | Priced arrays agree with exact substituted Euler/quotient/unit/reciprocal source cells and formal eta powers. |
| [SEAEtaWeightedBounds](../lean/SEAEtaWeightedBounds.lean) | 18 | Actual exceptional scalar power, both raw products, every partial row sum and normalized output, with valid reads. |
| [SEAEtaWeightedIndices](../lean/SEAEtaWeightedIndices.lean) | 9 | Signed exponents, repeated guard/index operands, exact exceptional-index cast and complete index prices. |
| [SEAEtaWeightedWork](../lean/SEAEtaWeightedWork.lean) | 6 | Complete scalar/setup/row/guard/normalization cost from derived raw bounds. |
| [SEAEtaPowerSumsLoop](../lean/SEAEtaPowerSumsLoop.lean) | 11 | Actual shared-state recurrence, exact array/row erasure and full generated loop accounting. |
| [SEAEtaPowerSumsBounds](../lean/SEAEtaPowerSumsBounds.lean) | 10 | Uniform matrix bounds, every read, linear integer row heights and fixed modular raw/output heights. |
| [SEAEtaPowerSumsWork](../lean/SEAEtaPowerSumsWork.lean) | 7 | Whole selected-parameter pre-Newton phase, complete original-input allowance, matrix shape and coefficient bounds. |
| [SEAEtaPowerSumsSemantics](../lean/SEAEtaPowerSumsSemantics.lean) | 9 | Actual scalar and weighted-row values equal the integral formal power-sum cells; concrete host maps and exact cross-language matrix equality. |

The adjacent audits print every exact theorem name and axiom dependency.
The [focused receipt](benchmarks/sea-eta-power-sum-work-proofs.json)
records compiler results, source pins and aggregate queries.

## Original-input bounds and complete source accounting

The source chooses the least positive `s <= 12` with
`12 | s*(ell-1)`, sets `v=s*(ell-1)/12`, `P=v+2+verification`,
and `E=ell*P`. For `ell >= 2`, `0 < v < ell`. Every reached Newton
weight is at most `v`; every ordinary source index is below `E`, and
every accepted exceptional index is below `P`. Signed guard equivalence
is proved before converting its index to a natural number.

For native source inputs, the checked bound `E <= Int32.MaxValue`
derives the bounds on selected scale products, stage products, scalar
exponents, loop exits and `3P`. This supplies the seed routines' existing
native domains. The generic limit theorem uses `288 <= limit`, which the
actual integer limit satisfies. Earlier scale candidates are bounded by
the selected candidate; the failed candidates and successful final guard
all remain in the search price.

The quotient phase computes Euler, substitution, its guarded inverse,
the product, binary power `2s`, retained prefix and its guarded inverse.
The raw leading coefficient is exactly one throughout. Its complete cost
includes every component and prefix copy. No computed coefficient height
is an input assumption.

If the derived unit and reciprocal heights are `U` and `R`, the retained
integer powers at stage `i` have heights at most
`1+i*(U+bitlength(E))` and `1+i*(R+bitlength(P))`. Modular heights stay
fixed. The exceptional value is the actual precision-one power
`ell^(s*i)`, with a derived linear height. It is computed and charged even
when the exceptional guard never accepts in that row.

Every ordinary product, optional exceptional product, partial addition
and normalization has a bound before reduction. The whole integer row
height is at most `i*C`, for an explicit `C` determined by the original
parameters and prepared bounds. The modular raw-row height is independent
of `i`; the normalized positive-stage cells have modulus-width bounds.
The zeroth row retains the source's raw `ell+1`, and the uniform matrix
bound explicitly includes its height.

The full state recurrence proves that each stage reuses the preceding
arrays and performs exactly one ordinary and one reciprocal product.
Its work erases to the two retained-power reports plus every row report,
initialization, outer guards and increments. The resulting coefficients
equal the existing integral formal power-sum cells. Identity and ZMod maps
discharge their normalization laws; actual host matrices agree without a
prime-modulus hypothesis.

These theorems concern the arithmetic phase after argument and denominator
validation. Whole-entry rejected work, primality-body fees and final
generator composition remain separate. Compiler/ABI correctness and
allocation latency are outside the arithmetic model.

## Native evidence and independent mathematics

The [offline checker](../scripts/check_sea_eta_power_sums.py) passes **38
calls to the complete weighted power-sum phase per language**. All selected parameters,
component arrays, retained stage arrays and matrix rows agree. Ordered
component-call inputs, signed guards, reads, raw products, partial sums
and reductions match the generated reports and original-input budgets.

Per host, this includes 142 scale tests, 376 stages, 76 inversions, 414
binary powers, 3,057 series multiplications, 2,300 ordinary cells, 370
exceptional cells and 478 negative exponents. Scalar powers reach 652
bits and actual weighted-row temporaries reach 337 bits. The tests cover
`ell` from 3 through 23, zero and extended verification ranges, integers,
large primes and composite moduli. Thirty-seven calls satisfy the outer
denominator prelude; one modulus-four stress call tests this arithmetic
component despite being rejected by that prelude.

An independent reference reconstructs coefficients using the logarithmic
derivative. For `F=prod((1-q^n)/(1-q^(ell*n)))^a`, write
`L_j=a*(sigma_1(j)-ell*sigma_1(j/ell))`, with the second term present
only when `ell` divides `j`. Then `c_0=1` and
`k*c_k=-sum_{j=1}^k L_j*c_(k-j)`. Exact integer division checks each
reference coefficient. Negative `a` supplies reciprocal powers; reducing
these integer references checks arbitrary composite coefficient rings.
This reference does not reproduce the source's repeated-product loop.
Inner report accumulators are checked without storing quadratic traces.

## Next mathematical exits

This boundary ends before j-unit and basis preparation. The j-unit core
was proved in 2a; composing it with the separately computed binary power
for every basis degree belongs to the following exit.

Next **A6d.2e.2c** covers that basis preparation, both Newton/extraction routes and every residual;
**2d** composes the complete generator and accepted/rejected entry work.
Elkies, Atkin, full controller costs, auxiliary-prime/degree bounds and
supported asymptotics follow in [the ordered map](SCHOOF_COUNTER_COST_GAPS.md).
