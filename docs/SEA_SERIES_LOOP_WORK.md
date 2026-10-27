# SEA power and unit-inverse loops

**A6d.2e.1b closes 96 mathematical endpoints in eight modules.** The
actual binary-power and guarded unit-inverse loops now compose with the
generated product/reduction reports. Their complete costs, reached states,
operation counts and formal-series meanings are derived from original
inputs. [The subsequent division/validation work](SEA_SERIES_DIVISION_WORK.md)
now closes the series-ring obligation; eta generation/extraction is next.

The fresh aggregate audit passes **6,289 exact endpoints** across **2,507
local source/audit modules**, with **2,514 main pins** current. All previous
6,193 names and all 96 new names are retained. Only `propext`, `Quot.sound`
and `Classical.choice` occur. All 63 focused receipts and 2,640
distinct focused pins are current. Eleven audit-configuration tests and
owned Python lint/format pass. Native replay is byte-stable. Every new
source/audit and the separate series axiom query retains 2048 MiB;
existing dependency owners, build-order requirements and caps, including
historical 2304 MiB SEA dependencies, are preserved. Source checkpoint:
`99256b90`.

## Exact proof map

| Module | Endpoints | Mathematical exit |
| --- | ---: | --- |
| [SEASeriesPowerSchedule](../lean/SEASeriesPowerSchedule.lean) | 19 | Exact halving depth, omitted terminal square, update/product bounds, monotone height schedules, constant modular heights and a linear-in-exponent integer height envelope. |
| [SEASeriesStreams](../lean/SEASeriesStreams.lean) | 9 | One semantic map for integer and modular arrays: default reads, finite prefixes, actual multiplication, normalization preservation, unit buffers and formal-series agreement. |
| [SEASeriesPowerWork](../lean/SEASeriesPowerWork.lean) | 17 | Generated source update/square reports, complete recursive budget, every reached height, retained lengths, entry initialization and exact rounds/squares/update bounds. |
| [SEASeriesPowerSemantics](../lean/SEASeriesPowerSemantics.lean) | 7 | Whole-loop erasure to the existing source binary algorithm and actual formal-power-series coefficients, specialized to both integer and modular routes. |
| [SEASeriesInverseStep](../lean/SEASeriesInverseStep.lean) | 13 | Actual clipped row and all unconditional products, strict earlier reads, derived raw/prefix bounds and complete row costs. Missing input cells contribute zero; the row maps exactly to the full inverse recurrence. |
| [SEASeriesInverseState](../lean/SEASeriesInverseState.lean) | 3 | Initial and preserved reached-state invariants. Integer prefixes equal the computed recurrence; modular prefixes are canonical. Both derive their own coefficient bounds. |
| [SEASeriesInverseLoop](../lean/SEASeriesInverseLoop.lean) | 13 | Complete loop costs and output bounds from generated states, exact lengths/steps/clipped product counts, mapped recurrence and actual inverse coefficients. |
| [SEASeriesInverseWork](../lean/SEASeriesInverseWork.lean) | 15 | Guard rejection before initialization, complete accepted/rejected entry work, returned-input validity, retained lengths and bounds, both coefficient routes and the two-sided inverse identity. |

Every adjacent audit file prints its exact theorem names and axiom sets.
The [focused receipt](benchmarks/sea-series-loop-work-proofs.json) records
the current source, compiler/query caps and aggregate audit evidence.

## Derived bounds and counts

For input coefficient bit bound `h`, use
`H = max(h, 1, bitlength(modulus))`, with the modulus term zero over the
integers. Binary exponentiation performs exactly `bitlength(exponent)`
rounds and `max(bitlength(exponent)-1,0)` squarings. Its last unused square
is absent from both the program and the price. Accumulator updates are
bounded by the number of rounds; all actual update counts are generated.

For modular coefficients, every reached array is bounded by `H`,
independently of the exponent. Integer heights grow by at most
`H_next = 2*H_current + bitlength(precision)` per round. The proved
`2^bitlength(exponent) <= 2*exponent` for positive exponents gives the
explicit linear envelope
`2*exponent*(H + bitlength(precision))`. The complete power budget follows
the actual halving recursion and uses the product allowances at each
derived height. No observed result coefficient or per-call price is an
input to that budget.

For unit inversion, a row at output index `n` performs exactly
`min(n, input.length-1)` products, including zero products. Each read of an
output coefficient is strictly earlier than `n`. The state starts at
`[1]`; every extension preserves equality to the computed integer inverse
prefix or canonical modular coefficients. The earlier geometric majorant
therefore supplies integer height `(h+1)*precision+1`; modular height is
`bitlength(modulus)`. Input, output and raw partial-sum heights compose
with the full unskipped dot-product and reduction costs.

The complete inverse allowance is the guard and initialization work plus
`precision-1` proved row allowances. The guard rejects empty inputs and
raw constant coefficients different from one before buffer initialization
or multiplication. Returned arrays have exactly the requested positive
precision. Both integer and modular routes satisfy the left and right
formal inverse identities at every retained coefficient.

## Domain and correspondence

These are mathematical source programs, with explicit arithmetic-core
prices and conservative loop/read/copy allowances. The native domain has
positive precision and nonnegative exponents; C# exponents fit its source
`int` type. Context moduli are integers at least two; no primality premise
is required for these series operations. The inverse API's raw constant
coefficient must equal one. Invalid constants reject rather than being
silently normalized into a different accepted input.

The growing inverse prefix models the filled part of the native fixed
buffer. Strict earlier-read indices prove that unfilled buffer cells are
never needed. Clipped sums equal the full zero-padded recurrence. The
integer/modular semantic maps preserve the actual normalizer, which is
proved for each concrete route; they do not supply an answer or a safe
intermediate-state assumption. Primitive prices and original signed-input
handling come from [the preceding series arithmetic](SEA_SERIES_ARITHMETIC_WORK.md).
Compiler/ABI correctness and allocation latency are outside these
arithmetic-core claims.

## Native evidence

The [loop receipt](benchmarks/sea-series-loop-checks.json) passes
**548 calls per host** with identical literal Python/C# outputs and
ordered observations: 404 power calls, 144 inverse calls, 1,666 power
rounds, 898 accumulator products, 1,316 squarings, 1,290 unconditional
inverse products and 48 invalid-unit rejections. All actual multiply
inputs and scalar accumulators agree with the generated reports, and all
complete costs fit budgets based only on original inputs.

The matrix includes empty/clipped inputs, zero coefficients, large signed
coefficients, exponent zero, powers of two and adjacent exponents,
positive precisions through 17, and integer/prime/composite-modulus routes.
Modular cases reach exponent `2^31-1`. Independent repeated multiplication
checks 324 cases; direct binomial coefficients check 80 large-exponent
cases. Inverse convolution is checked at every retained coefficient.
The checker is integrated into `scripts/check.py` and runs offline.

## Remaining mathematical exits

**A6d.2e.1c is now closed** in [73 subsequent endpoints](SEA_SERIES_DIVISION_WORK.md):
exact division, both signed quotient/remainder routes, actual unreduced
modular Euclidean coefficients/products, nonunit rejection and all
modulus/denominator validation. Next is **A6d.2e.2** eta generation and
extraction, before Elkies, Atkin and full SEA controller/fallback costs.
Actual prime/degree/modulus parameters and the supported asymptotic remain
A6e.1–2. See [the ordered cost map](SCHOOF_COUNTER_COST_GAPS.md).
