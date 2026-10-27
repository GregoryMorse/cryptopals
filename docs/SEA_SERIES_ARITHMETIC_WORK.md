# SEA series arithmetic and inverse-coefficient envelopes

**A6d.2e.1a closes 71 mathematical endpoints in four modules.** They
cover complete truncated product/reduction work and the integer
inverse-series envelopes needed for the next loop-cost composition.
This is a substep of the series-ring gate. Power/inverse-loop cost
composition is now closed in [96 subsequent endpoints](SEA_SERIES_LOOP_WORK.md);
denominator-division composition is now closed in
[73 further endpoints](SEA_SERIES_DIVISION_WORK.md).

The fresh full audit passes **6,193 exact endpoints** across **2,491
local source/audit modules**, with **2,498 main pins** current. All previous
6,122 names and all 71 new names are retained. Only `propext`, `Quot.sound`
and `Classical.choice` occur. All 62 focused receipts and 2,622
distinct focused pins are current. Eleven audit-configuration tests and
owned Python lint/format pass. Native replay is byte-stable. Every new
source/audit and the separate series axiom query retains 2048 MiB;
existing dependency owners, build-order requirements and caps, including
historical 2304 MiB SEA dependencies, are preserved. Source checkpoint:
`c90c4ff0`.

## Exact proof map

| Module | Endpoints | Mathematical exit |
| --- | ---: | --- |
| [SEASeriesDotWork](../lean/SEASeriesDotWork.lean) | 18 | Generated signed multiply/add reports, both zero-skipping and unconditional updates, exact sum/product counts, input-derived mass envelopes, every partial sum in arbitrary source order, complete work and permutation-value invariance. |
| [SEASeriesReductionWork](../lean/SEASeriesReductionWork.lean) | 15 | Exact integer, Python modular and C# signed-remainder normalization, every remainder/shifted temporary, canonical outputs, complete scalar/array work, all retained lengths and output bit bounds. Moduli need only be at least two. |
| [SEASeriesMultiplyWork](../lean/SEASeriesMultiplyWork.lean) | 22 | The actual truncated row-index domain bijects to ordered coefficient contributions. Explicit Cauchy products equal the existing formal-series program, before and after modular casting. Every raw partial cell, generated row/slice control, complete product/reduction allowance, retained precision and output width is proved. |
| [SEASeriesInverseBounds](../lean/SEASeriesInverseBounds.lean) | 16 | A derived geometric majorant for every integer inverse coefficient; linear binary height in precision; every skipped and unskipped partial sum; complete computed inverse-array bounds, including finite zero-padded source inputs and strictly earlier recurrence reads. |

Adjacent audit files print every exact theorem's axiom set. The
[focused proof receipt](benchmarks/sea-series-arithmetic-work-proofs.json)
contains all names, source pins and compiler/query evidence.

## Mathematical bounds

For input coefficient bit bounds `hL`, `hR` and retained precision `P`,
let `W = hL + hR + bitlength(P)`. Every raw coefficient and every partial
accumulator has at most `W` bits. The result has exactly `P` cells,
including trailing zero cells. Integer output retains the derived bound;
modular output has at most `bitlength(m)` bits and lies in `[0,m)`.
This includes composite moduli; primality is unnecessary for reduction
and truncated multiplication.

For a source unit series with coefficients bounded in absolute value by
`M`, the computed integer inverse recurrence satisfies
`abs(inverse[n]) <= (M+1)^n`. The proof derives the geometric sum
`1 + sum(i<n, M*(M+1)^i) = (M+1)^n` and bounds each recurrence term.
With input bit bound `h`, every inverse coefficient has at most
`(h+1)*n + 1` bits. Every partial sum at a positive output index `n` has
at most `(h+1)*n` bits, including unconditional zero products in the
actual unit-inverse loops. The bound is not an assumed property of an
already computed inverse or an empirical coefficient sample.

The existing `SEAEtaPhase` recurrence and inverse-array identities supply
the value algorithm. The input guard requires constant coefficient one
for its formal unit-inverse interpretation. The envelope theorem itself
bounds the recursively constructed sequence independently of that guard.

## Source and work correspondence

Both current generators retain exact low-first arrays and skip zero
factors in multiplication. A source update at `(i,j)` is reached exactly
when `i < left.length`, `j < right.length` and `i+j < P`. It contributes
once to output coefficient `i+j`, in increasing `i` order. These index
equivalences are proved universally. The column-local accumulator reports
therefore use the same per-cell prefix order, conservatively paying
duplicate zero checks and zero-padded contributions. Generated row/slice
control costs are charged separately. Original array widths and integer
coefficient signs are retained.

C# normalization is `((x tmod m)+m) tmod m`; Python uses `x mod m`.
The proof retains both C# remainders and the intermediate addition,
including negative original inputs. Integer reduction is the identity.
The cost is an explicit arithmetic-core model, with squared combined
operand bit lengths and conservative loop/read/copy allowances. It does
not assert native compiler, ABI, allocation-latency or wall-clock bounds.

Unit inversion differs from multiplication: its loop performs every
product even when a factor is zero. The unconditional accumulator model
and `full_partial_bits` preserve that distinction. This milestone proves
the required output/prefix envelopes; it does not substitute them for the
remaining complete inverse-loop cost theorem.

## Native evidence

The [native receipt](benchmarks/sea-series-arithmetic-checks.json) checks
**438 calls per host**, copying the actual Python class and the literal
C# private series class with arithmetic observations only. Outputs and
ordered arithmetic traces agree. Each host covers 288 multiplications,
906 product updates, 48 direct reductions, 552 unit-inverse output cells,
159 integer inverse partial sums and 48 invalid-unit guard rejections.
Derived raw widths reach 520 bits.

The matrix includes empty inputs, precision zero for multiplication,
positive inverse precision, clipped/long inputs, zero rows, internal and
trailing zeros, cancellation, large original signed coefficients, integer
coefficients, and moduli 2, 5, 12, 101 and 257. Actual source product
operands and accumulators agree with the computed reports. Source
arithmetic and row/reduction controls fit the complete derived allowance.
Every integer inverse partial sum and output meets the new universal
majorant. The checker is integrated into `scripts/check.py` and runs
offline. Native agreement supplements the universal Lean proofs.

## Remaining series-ring exits

1. **Closed A6d.2e.1b:** [96 subsequent endpoints](SEA_SERIES_LOOP_WORK.md)
   compose both actual loops, derived states, exact counts and complete
   costs, with formal power/two-sided inverse semantics. The omitted final
   square and unskipped inverse products are retained.
2. **Closed A6d.2e.1c:** [73 further endpoints](SEA_SERIES_DIVISION_WORK.md)
   compose exact signed division, both manual Euclidean starts, actual
   unreduced coefficients/products, rejection and eager validation calls.
   This closes the complete series-ring arithmetic gate A6d.2e.1.

The remaining eta-generation/extraction, Elkies, Atkin and full controller
coefficient costs follow those exits. Actual prime/degree/modulus
parameters and the supported asymptotic remain A6e.1–2. See
[the ordered mathematical cost map](SCHOOF_COUNTER_COST_GAPS.md).
