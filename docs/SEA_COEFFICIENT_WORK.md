# Coefficient and kernel mathematics

This work refines **A6d.2e.3c**, the coefficient/ODE and kernel-construction
part of the remaining Elkies cost gate. The scope is deterministic algebra,
integer heights, arithmetic work and finite-array indices. It includes no
protocol or cryptographic-distribution claim.

## Exact boundaries

For a prime characteristic `p > 3`, both complete coefficient routes have
all their required inverses precisely when `2*T + 3 < p`, where `T` is the
requested coefficient precision. For the actual auxiliary precision
`T = (ell - 1)/2 - 1`, with odd `ell >= 3`, this is exactly `ell < p`.
If the boundary is crossed, row `n = (p - 1)/2` of the ODE encounters the
zero denominator `2*n + 1 = p`. The actual manual inverse rejects in both
host arithmetic models, even if the numerator is zero.

The direct route includes the conditional seed denominators 5 and 7 and
every subsequent product `(k - 2)*(2*k + 3)`. Its boundary is proved
independently and then identified with the ODE boundary. No cancellation
of a zero numerator is allowed to bypass a rejected inverse.

The literal cubic loop visits `(n + 1)*(n + 2)/2` terms in row `n`, including
zero future cells. Across rows `2` through `T + 1`, its exact visit count
`V` satisfies `6*V = T*(T^2 + 9*T + 26)`. Each visited term executes two
unreduced multiplications before accumulation. In particular, a zero
third factor does not remove the work or height of the first product.

## Checked components

| Module | Public endpoints | Mathematical contract |
| --- | ---: | --- |
| `SEAUnreducedTripleWork` | 15 | Every triple product, partial sum, exact multiplication count and original-input bit-work bound. |
| `SEACoefficientIndices` | 20 | Exact source indices, uniqueness/counts and native array/index representability. |
| `SEAUnreducedQuotientWork` | 12 | Actual manual inverse, rejection, retained inverse work, one normalization and exact field quotient. |
| `SEACoefficientSums` | 19 | Direct, square, cube and weighted exponential sums with original-input costs/heights. |
| `SEACoefficientSumValues` | 8 | Integer finite sums and their exact prime-field interpretations. |
| `SEACoefficientDenominators` | 10 | Necessary and sufficient characteristic bounds for both routes, and the actual rejected quotient. |
| `SEACoefficientRowPrograms` | 7 | Literal once-only scalar schedules, failed-prefix budgets, output ranges and field-program interpretation. |
| `SEACoefficientRowsWork` | 11 | Complete scalar-row costs from precision, field size and signed original curve-parameter heights. |

These eight sources have **102 public endpoints** and direct compilations
with zero diagnostics at **2048 MiB**, using Lean **4.35.0-rc3**. This is
a source checkpoint; the registered combined audit is updated separately.
The published baseline remains 7,984 endpoints until that audit passes.

The scalar schedules cover seeds, the direct recurrence, both ODE outputs,
the logarithm recurrence and the weighted exponential recurrence. Raw curve
parameters may exceed the modulus and may be negative. Static register
heights are propagated from original inputs; an observed successful trace
or an observed intermediate height is never a cost premise.

## Ordered remaining exits

1. **Coefficient-loop composition:** finish both finite-array loops,
   seed/initial state, differential relation, failed-prefix preservation,
   actual output comparison and their connection to the already proved
   power-series recurrence. Scalar rows and denominator theory above are
   checked; this whole exit remains open.
2. **Kernel construction:** compose the logarithm/exponential loops,
   retained truncated powers, descending extraction, residual/monic checks
   and every rejected branch. Existing algebraic correctness is reused;
   the complete original-input cost remains open.
3. **Validation and signed eigenvalues, A6d.2e.3d:** pay quotient/point
   arithmetic, division-polynomial membership, Velu checks, Frobenius and
   every signed scan or unsuccessful exit.
4. **Whole Elkies attempt, A6d.2e.3e:** compose guards, targets, coefficient
   routes, kernels, validation and discarded candidates.

The later coarse gates remain Atkin costs, controller/fallback costs,
auxiliary-prime/degree bounds and the supported asymptotic. See
[the ordered pure-mathematics queue](PURE_MATH_NEXT.md).
