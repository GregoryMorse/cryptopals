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
| `SEACoefficientRowsWork` | 15 | Original-input row costs, cached-value refinements and canonical ODE outputs. |
| `SEACoefficientOdeLoopWork` | 8 | Once-only ODE row loop, initial state heights, all failed prefixes and original-input work. |
| `SEACoefficientFieldCertificates` | 6 | Shared finite register certificates for every scalar recurrence output. |
| `SEACoefficientRowsMeaning` | 9 | Exact seed, direct, ODE, differential, logarithm and exponential field recurrences. |

These eleven sources retain their **129 public endpoints**. A further
**142 endpoints in 20 modules** close the complete coefficient-loop subgate:
see [the loop proof map](SEA_COEFFICIENT_LOOP_WORK.md). All 271 coefficient
endpoints pass the isolated query at **2048 MiB**. The combined audit passes
**8,255 exact endpoints**, preserving all prior names and axiom sets; 20
configuration tests and owned lint pass.

The scalar schedules cover seeds, the direct recurrence, both ODE outputs,
the logarithm recurrence and the weighted exponential recurrence. Raw curve
parameters may exceed the modulus and may be negative. Static register
heights are propagated from original inputs; an observed successful trace
or an observed intermediate height is never a cost premise.

## Ordered remaining exits

1. **Coefficient-loop composition: closed.** Both actual loops refine the
   Weierstrass recurrence, including initialized/future cells and the
   differential relation. Completion follows from the exact characteristic
   bound. Canonical integers discharge the actual comparison. Complete
   original-input costs include short-circuit rejection, buffer events and
   copy bounds. See [the loop proof map](SEA_COEFFICIENT_LOOP_WORK.md).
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

The field-certificate file disables asynchronous theorem elaboration to
keep the scalar certificates within 2 GiB. A canonical-output theorem
keeps scalar cost certificates out of the loop kernel conversion. Static row budgets are kept
opaque in the loop induction. The loop derives cell heights directly from
canonical output ranges, independently of the larger scalar cost proof.
These boundaries avoid expanding a price expression to prove a range or
iteration-count fact. They add no mathematical hypothesis.
No new native replay is claimed.
