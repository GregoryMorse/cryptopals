# Exact rational arithmetic and local LLL mathematics

Current status (2026-10-24): **M06's stated mathematical scope is closed**.
The complete published execution and the finite-domain readout theorem
pass the [bounded certificate gate](LLL_BOUNDED_CERTIFICATE.md). The combined
audit passes 1,440 exact endpoints over 695 local modules at 2 GiB.
The detailed remaining-work lists below retain the earlier checkpoint's
ordering; those M06 mathematical steps are now discharged. Mixed parent
challenge and cryptographic sampling claims remain separate.

This is the next part of M06 in [the mathematical queue](MATHEMATICAL_GAPS.md).
It concerns integer pairs, rational vectors and finite matrix computations.
It introduces no protocol, oracle or cryptographic distribution premise.

## Proof map

Six new source/audit pairs add 67 exact theorem endpoints. All six bodies
compile with Lean 4.35.0-rc3 and `-M 2048`. The combined gate passes
**1,440 exact endpoints**, Lake freshness across **695 local dependency
modules**, and all **702 pinned input hashes**. Only `propext`, `Quot.sound`
and `Classical.choice` occur. See the
[completed proof receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Mathematical scope |
|---|---:|---|
| `LllRationalNormalization62` | 22 | The handwritten Euclidean loop determines the common factor. Sign normalization makes the denominator positive; exact division cancels that factor and preserves value. The result is coprime, unique and idempotent. Normalized addition, subtraction, multiplication, negation and nonzero division have their rational values; zero denominators/divisors reject. Canonical pair equality equals rational equality. Truncating and Euclidean division agree for the exact cancellations, including negative numerators. |
| `LllNearestInteger62` | 9 | The source quotient/remainder rule has scaled residual at most half a denominator. Its rational error is at most `1/2`, and it minimizes distance over all integers. Zero, negation and exact ties are covered; ties go away from zero. The nonnegative magnitude calculation agrees with truncating quotient/remainder semantics. |
| `LllGramSchmidtUpdates62` | 18 | Rational squared norms are nonnegative and positive exactly for nonzero vectors. Projection is orthogonal and preserves previous orthogonality. Size reduction updates coefficients and leaves the corresponding orthogonal residual unchanged. Adjacent swaps have the exact source norms, mutual orthogonality and both later-row coefficient formulas. Their norm product is preserved, and the failed Lovasz test supplies the local potential ratio decrease. |
| `LllProjectionLoop62` | 7 | The recursive dot sum and forward accumulator agree with the finite vector dot product. The literal finite projection loop equals subtraction of the projection sum and composes across prefixes. Previous orthogonality implies that using the original row's coefficient agrees with using its projected state. |
| `LllBasisFullRank62` | 5 | For any dimension, nonzero modulus/scale and arbitrary two final row prefixes, the source-shaped basis is lower triangular, has nonzero diagonal/determinant and has linearly independent rational rows. |
| `ConcreteLll62FullRank` | 6 | The actual published host matrix is identified with that general layout and inherits triangularity, its diagonal formula, nonzero determinant and full row rank. No numerical determinant expansion or rank oracle is supplied. |

The swap theorems state their hypotheses explicitly: the two old
orthogonal vectors are orthogonal and their relevant squared norms are
nonzero/positive. The source-shaped combined norm is proved positive
from these conditions. No division by a zero norm is silently justified.

## Host routes and runtime evidence

C# now selects its normalization policy once for the whole reduction:
`Lattice.Reduce(..., manual: true)` and `Lattice.IsReduced(..., manual: true)`
use handwritten Euclid. The default keeps `BigInteger.GreatestCommonDivisor`.
A generic rational type and one generic reduction implementation share
all arithmetic, rounding, Gram–Schmidt and branch logic between the routes.
Python's existing handwritten `Rational` and efficient `Fraction` routes
are preserved.

Run `python scripts/check_lll_mathematics.py --published-matrix`. The
source/assembly-pinned checker passes:

- 1,584 rational cases in each host's manual and reference routes, including
  signed denominators, exact positive/negative halves, arithmetic,
  comparisons, zero divisors and values beyond 512 bits.
- 29 complete matrix reductions with identical returned matrices and
  identical row instructions in all four routes. One is the existing
  22-dimensional matrix: all 15,417 instructions and its final matrix
  match the pinned receipt. The other 28 reductions exercise 127 more
  instructions, including rectangular full-row-rank matrices.
- Rejection of empty, zero-column, jagged and rank-deficient inputs in
  both routes of each language, and preservation of caller-owned matrices.

The [runtime receipt](benchmarks/lll-mathematics-host-routes.json) records
15,544 trace instructions per route, source hashes and the tested C#
assembly hash. Ten focused Python tests pass; C# builds with no warnings
or errors. The existing integer-root/group-search regression also passes
against the rebuilt assembly. These are executable checks, separate from
the universal Lean theorems.

## Remaining global obligations

The normalization/nearest-integer, local-update and structural-rank
subgates are audited. The next 61 endpoints now also prove the complete
finite Gram–Schmidt initialization: positive residuals, exact used
coefficient/norm tables, every row's reconstruction, prefix spans and
completion of every zero-norm guard. The actual published matrix
instantiates these theorems. See
[the initialization proof map](LLL_GRAM_SCHMIDT.md).

Another 93 endpoints now transport the initialized invariant through the
complete descending reductions, adjacent swaps, finite replay and actual
outer iteration. The processed prefix is preserved across both branches,
including the boundary retreat. Every used coefficient is covered; unused
default host cells remain unconstrained. See
[the global invariant proof map](LLL_REDUCTION_INVARIANT.md).

The next 58 endpoints prove the global positive integer potential, total
reduction and reduced output, plus polynomial swap/outer-iteration counts
from input dimensions and coefficient height. See
[the total-reduction proof map](LLL_TERMINATION.md). The next 74 endpoints
prove uniform norms and polynomial binary exponents for every reached
descending frontier's integer coordinates, multipliers and raw coordinate
arithmetic; see [the magnitude map](LLL_MAGNITUDE_BOUNDS.md). A further 89
prove actual normalized rational representations, uniqueness and fresh
source-checker acceptance; see [the representation map](LLL_RATIONAL_REPRESENTATION.md).
The following 63-endpoint [polynomial-work checkpoint](LLL_POLYNOMIAL_WORK.md)
now closes M06.1c.3 for the default untraced algorithm in the stated
elementary model. Complete initialization, constructors/guards,
descending/outer loops, integer rows, administrative charges and
fresh checking compose into an explicit degree-eleven bit-work
polynomial.

The following [101-endpoint quality checkpoint](LLL_QUALITY.md) closes
M06.2: all-row and first-vector approximation, attained squared
successive minima over real radii, and product/Hermite bounds against
the original input Gram determinant. It also proves both signs under
a meaningful direction gap and audits the stronger all-vector gap
as impossible from dimension six. The following
[87-endpoint decision checkpoint](LLL_DECISION_TRACE.md) proves complete
checked traces, exact source/array replay and general receipt composition.
Its full published numerical certificate is now closed by the
[bounded construction](LLL_BOUNDED_CERTIFICATE.md). It also disproves
the meaningful first-vector direction gap for the fixed target; preserve
its certified row-one correspondence instead.

Original remaining work (now completed for the stated M06 mathematics):

1. Connect every published branch decision to the existing receipt and
   compose extraction. Fresh source-checker correspondence is proved. General
   hidden-vector exposure still needs its separate justified success domain.

The existing array proofs establish dimensions and lattice preservation;
the fixed row replay/extractor is kernel-certified. A general theorem that
LLL exposes a particular hidden vector still needs a justified exposure
premise; neither reducedness nor lattice membership implies that claim.
