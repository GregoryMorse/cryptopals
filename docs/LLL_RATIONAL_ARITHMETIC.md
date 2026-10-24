# Exact rational arithmetic and local LLL mathematics

This is the next part of M06 in [the mathematical queue](MATHEMATICAL_GAPS.md).
It concerns integer pairs, rational vectors and finite matrix computations.
It introduces no protocol, oracle or cryptographic distribution premise.

## Proof map

Six new source/audit pairs add 67 exact theorem endpoints. All six bodies
compile with Lean 4.35.0-rc3 and `-M 2048`. The combined gate passes
**232 exact endpoints**, Lake freshness across **247 local dependency
modules**, and all **254 pinned input hashes**. Only `propext`, `Quot.sound`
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

The normalization/nearest-integer subgate is audited and complete. The local
Gram–Schmidt algebra and finite dot/projection subgates are also proved.
They do not yet establish the entire LLL controller. Continue in this order:

1. Maintain the outer Gram–Schmidt invariant: all previously built rows
   have the required lengths, are pairwise orthogonal, reconstruct the
   original row prefix and have positive norms for full-row-rank input.
   The general source-layout and published input full-rank premises are now
   proved structurally; their transport to every constructed residual
   still requires this invariant.
2. Transport that invariant through the descending size-reduction loop
   and adjacent swap, including every coefficient actually read. C#'s
   unused default rational cells have denominator zero; the invariant
   must cover used cells rather than assert all allocated cells are valid.
3. Connect the `delta = 99/100` controller, index transitions and its global
   integer Gram-determinant potential to termination/reducedness. Compose
   the branch decisions with the existing row receipt. The local potential
   ratio theorem alone is not the global termination argument.

The existing array proofs establish dimensions and lattice preservation;
the fixed row replay/extractor is kernel-certified. A general theorem that
LLL exposes a particular hidden vector still needs a justified exposure
premise; neither reducedness nor lattice membership implies that claim.
