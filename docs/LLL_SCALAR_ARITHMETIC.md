# LLL scalar arithmetic and Euclidean work

This continues [the representation and fresh-checker proofs](LLL_RATIONAL_REPRESENTATION.md).
Ten source/audit pairs add **91** endpoints. All ten mathematical source
modules compile on Lean 4.35.0-rc3 with `-M 2048` and zero diagnostics.
The expanded gate passes **698 exact endpoints**, Lake freshness across
**351 local dependency modules**, and all **358 pinned input hashes**.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Focused targets
and the combined query use the 2 GiB cap; retained dependency caps are
unchanged. Source checkpoint: `beef0bc`. See the
[completed receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Mathematical result |
|---|---:|---|
| `LllRawPairBounds62` | 13 | Binary heights for literal raw addition, subtraction, multiplication, division, negation, scaling and comparison cross-products. |
| `LllNormalizationBounds62` | 13 | Sign handling and exact gcd cancellation cannot increase magnitudes. Successful normalized operations retain positive denominators, coprimality and their rational values. Python's extra subtraction normalization agrees with direct subtraction. |
| `EuclideanWorkBound` | 10 | A counted recurrence computes the actual handwritten gcd loop. Two divisions halve the active operand, giving explicit iteration and bit-model work bounds. |
| `LllNormalizationWork62` | 7 | The actual normalizer's gcd, cancellation divisions and sign handling have a cubic elementary bit-model bound. |
| `LllRoundingBounds62` | 6 | Half-away-from-zero rounding bounds the quotient, remainder, doubled remainder and signed result, including both signs. |
| `LllScalarWork62` | 13 | Explicit literal-operation cost formulas for both manual subtraction routes, the other rational operations, comparisons and rounding. |
| `LllDotAccumulatorBounds62` | 7 | Every literal finite dot-accumulator prefix equals its mathematical partial sum, retains a common denominator and has bounded normalized representation. |
| `LllSourceArithmeticBounds62` | 10 | Input dimensions/height bound the actual reached LLL base fields and source constants; these give operand-dependent scalar work bounds. |
| `LllInitializationDotBounds62` | 6 | Actual source initialization integer/orthogonal and orthogonal/squared dot prefixes instantiate the representation bounds. |
| `ConcreteLll62ArithmeticWork` | 6 | The published 22-dimensional matrix instantiates field heights, primitive work, gcd iterations, rounding and initialization accumulator bounds. |

## Raw and normalized heights

`Height pair b` means both signed integer fields have absolute value at
most `2^b`. An endpoint can therefore require `b+1` binary digits.
If the input heights are `A` and `B`, the literal raw operations satisfy:

| Operation | Result height |
|---|---:|
| Addition or subtraction | `A+B+1` |
| Multiplication or division | `A+B` |
| Negation | `A` |
| Comparison cross-products | `A+B` |

The raw bounds do not assume a denominator is positive or nonzero.
Successful normalization does require the source's nonzero-denominator
guard. It first makes the denominator positive, then divides both fields
by their positive common divisor. The cancellation identities prove the
resulting magnitudes cannot increase. Zero numerators are included.
Python subtraction's preliminary normalized negation is covered separately;
canonical uniqueness proves agreement with direct normalized subtraction.

## Explicit elementary bit-cost model

For natural operands, one multiplication, division or comparison is charged
the conservative elementary bound

```
divisionCharge(x,y) = (bitLength(x)+bitLength(y)+1)^2.
```

This is a stated mathematical model, not a timing measurement or a proof
of Python/BigInteger primitive internals. Linear terms cover sign changes,
absolute values and loop bookkeeping. Literal source arithmetic expression
trees determine the scalar charge formulas; gcd work uses its actual
remainder recurrence, rather than an assumed polynomial-cost premise.

For `x,y < 2^b`, the counted Euclidean loop performs at most `2*b+1`
remainder steps and its modeled work is at most `(2*b+3)^3`. For inclusive
raw height `b`, the source normalizer has at most `2*b+3` gcd steps, and
its full modeled cost is at most `(2*b+7)^3`.

Set `operationBudget(b)=(2*b+9)^3` and
`scalarBudget(b)=4*operationBudget(b)`. Direct addition/subtraction,
multiplication/division and negation obey the corresponding operation
budgets at their raw result heights. Python's additional negation route
obeys `scalarBudget(A+B+1)`. Rounding obeys `scalarBudget(b+1)` and has
absolute result at most `2^(b+1)` for positive denominator. Comparisons
also have a sharper quadratic bound.

These are scalar-operation bounds. They do not yet count and compose
every operation in the complete reducer or its fresh checker.

## Every prefix of the actual dot loop

Suppose the left coordinates have a positive common integer denominator
`D`, the right coordinates have positive common denominator `E`, and their magnitudes are
bounded by `2^a` and `2^b`. Every prefix of the literal normalized dot
accumulator has common denominator `D*E`, including the empty prefix and
signed cancellation. If `D <= 2^d`, `E <= 2^e`, its normalized denominator
is at most `2^(d+e)` and numerator magnitude at most
`2^(n+a+b+d+e)`, where `n` bounds the number of coordinates.

The initialization theorems use actual `sourceData` orthogonal rows and
the actual `dotAccumulator` applied to their coordinate prefixes. No
successful trace or temporary-size premise is supplied. They cover the
input-row/orthogonal-row dot and the orthogonal-row squared-norm dot.

For the published `22` by `22` input with height `133`:

| Source quantity | Bound |
|---|---|
| Reached used coefficient, norm or orthogonal-coordinate pair height | `13704` |
| Scalar budget argument for two such operands | `27409` |
| Gcd iterations normalizing their raw sum | `54821` |
| Initialization input/orthogonal dot prefix denominator/numerator exponents | `6358` / `6803` |
| Initialization orthogonal squared-dot prefix denominator/numerator exponents | `12716` / `13318` |

The common `sourceBits` bound covers stored fields, integer row coordinates,
source constants and these normalized initialization accumulators. A nested
expression can require a larger intermediate height; the statement does
not silently reuse the base-field bound for every expression.

## Gap disposition and next endpoint

**M06.1c.3a is closed for the mathematical manual scalar endpoint:** raw
operand algebra, normalization, comparisons and rounding, covering both
manual routes. The gcd and scalar-cost portions of M06.1c.3c are also
proved. Normalized dot-prefix bounds close a portion of M06.1c.3b.

The remaining ordered obligations are:

1. Compose raw operand heights and scalar costs through every nested
   projection, size-reduction and adjacent-swap expression, including
   initialization and fresh-checker recomputation. Bound raw dot operands
   as well as the normalized accumulator results proved here.
2. Count those scalar expressions and combine their costs with the proved
   loop counts for a whole-reducer/checker polynomial bit-work theorem.
3. Prove quantitative basis quality, exact published branch/receipt
   composition and the separately justified short-vector/exposure scope.

The next cost-composition blocks have these concrete endpoints:

| Order | Endpoint required to close the block |
|---|---|
| M06.1c.3b.1 | At every coordinate prefix, bound the raw product, raw accumulator addition and normalization work in `dotAccumulator`, using the normalized prefix bounds already proved. |
| M06.1c.3b.2 | Bound coefficient division and each residual product/subtraction in `projectAndCoefficients` and `projectLoop`, then compose through every initialization projection prefix. |
| M06.1c.3b.3 | Bound every scalar temporary of a descending size reduction and adjacent swap, including denominator guards and the source's used coefficient regions. Reuse reached-frontier bounds rather than assume bounds on the temporaries. |
| M06.1c.3c.1 | Count dot/projection/size/swap scalar expressions over their actual finite index ranges. Include initialization and guarded fresh-checker recomputation and scans. |
| M06.1c.3c.2 | Combine those expression counts and proved operand heights with scalar costs and total-loop bounds into one input-dimension/height polynomial work theorem. State the modeled integer and array bookkeeping charges. |

Each block requires compiled source, exact axiom queries and a current
receipt. These are mathematical proof blocks within the existing gap;
they are not additional challenge requirements or estimates of elapsed time.

M06 and parent rows 25–26 remain open. These endpoints concern pure
arithmetic and lattice mathematics; they make no cryptographic distribution
or protocol success claim. The other mathematical tasks remain listed in
[MATHEMATICAL_GAPS.md](MATHEMATICAL_GAPS.md).
