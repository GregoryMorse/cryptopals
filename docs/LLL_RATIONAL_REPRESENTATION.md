# LLL rational representations and fresh checking

This continues [the norm and integer-magnitude checkpoint](LLL_MAGNITUDE_BOUNDS.md).
Ten source/audit pairs add 89 endpoints. Every mathematical body compiles
on Lean 4.35.0-rc3 with `-M 2048` and zero diagnostics. The expanded
combined gate passes **778 exact endpoints**, Lake freshness across
**369 local dependency modules**, and all **376 pinned input hashes**.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Focused targets
and the combined query use the 2 GiB cap; retained dependency settings
are unchanged. See the [completed receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Result |
|---|---:|---|
| `LllPrefixSpan62` | 8 | Integer and orthogonal row prefixes have the same rational span. Orthogonality extends to the prefix span and characterizes a projection residual uniquely. |
| `LllOrthogonalResidual62` | 8 | The unique residual is identified with the source finite projection loop and each stored orthogonal row, including empty prefixes. |
| `LllAdjugateProjection62` | 10 | An integer Gram-adjugate numerator supplies the residual and its common denominator. Its identity is proved against the source projection, not supplied as computed data. |
| `LllDecompositionUnique62` | 8 | For a fixed integer basis, all globally valid decompositions have identical orthogonal witnesses, norms and used coefficients. Fresh recomputation preserves the reduction inequalities and completes its guard on nonempty input. |
| `LllGramFractions62` | 7 | Exact consecutive prefix-determinant norm ratios and integer-scaled norm, coordinate and used-coefficient identities. |
| `RationalCommonDenominator` | 9 | Integer common denominators bound actual normalized `Rat.den` and `Rat.num`; finite same-denominator sums and basic algebra preserve common-denominator witnesses. |
| `LllRationalDenominators62` | 16 | Denominator divisibility and polynomial binary representation bounds for stored norms, used coefficients, orthogonal coordinates and projection residuals. Projection cannot increase squared norm. |
| `LllExecutionRationals62` | 8 | Input height alone gives normalized representation bounds at every reached descending frontier and every source initialization projection prefix. The prefix is identified with the actual source table's `take`. |
| `LllFreshChecker62` | 8 | The actual guarded Gram–Schmidt data feed finite size and Lovasz scans. On independent nonempty input at `delta=99/100`, this checker agrees with the proved reduction predicate and accepts the total reducer's output. Empty dimensions reject. |
| `ConcreteLll62RationalBounds` | 7 | The actual published matrix instantiates the rational bounds and fresh-checker success without a supplied successful output or branch trajectory. |

## Why these are representation bounds

Let `D_k` be the integer Gram determinant of the first `k` current rows,
with `D_0=1`. Validity proves every such determinant is a positive integer.
For zero-indexed row `k`, the new theorems establish

```
D_k * orthogonal[k] has integer coordinates,
norms[k] = D_(k+1) / D_k,
mu[i,k] * D_(k+1) is an integer, for k<i.
```

Consequently the actual reduced denominators satisfy

```
den(orthogonal[k][j]) divides D_k,
den(norms[k]) divides D_k,
den(mu[i,k]) divides D_(k+1).
```

This is stronger than a bound on the rational values. It controls the
normalized denominators even when cancellation occurs in the computation.
The generic rational lemma then bounds the numerator using the value
bound and this independently established denominator bound.

## Adjugate projection and uniqueness

For an integer prefix matrix `B` and integer vector `v`, form its Gram
matrix `G`, dot vector `g=B*v`, integer weights `adj(G)*g`, and integer
numerator

```
N = det(G)*v - transpose(B)*(adj(G)*g).
```

The identity `G*adj(G)=det(G)*I` proves `N` is orthogonal to every prefix
row. Dividing by nonzero `det(G)` gives a residual whose difference from
`v` lies in the prefix span. Projection uniqueness identifies that residual
with the source finite Gram–Schmidt projection. No adjugate is used as a
replacement runtime algorithm; it is an integer witness in the proof.

The same characterization identifies every stored orthogonal row. It also
proves uniqueness for any two valid states sharing the integer basis.
Only used coefficient cells are compared. The proof does not assert that
unused C# default rational cells are normalized or equal to Lean defaults.

## Polynomial exponents throughout execution

Retain the preceding checkpoint's input-height quantities

```
a = n + 2*h + 1,
c = a*m + m + a + 1.
```

At every reached descending frontier, all normalized denominators below
are at most `2^(a*m)`. Numerator magnitudes are at most:

| Quantity | Numerator magnitude |
|---|---|
| Used `mu` | `2^(m+c+a*m)` |
| Stored squared norm | `2^(a+a*m)` |
| Orthogonal coordinate | `2^(a+1+a*m)` |

An initialization residual after projecting against `k` previous rows has
denominator at most `2^(a*k)` and numerator magnitude at most
`2^(a+1+a*k)`. This is proved for the actual source projection loop using
the actual orthogonal table prefix. Its squared norm is at most the
original input row's squared norm.

For the published `22` by `22` matrix with `h=133`, all relevant normalized
denominators are at most `2^6358`. The numerator bounds are `2^13050` for
used coefficients, `2^6647` for norms, and `2^6648` for orthogonal or
initialization-residual coordinates. As before, these are magnitude
exponents; endpoint magnitudes can require exponent-plus-one bits.

## Fresh source checker

`sourceCheck` rejects empty dimensions, calls the proved guarded source
Gram–Schmidt construction, and scans only the used coefficients and norm
indices. Its two finite scans are proved equivalent to the size and Lovasz
conditions. Both hosts use these ranges and the default `99/100` delta;
Python's optional alternative delta is outside this particular endpoint.

The checked data are the actual Gram–Schmidt result. `fromTables` is proved
equal to the existing initialization adapter for that result. The
uniqueness theorem equates its used tables to the final globally valid
reduction state. Thus the total computed reducer passes a genuinely fresh
check, rather than a predicate on supplied successful-result data.

This is an algorithmic mathematical bridge on typed rectangular bases,
with nonempty independent input for success. It does not claim literal
Python/C# AST or exception-runtime verification.

## Remaining mathematical scope

M06.1c.1–2 and the mathematical fresh-checker/decomposition bridge M06.3a
are closed for the endpoints above. M06 and parent rows 25–26 remain open:

1. **Temporary arithmetic and cost, M06.1c.3.** The next 91 endpoints
   prove raw scalar height bounds, nonincreasing normalization, actual gcd
   iterations, explicit scalar bit-model work and normalized dot prefixes,
   including actual initialization. See [the scalar map](LLL_SCALAR_ARITHMETIC.md).
   Another 80 prove raw dot operands, actual initialization projection-loop
   work and reached size/swap/Lovasz expression/call-graph bounds; see
   [the expression map](LLL_EXPRESSION_WORK.md). Full source loop counts,
   coercion/integer row/bookkeeping charges and fresh-recomputation cost
   composition remain before a whole-reducer/checker bit-work theorem.
2. **Quantitative basis quality, M06.2.** Prove the applicable approximation
   theorem from the size and Lovasz inequalities, keeping a specified
   hidden-vector exposure claim separate.
3. **Exact published branches, M06.3b.** Identify every reached rounding
   and Lovasz decision with the fixed row receipt, including zero skips and
   forward moves, then compose its replay/extractor. Total reduced output
   and fresh-checker acceptance do not identify the exact final matrix
   with that receipt.

The justified extraction-success domain remains separate. Existing
Python/C# runtime receipts continue to supply their distinct executable
evidence; no mathematical implementation changed in those languages here.

### Next temporary-arithmetic proof blocks

| Block | Concrete endpoint |
|---|---|
| M06.1c.3a — closed | Raw rational cross-products/sums, division, comparison and rounding have proved heights. Sign handling and gcd cancellation cannot increase them. Both manual subtraction routes agree, including Python's extra normalized negation. |
| M06.1c.3b — expression endpoints proved | Raw dot operands, actual initialization projection-loop work and reached size/swap/Lovasz expression/call-graph bounds are proved. See [the expression map](LLL_EXPRESSION_WORK.md). Fresh recomputation still needs composition on the final basis's proved height. |
| M06.1c.3c — partial | Euclidean/scalar costs, dot/projection loops and complete swap scalar-work sums are proved. Next: full initialization/reduction counts, coercions/integer rows/bookkeeping and whole-reducer/checker bit-work composition. |

These mathematical cost results need not verify the implementation of a
language runtime's primitive arbitrary-precision integer library, in
accordance with the project's algorithmic rather than literal-AST scope.
They must state the model and bound the actual manual arithmetic algorithm.
