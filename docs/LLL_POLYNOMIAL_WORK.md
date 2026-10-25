# Complete LLL and fresh-checker bit work

Current status (2026-10-24): **M06's stated mathematical scope is closed**.
The complete published execution and the finite-domain readout theorem
pass the [bounded certificate gate](LLL_BOUNDED_CERTIFICATE.md). The combined
audit passes 1,499 exact endpoints over 718 local modules at 2 GiB.
The detailed remaining-work lists below retain the earlier checkpoint's
ordering; those M06 mathematical steps are now discharged. Mixed parent
challenge and cryptographic sampling claims remain separate.

This continues [the expression-work checkpoint](LLL_EXPRESSION_WORK.md).
Eleven source/audit pairs add **63** endpoints. Every mathematical body
compiles on Lean 4.35.0-rc3 with `-M 2048` and zero diagnostics. The expanded
gate passes **1,499 exact endpoints**, Lake freshness across **718 local
dependency modules**, and all **725 pinned input hashes**. Only
`propext`, `Quot.sound` and `Classical.choice` occur. Focused targets
and its relevant dependency-family query use 2 GiB; retained dependency caps are unchanged.
Source checkpoints: `169fce4` and `f64aafd`. See the
[completed receipt](benchmarks/mathematics-first-proofs.json).

The endpoint is the complete default, untraced manual reducer and fresh
checker on nonempty independent rectangular integer input. Its counted work is bounded by
an explicit polynomial of degree eleven in

```
s = rows + columns + inputHeight + 1.
```

The input bound is `abs(entry) <= 2^inputHeight`. No successful trace,
precomputed orthogonal table, temporary-size bound or polynomial-cost
premise is supplied. The following [quality checkpoint](LLL_QUALITY.md)
closes quantitative basis quality; exact published execution and the
justified exposure domain remain separate.

| Module | Endpoints | Result |
|---|---:|---|
| `LllInitializationFoldWork62` | 5 | The literal complete `push` fold has a work bound. Prefix stability identifies every projected row and its new squared-norm dot with actual source data. |
| `LllConstructionCharges62` | 9 | Integer coercions, absolute-value constructors, norm guards, integer row arithmetic and data/index movement charges have proved bounds. |
| `LllInitializationCharges62` | 5 | Complete initialization cost adds zero coefficient cells, repeated input coercions, dot starts, every norm guard and indexed-data/loop administration. |
| `LllUniformWorkUnits62` | 8 | One derived polynomial unit dominates scalar calls, constructors, rounding and integer row work. |
| `LllDescendingWork62` | 4 | The actual descending cost recurrence covers rounding, zero skips, integer rows, every lower coefficient, pivot updates and coercions. Every reached frontier discharges its premises. |
| `LllOuterWork62` | 4 | Actual outer branches and well-founded completion compose their cost with the proved iteration bound. |
| `LllFinalBasisHeight62` | 4 | The computed final basis has input-derived height `rows+columns+2*inputHeight+2`. Its fresh initialized used fields are bounded. |
| `LllFreshCheckerWork62` | 9 | Fresh recomputation, absolute values, half constants, size and Lovasz scans, both host square forms, and final acceptance with cost. |
| `LllPolynomialWork62` | 9 | All phases compose; original and fresh capacities are quadratic in `s`, iterations cubic, and the complete cost is bounded by a polynomial with nonnegative coefficients. |
| `LllExpandedWorkPolynomial62` | 3 | `ring` verifies the full degree-eleven expansion. A second theorem bounds it by the sum of its coefficients times `s^11`, for `s>=1`. |
| `ConcreteLll62PolynomialWork` | 3 | The published basis instantiates complete program work, returned reducedness and fresh acceptance. |

## Exact mathematical cost model

The scalar model remains the established elementary integer bit model.
A multiplication/division/comparison of integer operands `x,y` is charged
`(bitLength(abs(x))+bitLength(abs(y))+1)^2`; linear terms charge sign and
copy operations. The source's handwritten Euclidean recurrence and exact
normalization divisions have quantitative bounds. Language runtime
implementations of primitive arbitrary-precision arithmetic are outside
the proof scope, as requested.

Efficient library-reference routes retain their separate runtime parity
evidence. This cost theorem follows the handwritten-normalization routes.

New costs use actual computed values at each source recurrence node:

- `integerConstructor(v)` charges normalization of `(v,1)`.
- `absoluteConstructor(q)` charges normalization of `(abs(q.num),q.den)`.
- `guardWork(q)` charges the zero constant, comparison and control.
- `integerRowWork(x,y,k)` charges `k*y`, subtraction from `x`, and control.
- `moveWork` adds numerator/denominator and row/column-index bit lengths.
  Eight such data/index moves fit the proved `bookkeepingUnit`.

An administrative slot uses the conservative capacity

```
Q(m,n,h) = bookkeepingUnit(m,n,20*h+7)
         = 32*(m+n+1)*(20*h+8).
```

Here `h` is the proved base-field height. All derived scalar expression
and raw operand heights fit `20*h+7`. Slots account for indexed access,
assignment, loop/branch control and array/list administration. Their
source-shaped allowances are explicit:

| Phase | Administrative slots |
|---|---|
| Initial matrix/setup | `m*m + m*n + 2*m + 1` |
| Push of row `r` | `(r+1)*(8*n+8)` |
| One previous-row reduction | One slot for rounding/zero check; a nonzero step adds `n+previous+2` slots. |
| One outer iteration | `2*m+n+8`, charged conservatively across either branch. |
| Fresh finite scans | `2*m*m+8*m+3` |

These are an algorithmic model and conservative administrative allowances,
not literal host AST or allocator/GC verification. Primitive arithmetic
charges and constructor/guard costs are added separately; no assumption
merely asserting the desired polynomial appears in the final theorem.
The source is inspected at the algorithm/expression level. Arbitrary
user-supplied tracing callbacks and external I/O are outside the default
untraced program whose work is bounded.

## Complete initialization and descending loops

The initialization recurrence uses the actual Gram–Schmidt `push` and
updated state. Prefix stability identifies its stored orthogonal prefix
and each new projected row with the actual complete table. It charges the
whole projection loop and final squared-norm dot for every input row.

The additional initialization charge covers Python's zero coefficient
table, each projected-input constructor, repeated original-input coercions
for numerator dots, zero dot starts and old/new norm guards. C# performs
some of these more cheaply; the common bound safely includes them.

The descending cost follows `reduceNearest` and its actual updated state.
A proved zero reduction is the identity, matching the hosts' skipped
branch. A nonzero step charges every integer row coordinate, every used
lower coefficient and the pivot, including the integer multiplier's
coercions. Its frontier bounds come from input height and reachability.
Unused coefficient cells remain unconstrained.

The counted outer completion uses the same decreasing measure, branch
condition and next state as `finish`. Its cost is bounded by its computed
iteration count times a uniform iteration budget. The existing potential
theorem then gives a polynomial iteration bound; an observed trace length
is not substituted for that theorem.

## Fresh recomputation and a single polynomial

The final row-norm theorem yields the coordinate height

```
finalHeight(m,n,h) = m+n+2*h+2 <= 2*s.
```

Fresh checking runs initialization again on that computed basis, using
proved preservation of independence and the new height theorem. The
finite size scan charges absolute-value and half-value constructors and
comparisons. The Lovasz scan charges its four scalar calls. Python's raw
`num**2,den**2` pair is proved equal to the raw self-multiplication pair
used by C#, so the two square expressions share the arithmetic bound.
Full finite scan costs also bound early rejection.

Lean proves:

```
sourceBits(m,n,h) <= 32*s^2,
sourceBits(m,n,finalHeight(m,n,h)) <= 512*s^2,
iterationCountBudget(m,n,h) <= 1024*s^3.
```

All budget functions are proved monotone. Replacing dimensions by `s` and
both field capacities by `512*s^2` produces `polynomialBound(s)`, containing
only addition, multiplication and natural powers with fixed exponents.
The handwritten polynomial expander supplies proposed coefficients;
Lean's `ring` checks their complete identity. The coefficient sum is

```
C = 847515827363384485,
programCost <= polynomialBound(s) <= C*s^11.
```

This conservative complexity certificate is not a runtime prediction or
a tight asymptotic claim. It establishes polynomial bit work for the
specified mathematical program and elementary cost model.

For the actual published `22` by `22` input with height `133`, Lean checks
`s=178`, final input height `312`, fresh base-field bound `30530` and the
earlier iteration ceiling `30008221`. Its complete counted program cost
is at most `C*178^11`. Returned reducedness and actual fresh-checker
acceptance accompany that bound, without a supplied successful trace.

## Gap disposition

**M06.1c.3 and its mathematical scalar/temporary/work subgates are closed
for the default untraced algorithm and stated elementary bit model.**
This completes M06.1's norm, magnitude, representation and bit-work
obligations. It does not close M06 or parent rows 25–26.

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

Original order (now completed for the stated M06 mathematics):

1. M06.3b: exact published rounding/Lovasz branches, including zero skips
   and forward transitions, composed with the existing row receipt.
2. The separately justified extraction/exposure success domain. The
   direction-gap theorem is conditional; actual data must discharge it or
   use another justified domain. The stronger all-vector gap cannot apply
   in the published dimension, as the quality audit now proves.

The full repository release audit and delegated security/protocol work
remain separate. This checkpoint concerns only mathematics and Lean.
