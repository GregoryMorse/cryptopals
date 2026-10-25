# LLL norms and every intermediate integer row

Current status (2026-10-24): **M06's stated mathematical scope is closed**.
The complete published execution and the finite-domain readout theorem
pass the [bounded certificate gate](LLL_BOUNDED_CERTIFICATE.md). The combined
audit passes 1,499 exact endpoints over 718 local modules at 2 GiB.
The detailed remaining-work lists below retain the earlier checkpoint's
ordering; those M06 mathematical steps are now discharged. Mixed parent
challenge and cryptographic sampling claims remain separate.

This continues [total LLL reduction and work bounds](LLL_TERMINATION.md).
Nine source/audit pairs add 74 endpoints. Every mathematical body compiles
on Lean 4.35.0-rc3 with `-M 2048` and zero diagnostics. The expanded
combined gate passes **1,499 exact endpoints**, Lake freshness across
**718 local dependency modules**, and all **725 pinned input hashes**.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Focused targets
and its relevant dependency-family query use the 2 GiB cap; retained dependency settings
are unchanged. See the [completed receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Scope |
|---|---:|---|
| `LllNormIdentities62` | 11 | Exact squared norm of an orthogonal combination and integer basis row, individual-component lower bounds, coordinate and coefficient estimates, and the unit-triangular weights of a size-reduced row. |
| `LllNormBounds62` | 9 | Initialization's orthogonal norm is at most its input row norm. Every failed source swap preserves a common upper bound. Integer prefix Gram determinants supply a uniform reciprocal lower bound throughout execution. |
| `LllRowBounds62` | 9 | A complete descending reduction bounds the active integer row; swaps permute rows. All reached outer states retain a common integer-row norm bound, which bounds all used coefficients. |
| `LllWeightGrowth62` | 4 | Exact rounding-error bounds, preservation of earlier reduced rows, and at most a factor of two growth of the active triangular weights in one selected nearest-integer step. |
| `LllPartialReduction62` | 7 | A structurally finite source-shaped partial descent, equality of its full run to the existing descending loop, state/geometry/other-row preservation and explicit growth of active weights and selected multipliers. |
| `LllIntermediateBounds62` | 6 | Uniform bounds on every integer coordinate, every used coefficient and any selected nearest multiplier at every descending frontier. Orthogonal norms retain their upper and reciprocal lower bounds. |
| `LllMagnitudeBits62` | 10 | Explicit polynomial binary exponents for row coordinates, integer multipliers, raw integer products/subtractions and rational coefficient values. Rational numerator/denominator heights are not inferred from value bounds. |
| `LllExecutionBounds62` | 10 | Actual source reachability preserves all invariants. Input height alone establishes the bounds at every reached outer state and internal frontier, including the exact coordinate-update arithmetic. The total reducer reaches the terminal index and its output retains the bounds. |
| `ConcreteLll62MagnitudeBounds` | 8 | The actual published 22-dimensional input instantiates the all-execution/frontier theorems, with kernel-checked exponent arithmetic. No particular successful numerical trajectory is supplied. |

## Uniform norm and row bounds

`norm` means a rational squared Euclidean norm throughout these modules.
For an integer input with `n` columns and entry magnitudes at most `2^h`,
define

```
C = n * 2^(2*h) + 1,
M = C^m * (m*C) + 1.
```

The global invariant gives each integer row's exact orthogonal expansion.
Its diagonal component shows that the corresponding orthogonal norm does
not exceed the row norm. Initialization therefore has every orthogonal
norm at most `C`.

Size reduction leaves orthogonal norms unchanged. On a failed Lovasz
swap, the new left norm is below the old left norm. The new right norm is
also at most the old left norm, by its exact product/combined-norm formula.
Thus every reached outer state has orthogonal norms at most `C`.

Every prefix Gram determinant is a positive integer, hence at least one.
Bounding the other factors by `C` gives, for every stored orthogonal norm,

```
1 / C^m <= norms[i] <= C.
```

A size-reduced row has every meaningful triangular weight at most one in
magnitude, including its implicit diagonal. Its squared norm is at most
`m*C`. A complete descending reduction establishes this for its active row;
other rows are unchanged and swaps permute them. Consequently all outer
states have every integer-row squared norm at most `m*C`. The reciprocal
orthogonal-norm bound then gives every used coefficient magnitude at most
`M`. No unproved conditioning or coefficient-bound premise is supplied.

## Bounds inside the descending loop

`takeReductions` performs the first requested steps from the source's
remaining previous-row count, in descending order. Its full-count run is
proved equal to `reducePrefix`. This identifies actual internal frontiers,
including step zero and the completed row.

The source processed-prefix invariant says every earlier row is already
size reduced. Rounding has error at most one half. In one selected update
the active row's triangular weights grow by at most a factor of two; earlier
rows keep their coefficients. After `t` steps, the active weights are at
most `2^t*M`. This bounds all intermediate row norms, coordinates, used
coefficients and selected integer multipliers. The theorem covers any
`t <= rowIndex`, at every actually reached source outer state.

`Reached` is built from the literal outer iteration, including the Lovasz
test and index transitions. Its invariant is established from the proved
input initialization. Its premise is not an externally supplied successful
output or an admissible-but-arbitrarily-selected row-operation list.

## Explicit binary exponents

The following sufficient exponents depend only on dimensions and input
height:

```
a = n + 2*h + 1,
c = a*m + m + a + 1,
r = m + a + 2*(m+c) + 1,
k = m + c + 1.
```

At every reached descending frontier:

- Integer coordinate magnitudes are at most `2^r`.
- Selected integer multiplier magnitudes are at most `2^k`.
- The literal integer `entry - multiple*previousEntry` has magnitude at
  most `2^(r+k+1)`; the multiplication itself has the corresponding product
  bound.
- Used rational coefficient **values** have magnitude at most `2^(m+c)`.
- Orthogonal norms are between `1/2^(a*m)` and `2^a`.

These are magnitude-exponent bounds. An integer at the upper endpoint can
require exponent-plus-one magnitude bits, as well as a sign representation.
All these exponents are polynomial in `m`, `n` and `h`.

For the actual published basis, `m=n=22` and `h=133`. The checked exponents
are `a=289`, `c=6670`, `r=13696`, `k=6693`, `m+c=6692` and `a*m=6358`.
Raw integer coordinate subtraction is bounded by `2^20390`. These are
conservative universal bounds, not measurements of the published trace.

## Remaining mathematical scope

M06.1a and M06.1b in [the ordered proof blocks](LLL_TERMINATION.md) are
closed for these mathematical endpoints. At this earlier checkpoint the pending M06 tasks were:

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

1. **Exact published execution (M06.3b).** Used decomposition uniqueness
   and the fresh guarded source checker are now proved. Certify all
   rounding/Lovasz choices against the existing row receipt, including
   zero skips and forward moves. The total computed reducer is not yet
   proved equal to that receipt's final matrix.

The existing Python/C# runtime receipts remain separate executable evidence;
the mathematical implementations are unchanged in this pass. The complete
mathematical bit-work scope is recorded in the following
checkpoint; whole-challenge success remains separate.

### Rational representation targets and status

The next 89-endpoint checkpoint closes the first two targets below. Let
`D_k` denote the integer Gram determinant of the first `k` current rows,
with `D_0=1`, and let `w_k` be the zero-indexed orthogonal row. See
[the completed proof map](LLL_RATIONAL_REPRESENTATION.md).

| Order | Required endpoint |
|---|---|
| M06.1c.1 — closed | The integer Gram-adjugate residual is identified with the actual source projection and stored orthogonal row. Its `D_k` scaling has integer coordinates, including source initialization prefixes. |
| M06.1c.2 — closed | Exact norm ratios and integer-scaled used coefficients prove denominator divisibility. Positive Gram determinants and existing value bounds give actual normalized numerator/denominator binary bounds at all reached frontiers. |
| M06.1c.3 — closed in the stated model | Complete constructor/scalar/integer/loop and administrative charges, including fresh checking, give an explicit degree-eleven whole-program bound. See [the precise scope](LLL_POLYNOMIAL_WORK.md). |

The new mathematical fresh-checker/decomposition bridge M06.3a is also
closed. M06.2's quantitative quality is now closed as well; exact published
branches and the justified actual exposure domain remain. The bounded certificate now closes those mathematical gates.
