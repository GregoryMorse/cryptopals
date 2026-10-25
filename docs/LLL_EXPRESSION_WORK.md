# LLL expression trees and projection-loop work

Current status (2026-10-24): **M06's stated mathematical scope is closed**.
The complete published execution and the finite-domain readout theorem
pass the [bounded certificate gate](LLL_BOUNDED_CERTIFICATE.md). The combined
audit passes 1,499 exact endpoints over 718 local modules at 2 GiB.
The detailed remaining-work lists below retain the earlier checkpoint's
ordering; those M06 mathematical steps are now discharged. Mixed parent
challenge and cryptographic sampling claims remain separate.

This continues [the scalar arithmetic checkpoint](LLL_SCALAR_ARITHMETIC.md).
Nine source/audit pairs add **80** endpoints. All nine mathematical bodies
compile on Lean 4.35.0-rc3 with `-M 2048` and zero diagnostics. The expanded
gate passes **1,499 exact endpoints**, Lake freshness across **718 local
dependency modules**, and all **725 pinned input hashes**. Only
`propext`, `Quot.sound` and `Classical.choice` occur. Focused targets
and its relevant dependency-family query use 2 GiB; retained dependency caps are unchanged.
Source checkpoint: `3131523`. See the
[completed receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Result |
|---|---:|---|
| `LllCanonicalArithmetic62` | 16 | Manual normalized operations compute canonical rational fields. Every scalar-node height composes through the actual output, including both subtraction routes. |
| `LllDotWork62` | 9 | Literal raw product/add operands, gcd steps, per-step work, concatenation and a total finite dot-recurrence work bound. Exactly two scalar operations occur per coordinate. |
| `LllInitializationOperandBounds62` | 8 | Input height supplies actual input/orthogonal coordinates, cached norms and every projection prefix. Actual initialization dots and squared-norm dots have total recurrence work bounds. |
| `LllProjectionWork62` | 7 | Raw coefficient division and residual expression heights, both manual residual costs, and complete finite projection-loop work. |
| `LllInitializationProjectionWork62` | 5 | Actual source table membership and cached norms supply every operand premise. The actual initialization projection prefix has a work bound from dimensions/height alone and agrees with the paired coefficient loop. |
| `LllReductionExpressionBounds62` | 8 | Derived heights for swap core/later nodes, size reductions and Lovasz comparison, plus generic raw-operand and scalar-work bounds. |
| `LllExpressionCallWork62` | 10 | Literal scalar call graphs, exact graph sizes, raw operands and modeled work for swap core/later updates, size-reduction cells and Lovasz. Both subtraction routes are covered. |
| `LllReachedExpressionBounds62` | 10 | Reached-frontier used fields and selected integer multipliers instantiate the expression bounds. A complete swap scalar-work sum includes its zero-norm guard and all later-row updates. |
| `ConcreteLll62ExpressionWork` | 7 | The published input instantiates full dot/projection recurrence work and reached swap, size-cell and Lovasz expression work. |

## Dot and initialization projection

Let `h` bound both canonical integer fields of every input coordinate and
every reached normalized dot accumulator. Each dot step has:

| Quantity | Height/work bound |
|---|---|
| Raw coordinate product | height `2*h` |
| Raw accumulator addition after product normalization | height `3*h+1` |
| Gcd remainder steps for that product / sum | `4*h+3` / `6*h+5` |
| Step work `D(h)` | `2*operationBudget(3*h+1)+1` |
| Complete `n`-coordinate dot recurrence | `n*D(h)+1` |

The work recurrence follows the actual left-to-right accumulator and its
updated value. Its proof uses all reached coordinate prefixes and does
not replace them with a bound on the final sum. Actual initialization
discharges those prefix premises using the previously proved positive
common denominators and input-height representation bounds.

At each projection step, the numerator is one dot against the original
input row. The divisor is a previously computed cached squared norm;
validity proves it equals the mathematical norm and is positive. The
coefficient has height `2*h`; its coordinate product has height `3*h`;
the residual subtraction's raw and normalized heights are at most
`4*h+1`. Both manual subtraction paths obey the same residual budget.

With the prior `scalarBudget`, define

```
R(a,b,c) = 2*scalarBudget(c+a+b+1)+1,
P(n,h) = n*D(h)+1 + operationBudget(2*h) + n*R(2*h,h,h)+1.
```

Every actual initialization projection against a prefix of `k` source
orthogonal rows has modeled arithmetic work at most `k*P(n,h)+1`, with
`h=sourceBits(m,n,inputHeight)`. Every current residual prefix is derived
from that input; it is not an extra temporary-size premise. The source's
paired residual/coefficient loop agrees with this projection loop.

## Reached size, swap and Lovasz expressions

Only used coefficient cells and stored norms need a base-field height
bound. Reached-frontier theorems supply it from input dimensions/height.
The selected nearest-integer multiplier, converted to its canonical
integer-valued rational, also has that bound.

| Normalized expression | Height |
|---|---:|
| Size-reduction product / updated lower coefficient | `2*h` / `3*h+1` |
| Size-reduction pivot subtraction | `2*h+1` |
| Swap `mu*mu` / weighted old norm | `2*h` / `3*h` |
| Swap combined norm | `4*h+1` |
| Swap new coefficient / new right norm | `6*h+1` |
| Later-row difference / scaled difference / updated left coefficient | `3*h+1` / `9*h+2` / `10*h+3` |
| Lovasz threshold / comparison cross-products | `4*h+1` / magnitude exponent `5*h+1` |

All swap expression nodes have height at most `w=10*h+3`. Thus every
raw binary operation on nodes in the literal call graph has height at
most `2*w+1` and modeled work at most `scalarBudget(2*w+1)`. The core graph
has seven scalar calls; each later-row graph has four. The source's
combined-norm zero guard costs one additional comparison. The complete
swap scalar-work sum is consequently at most

```
(8+4*m)*scalarBudget(2*(10*h+3)+1).
```

This is proved on every reached descending frontier. It does not read
unused default coefficient cells. A source size-reduction lower-cell
update has two graph calls; Lovasz has four. Python's extra normalized
negation is charged inside the subtraction cost rather than omitted.

For the published matrix, `h=13704`. The raw dot-product height is `27408`,
raw dot-sum height is `41113`, swap node height is `137043`, and its raw
operand/budget exponent is `274087`. Swap work is at most
`96*scalarBudget(274087)`. Lower size-cell work is at most
`2*scalarBudget(82227)`; Lovasz work is at most
`4*scalarBudget(109635)`. These are conservative mathematical budgets,
not runtime predictions or bounds fitted to a successful trace.

## What closes and what remains

M06.1c.3b.1 and M06.1c.3b.2 are closed for the raw dot and actual
initialization-projection endpoints above. The scalar-node and call-graph
parts of M06.1c.3b.3 are proved for reached size/swap/Lovasz expressions.

The following 63-endpoint [polynomial-work checkpoint](LLL_POLYNOMIAL_WORK.md)
now closes this composition: actual initialization pushes, constructors
and guards, descending size/pivot/rounding/skip costs, integer rows,
outer branches and fresh recomputation/scans are bounded. The final basis
has a proved linear coordinate height. A kernel-checked degree-eleven
polynomial bounds the complete counted reducer plus checker under the
stated elementary model, including explicit administrative charges.

The model remains the explicit elementary integer bit-cost model from
the preceding checkpoint. No arbitrary-precision runtime internals or
literal host AST are verified. Arbitrary user callbacks and physical
runtime/GC timings are outside that default untraced model.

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

Exact published branch/receipt composition and justified exposure scope
remain separate M06 obligations. The focused result does not close M06 or parent rows
25–26, and does not replace the full repository audit.
