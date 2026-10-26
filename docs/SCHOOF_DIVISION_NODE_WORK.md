# Division-polynomial base and local recurrence arithmetic

**94 exact endpoints in eight modules** close **A6d.1c.2a**, the raw-base,
eager-setup and local recurrence-arithmetic component. Every module
compiled without diagnostics with Lean 4.35.0-rc3 at **2,048 MiB**. The
combined audit passes **5,417 exact endpoints** across **2,146 local
modules**, with **2,153 main source pins** current and standard axioms only.

The [proof receipt](benchmarks/schoof-division-node-work-proofs.json) records
the combined audit. The [native receipt](benchmarks/schoof-division-node-work-checks.json)
records original and instrumented Python/C# executions against manual
arithmetic references.

**A6d.1c.2b is subsequently closed** by
[85 weighted memo/public-entry endpoints](SCHOOF_WEIGHTED_DIVISION_WORK.md).
The parent A6d.1 preparation gate is closed. This component retains its
local 94-endpoint scope; full counter costs and field-bit parameter bounds
remain in [seven remaining executable substeps](SCHOOF_COUNTER_COST_GAPS.md).

| Module | Endpoints | Result |
| --- | ---: | --- |
| [SchoofDivisionBaseExpressions](../lean/SchoofDivisionBaseExpressions.lean) | 14 | All signed raw base prefixes, mixed-height integer products/sums/differences, explicit two-product cube equality and complete raw-expression arithmetic budgets. |
| [SchoofDivisionPrimitiveWork](../lean/SchoofDivisionPrimitiveWork.lean) | 12 | Full signed normalization with trim/allocation charges, normalized fast-product equality, canonical outputs, width bounds and complete normalized multiplication/negation-then-addition work. |
| [SchoofDivisionBaseWork](../lean/SchoofDivisionBaseWork.lean) | 13 | Literal tagged/free base arrays and their costs, field-height bounds, exact cubic and prepared factor, seven-cell fourth-power bound and eager five-base preparation cost. |
| [SchoofDivisionTaggedWork](../lean/SchoofDivisionTaggedWork.lean) | 9 | Every conditional cubic product, actual ordinary-product operand lists, canonical tagged multiplication/cubing outputs, counts and C# repeated cubic-normalization work. |
| [SchoofDivisionOddWork](../lean/SchoofDivisionOddWork.lean) | 6 | All tagged odd temporary factors/operands, at most twelve ordinary products, checked returned values and complete local arithmetic budget including parity failure. |
| [SchoofDivisionFreeWork](../lean/SchoofDivisionFreeWork.lean) | 17 | Literal prepared-factor odd/even formulas, all seven/five ordinary product operands, cube/side/final bounds, canonical difference inputs and complete local arithmetic budgets. |
| [SchoofDivisionEvenWork](../lean/SchoofDivisionEvenWork.lean) | 7 | Tagged even side products, checked difference, conditional final middle product, all temporary operands/returned values, at most ten ordinary products and full numerator work. |
| [SchoofDivisionEvenFinishWork](../lean/SchoofDivisionEvenFinishWork.lean) | 16 | Computed inverse of one and two, quotient canonicality/length, exact guarded finish/source equality, complete division/scaling/inverse work, full even-node arithmetic composition and raw signed a/b reduction work. |

## Raw expressions before field reduction

If the normalized inputs a and b each have at most H absolute bits, every
raw base-expression input, temporary and result has at most **3H+7** bits.
This is derived for every prefix of the literal formulas:

```text
psi_3 = [-a*a, 12*b, 6*a, 0, 3]
core_4 = [-8*b*b-a^3, -4*a*b, -5*a*a, 20*b, 5*a, 0, 1].
```

The proof includes negative a, weighted intermediate products, a squared,
a cubed and the subtraction before any modulo operation. It does not
assume those raw values are field cells. The explicit manual cube route
`(a*a)*a` equals integer `a^3`; its two products are charged. The native
checker generates its reference raw base values by that manual route and
compares them to actual normalization inputs from both languages.

With the elementary charge
`charge(x,y)=(bit_length(abs(x))+bit_length(abs(y))+1)^2`, raw base 3 costs
at most `4*(6H+15)^2+15`; raw base 4 costs at most
`11*(6H+15)^2+30`. Administration here concerns these straight-line
arithmetic blocks. Index tests, child-index arithmetic and public-entry
control belong to the remaining composition gate.

Initial signed a/b inputs have their own height J. Their two reductions
cost at most `2*(J+H+1)^2+6`. The reduced values are proved field cells;
the local block hypotheses can therefore be derived from the original
signed inputs rather than accepted as an unexplained height certificate.

## The temporary-width bound

Let every child coefficient array have length at most W. The previous
[memo component](SCHOOF_MEMO_SCHEDULE_WORK.md) proves the needed output
bounds from classical division-polynomial degrees, including indices
divisible by the characteristic.

The new proofs follow every source product to derive

```text
U = 4W+12.
```

Every ordinary multiplication operand in either recurrence fits U and has
field-height H. In tagged cubing, a first product has width at most
`2W+4`, then the cube at most `3W+8`. The odd side factors fit
`4W+12`. Even side factors fit `3W+8`, their difference fits the same
width, and the final middle product fits `4W+12`. Each conditional
multiplication by the four-cell cubic is included.

Division-free cubes fit 3W, side factors 4W, and the selected-side product
by the prepared seven-cell factor fits 4W+7. The even output fits 4W.
Thus the earlier candidate `16W+64` is unnecessary for these blocks.

These are bounds on the actual intermediate arrays, not bounds inferred
from cancellation in the final polynomial. The existing signed Karatsuba
prefix/work theorems apply to each multiplication with these derived
operand bounds. Both source row policies retain their proven budgets.

For a whole entry one must still retain eager seed indices above a small
root: W must cover at least `max(root,4)^2+1`. Retained cache keys can
require a larger comparison-bit bound than the current root. Those
distinctions remain explicit in the composition exit.

## Exact arithmetic blocks and source differences

Write M(H,U) for the complete normalized multiplication budget, N(I,H,L)
for signed normalization, and D(H,U) for native negation followed by
padded addition and normalization. These primitives include their actual
arithmetic/trim charges. Tagged product work is bounded by

```text
T(H,U) = 2*M(H,U) + N(H,H,4) + 64.
```

The optional second multiplication and C# F-property normalization are
charged only on the corresponding actual branch in the cost function;
the displayed uniform budget covers either branch.

| Block | Proved local envelope |
| --- | --- |
| Tagged odd | 6*T(H,U) + D(H,U) + 128 |
| Tagged even numerator | 5*T(H,U) + D(H,U) + 128 |
| Division-free odd | 7*M(H,U) + D(H,U) + 128 |
| Division-free even | 5*M(H,U) + D(H,U) + 128 |
| Tagged even finish | N(H,H,4) + full manual cubic-division budget + manual inverse-of-two budget + M(H,U) + 128 |

The named constants are fixed administration units in the elementary
arithmetic model, not wall-clock timing or allocator guarantees.

The tagged finish first checks the y flag, performs the actual monic
cubic division, then checks the returned remainder before scaling.
A failed guard returns failure; no default zero polynomial is substituted.
The complete even-node cost composes the reached numerator and finish
work and charges no invented successful path.

Monicity does not silently make the scalar inverse free: the manual
inverse of one is proved to return one, and its Euclidean work remains in
the division budget. The inverse of two is likewise computed and proved
canonical with its field law. C# computes it in each successful even
finish; Python computes it at entry. C# also normalizes F at each actual
property read, including the divisor read. Python keeps its cubic value.

Division-free setup always constructs the cubic, both prepared-factor
products and all five base entries, including for requested roots 1 and
3. Its budget includes the raw base expressions and their normalization
and scaling. The prepared factor is passed into each recurrence; its two
preparation products are not recomputed at every odd node.

## Native evidence

Run:

```text
python scripts/check_schoof_division_node_work.py
```

The offline harness preserves the original source bodies and records
outer arithmetic calls, their full input/output arrays and the active
cache miss. Nested primitive implementation work is charged by the
previously checked manual convolution/division models. An independent
schoolbook route verifies each product; independent division and manual
inverse routes verify quotients, remainders and inverses.

The passing matrix includes **264 Python calls and 264 C# calls**,
**12 retained C# sessions**, **2,736 local cache-miss checks**, signed inputs
up to **133 bits**, field moduli up to **127 bits**, and roots up to 31.

| Captured primitive | Python | C# |
| --- | ---: | ---: |
| Normalize | 888 | 948 |
| Normalized polynomial multiplication | 10,104 | 6,048 |
| Polynomial negation | 1,368 | 864 |
| Polynomial addition | 1,368 | 864 |
| Exact cubic division | 276 | 72 |
| Explicit inverse of two | 132 | 72 |
| Constructor signed input reductions | implicit entry operations | 24 |

The lower retained C# counts do not remove discarded work: Python starts
a fresh tagged cache per public call, while C# retains it across roots.
Eager free-route setup is checked on every call. Extra F normalizations
and per-even inverses are observed, not assumed away.

## Subsequent closure of A6d.1c.2b

All three exits below are now discharged by
[85 weighted memo/public-entry endpoints](SCHOOF_WEIGHTED_DIVISION_WORK.md).
They retain this component's exact 94-endpoint local scope.

### Historical exit specification

1. Extend the successful manual memo evaluator with its actual arithmetic
   report. Prove erasure to the existing value evaluator and exact cache
   schedule; sum the newly proved local costs over actual misses. Derive
   every child input bound from the cached-value theorem.
2. Charge index/base/parity tests, halving and signed child-index arithmetic,
   plus Python's membership-and-hit-retrieval behavior, from the source
   bit-size bounds. Preserve the public rejection order and unchanged
   rejected cache state.
3. Compose original signed input normalization, Python's one-time inverse,
   C# retained constructor/calls, eager free setup and final output
   normalization with the weighted memo arithmetic. Use the supplied
   actual selected-index list; do not assume a successful prepared state.

After this exit, continue with A6d.2 full counter/controller composition
and A6e actual auxiliary-prime search/degree bounds. This component adds
no protocol or cryptographic distribution obligation.
