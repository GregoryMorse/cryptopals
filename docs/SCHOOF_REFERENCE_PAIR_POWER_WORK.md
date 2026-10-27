# Reference and quadratic-pair powers: exact mathematics and complete work

A6d.1b.1 and A6d.1b.2 close **96 endpoints in eight modules**, all directly
compiled without diagnostics at **2,048 MiB**. The combined audit passes
**5,630 exact endpoints** across **2,205 local modules**, with all
**2,212 main source pins** current and standard axioms only. These are deterministic
arithmetic results. The subsequent [Frobenius-call component](SCHOOF_FROBENIUS_WORK.md)
closes actual call/projection composition in 47 endpoints. The parent
preparation gate stays open for division-polynomial memoization;
[58 further construction endpoints](SCHOOF_CONSTRUCTION_WORK.md) close
initialization and signed entry.

The [proof receipt](benchmarks/schoof-reference-pair-power-work-proofs.json)
records exact names, direct compilations and the combined standard-axiom
audit. The native [reference-power receipt](benchmarks/schoof-reference-power-work-checks.json)
and [pair-power receipt](benchmarks/schoof-pair-power-work-checks.json)
record independent complete array/state/cost checks.

| Module | Endpoints | Result |
| --- | ---: | --- |
| [SchoofReferenceProductWork](../lean/SchoofReferenceProductWork.lean) | 15 | Normalized products, general nonmonic/constant divisors, computed manual scalar inverse on every division, canonical output and complete product/division work. |
| [SchoofReferencePowerWork](../lean/SchoofReferencePowerWork.lean) | 13 | Exact source binary loop, calls, quotient-ring power, canonical remainder with the literal zero-exponent exception, and complete reference-power work. |
| [SchoofModularSumWork](../lean/SchoofModularSumWork.lean) | 18 | Raw Python and normalized C# sums, arbitrary signed operand heights, actual dispatch/cache, exact canonical arrays and complete preparation/reduction work. |
| [SchoofCubicCacheWork](../lean/SchoofCubicCacheWork.lean) | 17 | Retained reciprocal state plus an optional lazy cubic, actual miss reduction, exact hit/value semantics, bounded state and a once-only cost potential. |
| [SchoofBinaryPotentialWork](../lean/SchoofBinaryPotentialWork.lean) | 2 | Generic binary-loop telescoping, actual multiplication-count bound and uniform exponent-bit bound, retaining unspent final potential. |
| [SchoofPairProductWork](../lean/SchoofPairProductWork.lean) | 7 | Exact five-product/two-sum source order, cubic read between products two and three, bounded/correct state and complete potential budget. |
| [SchoofPairPowerWork](../lean/SchoofPairPowerWork.lean) | 15 | Literal identity at zero, exact rounds/calls, signed component bounds, canonical results, positive-exponent degree bounds, both host policies and complete pair-power work. |
| [SchoofPairPowerMeaning](../lean/SchoofPairPowerMeaning.lean) | 9 | Reduction evaluation at every quotient-modulus root, exact pair multiplication/power meaning and either valid cubic-root sign. |

## Standalone reference powers

The Python `division_polynomials.power_mod` and C#
`PolynomialField.PowerMod` normalize each product before manual polynomial
division. The divisor need not be monic. Its leading coefficient is
canonical and nonzero over the prime field. Every product computes its
own scalar inverse by the manual Euclidean algorithm; the theorem derives
that computed value and includes its full work. A successful inverse is
never supplied as an answer oracle.

For signed coefficient height `H`, width `L`, divisor degree `d`, complete
normalized multiplication budget `M`, and manual division budget `Q`, one
reference multiplication is bounded by

```text
Uref(H,d,L) = M(H,L) + Q(H,H,2*L,d) + 2.
```

The exact power schedule includes its final unused square. For exponent
bit bound `E` and the exponent-operation budget `V` in the
[cached-power map](SCHOOF_CACHED_POWER_WORK.md), the complete reference API
work is at most

```text
E*(2*Uref(H,d,L) + V(E)) + (E+1)^2 + 3.
```

The quotient-ring power theorem covers every nonzero divisor, including
constants. The exact canonical remainder-array theorem needs either a
positive exponent or positive degree. The remaining case is literal:
exponent zero returns `[1]`, also modulo a nonzero constant polynomial.
That array represents the right quotient class but is not its zero
canonical remainder. Both hosts now reject negative exponents before any
arithmetic. The efficient library/reference alternatives remain intact.

## Pair multiplication and the lazy cubic

Represent `c(x)+t(x)*y` by `(c,t)`, subject to the quotient modulus and
`y*y=f(x)`. Both hosts execute these operations in this exact order:

```text
ll       = M(left.constant, right.constant)
yy       = M(left.timesY, right.timesY)
f        = loadCubic()
scaled   = M(yy, f)
constant = A(ll, scaled)
cross1   = M(left.constant, right.timesY)
cross2   = M(left.timesY, right.constant)
linear   = A(cross1, cross2)
```

Here `M` and `A` are the actual cached modular product and sum. Python
starts with its eagerly reduced cubic; C# loads it lazily at the shown
position. The slot is `Option (List Int)`: `some []` is a cached zero,
not a miss. Even zero products still execute the source's cubic read.

Let `U` and `A` be the proved modular-product and modular-sum budgets,
and let `D` be the complete degree-96 reduction-dispatch budget. Define

```text
C(H,d,L) = D(H,H,L,d,2*L) + L + 3
P(state) = C(H,d,L) if the cubic slot is empty, otherwise 0
Upair(H,d,L) = 5*U(H,d,L) + 2*A(H,d,L) + 12.
```

Every actual pair multiplication satisfies

```text
cost + P(nextState) <= Upair + P(initialState).
```

All intermediate arrays and reciprocal-cache states have derived height,
width, canonicality and correctness bounds. The generic load theorem
allows an arbitrary bounded cubic array, so its actual reduction can also
update the reciprocal cache. This is a stronger local interface than the
fixed four-cell curve cubic; it does not assert that the actual fixed
cubic extends that cache.

## Pair powers and both ordinate signs

The binary loop threads that full state. For exponent `e`, it proves

```text
rounds = bitlength(e)
calls  = bitlength(e) + ones(e) <= 2*bitlength(e).
```

The complete validated API bound retains unspent potential:

```text
cost + P(finalState)
  <= E*(2*Upair + V(E)) + (E+1)^2 + 3 + P(initialState).
```

The first-fill allowance therefore appears once for the entire power.
At exponent zero the source returns `([1],[])`, preserves the entire
state, and does not read or fill the cubic. Every positive power leaves
the cubic slot ready, including a cached empty polynomial, and each
returned component is at most the modulus degree long. The returned
accumulator is canonical even when the supplied signed base is not.
Both native APIs reject negative exponents before multiplication.

Erasing certified state gives the same manual pair-power arrays for both
host policies, even if their retained cache precisions differ. For any
field homomorphism, any root `x` of the quotient modulus, and either valid
choice of `y` satisfying `y*y=f(x)`, evaluation of the computed pair is
exactly evaluation of the initial pair raised to `e`. The negated-sign
theorem is explicit. No successful source trace or externally supplied
power result is assumed.

## Native evidence and exact remaining gates

The [reference checker](../scripts/check_schoof_reference_power_work.py)
passes **550 power calls across 60 canonical moduli**, including **24
nonmonic moduli**: 430 accepted calls, 120 negative rejections and 60 zero
exponents. Each host executes 1,760 rounds and 2,500 products/manual scalar
inverses, including 370 final unused squares. All accepted outputs agree
with independent manual schoolbook power/division and the cached route.

The [pair checker](../scripts/check_schoof_pair_power_work.py) passes
**165 calls across 18 fresh rings**: 129 accepted calls, 36 negative
rejections and 18 zero exponents. Each host executes **528 rounds, 750 pair
multiplications, 3,750 polynomial products and 1,500 polynomial sums**,
including 111 final unused squares. The exact traces include 750 cubic
reads, C#'s 18 first fills, subsequent hits, and cached empty cubics.
Original and instrumented source bodies agree with independent
array/state/cost models and manual schoolbook pair powers. Fixtures cover
characteristic two, 127-bit fields, signed/unreduced components, empty
arrays, high zeros, degrees 0/1/7/95/96/97, reused caches and 32-bit accepted
exponents. These checks supplement the universal Lean theorems.

The preparation components and remaining mathematical exits are:

1. **A6d.1b.3a closed:** 47 endpoints compose the actual Frobenius call,
   four powers, product, projections, native reads, complete costs and
   both returned image semantics. See [the exact map](SCHOOF_FROBENIUS_WORK.md).
   **A6d.1b.3b closed:** 58 further endpoints derive one-time
   modulus/eager-value initialization and complete signed entry
   rejection/costs, discharging the prepared-state entry contract. See
   [the complete construction map](SCHOOF_CONSTRUCTION_WORK.md).
2. **A6d.1c closed:** both division-polynomial recurrences, operand heights,
   polynomial degrees, manual divisions/inverses, and every memo
   lookup/insert/hit/first evaluation over the selected indices. See
   [the complete weighted cost map](SCHOOF_WEIGHTED_DIVISION_WORK.md).
3. **A6d.2:** complete curve-counter, split/retry, CRT and controller/fallback
   lifecycles, composing their proved operation counts and arithmetic costs.
4. **A6e:** the actual auxiliary-prime search and selected-degree bounds in
   field bit size; state any SEA heuristic separately.

The current cost model bounds conservative arithmetic work. It does not
model compilation, native allocation, garbage collection or wall time.
No protocol, recovery or cryptographic distribution result is claimed.
The parent queue remains 58 rows, with 28 closed, 4 superseded and 26 open;
these component theorems add no parent row.
