# Cached polynomial powers: signed inputs, state and complete work

**A6d.1a closes 56 exact endpoints in four modules** for native modular
multiplication and cache-threaded polynomial powers. All four modules
compile without diagnostics at **2,048 MiB**. The combined audit passes
**5,488 exact endpoints** across **2,170 local modules**, with all
**2,177 main source pins** current and standard axioms only. The source powers include
their final unused square; signed bases need no initial normalization.

The [proof receipt](benchmarks/schoof-cached-power-work-proofs.json) records
exact theorem names, source pins and the combined standard-axiom audit.
The [native receipt](benchmarks/schoof-cached-power-work-checks.json)
records independent source traces and complete cost projections.

**The parent A6d.1 preparation gate is closed.** A subsequent
[96-endpoint component](SCHOOF_REFERENCE_PAIR_POWER_WORK.md) closes the
reference/pair power routes, modular sums and the lazy cubic cache. The
[47-endpoint Frobenius-call component](SCHOOF_FROBENIUS_WORK.md) now closes
actual call/projection composition. The [58-endpoint construction component](SCHOOF_CONSTRUCTION_WORK.md)
closes one-time initialization and complete signed entry. Division-polynomial
memoization is now closed by [85 weighted evaluator/public-entry endpoints](SCHOOF_WEIGHTED_DIVISION_WORK.md). A6d.2 whole-counter composition
and A6e selected-prime/degree bounds remain later gates. This component
adds deterministic arithmetic theorems and no distribution assumption.

## Why the initial base matters

Python's `_PolynomialQuotient.mul` feeds a raw signed Karatsuba convolution
into its reducer. C#'s `PMul` normalizes the convolution before reducing it.
Both are modeled literally. Neither cached polynomial-power method first
reduces its initial base. Consequently, the proof does not assume that
base coefficients are field cells or that its degree is below the modulus.

Choose a height `H` and width `L` such that:

```text
p < 2^H
1 <= L
modulusDegree <= L
initialBaseLength <= L
every initial base coefficient has at most H absolute bits
retained cache length <= 2*L.
```

The stored monic modulus and reciprocal cache have canonical field cells.
`H` can be the maximum of the field bit size and initial coefficient bit
sizes. Every later product result is canonical and has at most the modulus
degree in cells, and the retained cache stays within `2*L`. These bounds
are derived through every actual state update.

The generalized signed-product proof bounds every raw product coefficient
by

```text
B(H,L) = 5*bitlength(L) + 2*H + 4.
```

Its complete multiplication budget is the previously proved `M(H,L)`;
canonical-input assumptions are replaced by explicit absolute bit bounds.
Both native product policies have length at most `2*L`. That lets the
complete degree-96 reducer budget apply to arbitrary signed operands.
A separate monotonicity theorem lifts its input-count budget to `2*L`.

## Actual cache-threaded multiplication

One generated step performs the native product and the actual dispatched
reduction, returning its value, new positive cache and arithmetic charge.
The proofs derive:

- Exact polynomial remainder semantics for arbitrary signed operands.
- The literal normalized output array and its degree/height bounds.
- Canonical, positive and bounded retained cache state.
- Preservation of the reciprocal polynomial certificate.
- Equality with the independent manual normalized-product/reducer route,
  including when Python and C# retain different cache precision.

Let `D(H,A,n,d,N)` be the complete dispatched reducer budget from A6c.3b.
The complete per-multiplication budget is

```text
U(H,d,L) = M(H,L) + D(H,B(H,L),2*L,d,2*L) + 2.
```

It includes raw/normalized product work, all reducer stages and call
administration. No cache contents are supplied as an answer oracle; a fresh
`[1]` cache has its derived certificate, and each call preserves it.

## Binary schedule, exact counts and exponent work

The generated loop has the source's exact order:

```text
result = [1]
while exponent != 0:
    if exponent is odd:
        result = multiply(result,base)
    base = multiply(base,base)
    exponent >>= 1.
```

Each multiplication threads the cache returned by the preceding one.
The returned report retains the final base as well as result/cache,
rounds, multiplication count and complete arithmetic work.
For initial exponent `e`, it proves

```text
rounds = bitlength(e)
multiplications = bitlength(e) + ones(e) <= 2*bitlength(e).
```

`ones` is the proved terminating binary recurrence that adds one for each
odd exponent. The halving identity for bit length is proved from the
binary representation. The last base square is included even though the
caller only returns the accumulator.

Exponent tests, bit extraction and shifting are not assumed constant-time
on arbitrarily large integers. The conservative combined-bit primitive is
`charge(x,y)=(bitlength(abs(x))+bitlength(abs(y))+1)^2`. One loop iteration
also charges

```text
charge(e,0) + charge(e,2) + charge(e,1) + bitlength(e) + 6.
```

For exponent bit bound `E`, define

```text
V(E) = (E+1)^2 + (E+3)^2 + (E+2)^2 + E + 6.
```

The state-dependent loop cost includes exactly the conditional accumulator
multiplication, every square and these exponent operations. The complete
validated power cost is at most

```text
E*(2*U(H,d,L)+V(E)) + (E+1)^2 + 3.
```

The final term includes argument validation and the terminal loop test.
The theorem also bounds both returned arrays and the retained cache. This
is a conservative arithmetic-work projection, not compiler, allocator,
garbage-collector or wall-time verification.

## Correctness and the zero-exponent edge

Erasing the proved cache state gives exactly the existing manual
source-binary-power loop. A quotient-ring theorem then proves the returned
class is the initial base class raised to `e`, for every monic modulus.
Applying the monic-remainder map gives equality of polynomial remainders.
The actual array is normalized, and it is the exact canonical polynomial
remainder whenever either the modulus degree or the exponent is positive.

The remaining case is stated exactly: `e=0` returns literal `[1]` with the
cache unchanged, including modulo the constant polynomial `1`. That array
represents the correct quotient-ring class but is not the literal zero
remainder modulo `1`. No false all-degree remainder-array claim is made.
Negative signed exponents are rejected by both cached polynomial APIs;
the accepted-domain and rejection predicates are proved separately.

| Module | Endpoints |
| --- | ---: |
| [SchoofSignedProductWork](../lean/SchoofSignedProductWork.lean) | 7 |
| [SchoofBinaryPowerWork](../lean/SchoofBinaryPowerWork.lean) | 12 |
| [SchoofModularProductWork](../lean/SchoofModularProductWork.lean) | 14 |
| [SchoofCachedPowerWork](../lean/SchoofCachedPowerWork.lean) | 23 |

## Native evidence and the remaining preparation components

The [checker](../scripts/check_schoof_cached_power_work.py) passes **330
power calls across 36 fresh rings**: **258 accepted powers**, **72 negative
rejections** and **36 zero exponents**. Per host, the accepted calls execute
**1,056 binary rounds** and **1,500 multiplications**, including **222 final
unused squares**. The cases include characteristic two, 127-bit fields,
254-bit signed operands, widths through 100, degrees 0/1/7/95/96/97, dense
and sparse moduli, high zeros, empty/unreduced bases and reused caches.
Accepted exponents reach 32 bits; rejected signed inputs reach 66 absolute
bits. Every output is also checked by an independent manual schoolbook
power/reduction route.

Unchanged source methods, exact instrumented copies and independent
state/cost models agree on every recorded exponent, product input/output,
accumulator/base update, generated Newton state and final cache. Every
complete multiplication and power cost obeys its universal Lean budget.

The parent A6d.1 exit is now divided precisely:

1. **A6d.1a closed:** signed cached multiplication and polynomial powers,
   exact semantics, counts, cache invariants and complete per-call work.
2. **A6d.1b.1 closed:** standalone reference powers over general nonmonic
   divisors, computed manual inverses and complete costs (28 endpoints).
3. **A6d.1b.2 closed:** modular sums, exact lazy cubic state/potential,
   source-order pair multiplication and powers, canonical arrays, exact
   counts, complete work and both ordinate signs (68 endpoints). See
   [the full proof/source map](SCHOOF_REFERENCE_PAIR_POWER_WORK.md).
4. **A6d.1b.3a closed:** 47 endpoints for the actual Frobenius call,
   projections, native reads, complete costs and actual image semantics.
   **A6d.1b.3b closed:** 58 endpoints derive modulus/eager-value
   initialization and complete signed entry guards/costs; see
   [the complete construction map](SCHOOF_CONSTRUCTION_WORK.md).
5. **A6d.1c.1 and A6d.1c.2 closed:** 85 endpoints prove literal tagged/free
   memo schedules, cached-output degree/height bounds, manual lookup-reference
   work and retained selected-index sessions. A6d.1c.2a closes another 94
   endpoints for raw bases, eager setup, all recurrence temporaries and complete
   local arithmetic including checked cubic division and computed inverses.
   A6d.1c.2b closes another 85 endpoints composing weighted memo arithmetic,
   public entry/control, retained/fresh setup and final normalization. See
   [the complete weighted cost map](SCHOOF_WEIGHTED_DIVISION_WORK.md). See [the memo proof map](SCHOOF_MEMO_SCHEDULE_WORK.md)
   and [the local arithmetic map](SCHOOF_DIVISION_NODE_WORK.md).

The separate signed-domain inconsistency is fixed: both Python and C#
standalone reference and pair-power APIs now reject negative exponents
before arithmetic. The source checkers test those guards, zero exponents
and accepted powers; they do not claim full preparation closure.

A6d.2 then composes complete curve/split/retry/controller/CRT lifecycles;
A6e bounds auxiliary-prime search and selected degrees in field bit size.
See [the ordered mathematics map](SCHOOF_COEFFICIENT_WORK.md).
