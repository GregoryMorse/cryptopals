# Canonical Newton cache and arithmetic work

**A6c.3a closes 84 exact endpoints in seven modules** for the native
Newton cache engine and the fast reducer's actual quotient/guard/remainder
correctness. All new modules and axiom audits use **2,048 MiB**.
The complete current-source audit passes **5,896 exact endpoints** over
**2,281 local modules**, with all **2,288 main source pins** matching
and standard axioms only. Its polynomial-work family now has 1564 endpoints after A6d.2c.3c.1–2.
A6c.3b subsequently closes the complete fast-reducer, verification-helper
and threshold-dispatch cost composition in another 42 endpoints. The
126-endpoint **A6c.3 gate is now closed**; see
[the final composition map](SCHOOF_FAST_REDUCTION_WORK.md). The original
84-endpoint component below retains its engine/correctness scope.

The [proof receipt](benchmarks/schoof-newton-cache-work-proofs.json)
records exact endpoint names, dependencies and current source pins. The
[native receipt](benchmarks/schoof-newton-cache-work-checks.json) records
the independent cache traces. This component is deterministic polynomial
arithmetic, with no probability or cryptographic-distribution premise.

## Literal native arrays and precision

Python's [`_inverse_reversed_modulus`](../Python/Set8/schoof.py) keeps raw
signed integer convolutions until it reduces the correction and retained
inverse prefix. C#'s `InverseReversedModulus` in
[Schoof.cs](../CSharp/Set8/Schoof.cs) normalizes and trims each product,
then pads the inverse back to its fixed width. The proofs model both
policies explicitly and prove their correction and inverse arrays are
identical, including all retained high zero cells.

Equality of normalized polynomials alone would lose that width. A new
fixed-width uniqueness theorem uses canonical cells, equal list lengths
and equal field polynomials to recover literal array equality. The
denotation helpers use the same prime-field context as their consumers;
the wrapper proofs abstract intermediate arrays rather than evaluate
recursive integer convolutions during elaboration.

For positive current cache length `c` and requested precision `t`, the
actual loop uses

```text
while c < t:
    next = min(2*c, t)
    perform one Newton step of exactly next cells
    c = next.
```

The generated report proves the exact width trace, final length
`max(initialLength,t)`, and at most `bitlength(t)` steps for one request.
It records every reached array, proves its canonical coefficients and
retains the reciprocal certificate

```text
x^cacheLength divides 1 - reversedModulus * cache.
```

Every returned prefix has exactly the requested length and its own
reciprocal certificate. A request of zero returns an empty prefix and
preserves the positive cache. Shorter requests and repeated requests do
not discard stored precision. A fresh instance's `[1]` seed is proved
correct for the reverse of any monic modulus.

For an arbitrary sequence of requests, the final cache length is the
folded maximum of its initial length and all requests. The total number
of Newton updates is at most the final length minus the initial length.
This includes tiny consecutive increases. It is **not** a logarithmic
bound for the whole session: clamping to each request can force an update
on every one-cell increase.

## Work and intermediate operands

Let `p < 2^b`, and let `N` bound the cache and requested widths. The
existing [Karatsuba proof](SCHOOF_KARATSUBA_WORK.md) gives the raw product
coefficient bound

```text
B = 5*bitlength(N) + 2b + 4.
```

Every raw product cell has at most `B` absolute bits. The unreduced
correction `constant - productCell`, where `constant` is 2 or 0, has at
most `B+2` bits. In particular, Python's raw product is not assumed to be
below the field modulus. All stored correction and inverse cells are
canonical after the source's modulo boundary.

Costs use the same conservative combined-bit arithmetic primitive as
[A6a](SCHOOF_COEFFICIENT_WORK.md) through [A6c.2](SCHOOF_EUCLID_WORK.md).
Native leaf policies, correction subtraction/modulo, prefix
normalization, padding/copying and loop administration are included.
Let `M(b,N)` be the proved complete multiplication budget from A6c.2 and
define

```text
C = (B+3)^2 + (B+b+3)^2 + 6
T = (B+b+1)^2 + 2
S(b,N) = 2*M(b,N) + N*(C+T+3) + 6.
```

Each actual Newton step costs at most `S(b,N)`. For `u` generated steps,
the whole guarded growth loop costs at most `u*(S(b,N)+3)+1`. A request
also charges reversal of the modulus, copying the returned prefix and
cache assignment. A cache hit costs exactly `length(a)+t+4` in this
projection, where `a` is the reversed modulus; the source reverses it
even on a hit.

For `Q` requests bounded by `N`, the complete session costs at most

```text
(N-initialCacheLength)*(S(b,N)+3) + Q*(length(a)+N+4).
```

The theorem includes all cache hits, misses, stored states and replies.
It does not model native allocation, garbage collection, compiler output
or wall time. One-time modulus construction and the whole curve-counter
lifecycle remain part of the later composition gates.

## Fast-reduction correctness and subsequent cost composition

The new source-shaped fast reducer serves its reciprocal from this
generated cache. It handles both hosts' input normalization policies and
short-input returns. For a long input, fixed-width reflection and the
actual retained quotient prove the exact remainder, and imply that the
high-cell cancellation guard accepts. There is no successful-guard
premise. The output is canonical and the updated cache retains its full
reciprocal certificate. The mathematical result includes constant monic
moduli; normal degree-96 dispatch selects the fast path only above its
actual threshold.

The **A6c.3b exit gate**, now completed in the linked 42-endpoint component, was:

1. Bound every raw quotient/product subtraction and verification operand.
2. Compose preparation, cached request, quotient, high guard, low output,
   normalization and copying costs for both native policies.
3. Prove the literal `VerifyReverseInverse` helper's checks and complete
   work, including its cache request and verification product.
4. Compose the actual degree-96 fast/schoolbook dispatch and its retained
   cache behavior into one complete per-call cost theorem.

These costs are closed by A6c.3b, rather than by the correctness proofs above.

| Module | Endpoints |
| --- | ---: |
| [SchoofNewtonPrecisionWork](../lean/SchoofNewtonPrecisionWork.lean) | 12 |
| [SchoofFixedCanonicalArrays](../lean/SchoofFixedCanonicalArrays.lean) | 12 |
| [SchoofNewtonCanonicalStep](../lean/SchoofNewtonCanonicalStep.lean) | 13 |
| [SchoofNewtonStepWork](../lean/SchoofNewtonStepWork.lean) | 9 |
| [SchoofNewtonCacheExecution](../lean/SchoofNewtonCacheExecution.lean) | 13 |
| [SchoofNewtonCacheLifecycle](../lean/SchoofNewtonCacheLifecycle.lean) | 11 |
| [SchoofNewtonFastExecution](../lean/SchoofNewtonFastExecution.lean) | 14 |

## Native checks

The [checker](../scripts/check_schoof_newton_cache_work.py) passes
**90 fresh caches**, **2,480 requests**, **1,330 Newton updates** and
**1,150 cache hits**. It includes characteristic two, fields through 127
bits, monic degrees 0–128, zero high cells, zero requests, shorter
requests, repeated hits and one-cell increases; requests reach width 257.
Each case starts from a fresh `[1]` cache.

Unchanged production methods, source-instrumented copies and independent
array models agree on every width, first product, correction, retained
inverse, reply and cache state. C# uses exact production method slices,
including its scalar modulo routine, in an isolated offline .NET
project. Every reply satisfies the reciprocal congruence, and each step,
request and session obeys the proved arithmetic budget. This finite
receipt covers the cache methods; the universal fast-reducer correctness
claims come from Lean. Complete fast-wrapper costs and their native
instrumentation are covered by A6c.3b.

```text
python scripts/check_schoof_newton_cache_work.py
python scripts/check_mathematical_proofs.py --refresh
```
