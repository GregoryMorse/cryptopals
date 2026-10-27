# Complete quotient construction and signed Frobenius entry

**A6d.1b.3b closes 58 endpoints in four modules**, all directly compiled
without diagnostics at **2,048 MiB**. The combined audit passes **5,763
exact endpoints** across **2,233 local modules**, with **2,240 main
source pins** current and standard axioms only. Together with the preceding
47-endpoint call component, this closes the 105-endpoint actual
initialization/Frobenius/projection gate. **A6d.1b is closed**; memoized
division-polynomial work and the A6d.1 parent are also
[closed](SCHOOF_WEIGHTED_DIVISION_WORK.md).

The [proof receipt](benchmarks/schoof-construction-work-proofs.json) records
exact theorem names and the combined standard-axiom audit. The
[native receipt](benchmarks/schoof-constructed-frobenius-work-checks.json)
records fresh original and instrumented Python/C# construction paths,
independent state/cost models and all tested rejection branches.

| Module | Endpoints | Exact result |
| --- | ---: | --- |
| [SchoofModulusConstructionWork](../lean/SchoofModulusConstructionWork.lean) | 18 | Computed manual scalar inverse, literal Python coefficient map and C# normalized product, equal monic arrays, canonical coefficients, exact length/degree, root preservation at every field embedding and full one-time work. |
| [SchoofPreparedInitializationWork](../lean/SchoofPreparedInitializationWork.lean) | 14 | Generated fresh reciprocal state, eager Python X/F/a/root values and root-square check, lazy C# state/raw-root storage, every derived bound/certificate, full work and exact root acceptance. |
| [SchoofSignedFrobeniusEntryWork](../lean/SchoofSignedFrobeniusEntryWork.lean) | 11 | Exact signed entry domain, even and negative-odd rejection order, unchanged rejection state, full rejection/accepted work and actual accepted image semantics. |
| [SchoofConstructedFrobeniusWork](../lean/SchoofConstructedFrobeniusWork.lean) | 15 | Root acceptance iff a polynomial congruence, complete construction-to-call classification and cost, derived prepared invariants, original-modulus root transfer and both actual image semantics. |

## Mathematical input domain and native differences

The modulus input is a nonempty list `initial ++ [lead]` over a prime field,
with `lead` nonzero in that field. Neither monicity nor canonical signed
input coefficients is assumed. A height parameter bounds their absolute
bit sizes; it also bounds the field modulus. This is the mathematical
constructor domain. Empty inputs and zero leading field cells are not
silently accepted as valid polynomial moduli.

The leading inverse is the value returned by the proved manual Euclidean
algorithm. It is not supplied by the caller. Python multiplies each
coefficient by that inverse and reduces it; C# calls the actual normalized
polynomial multiplier with the singleton inverse. The theorem proves their
full arrays equal and of exactly the original length, ending in literal
`1`. The normalized polynomial is monic of the original degree. At every
field embedding its roots are exactly those of the original modulus.

Python then reduces X, F and a, optionally reduces the supplied ordinate
root, and checks its square against the reduced cubic. C#'s primary
constructor stores its raw root and fresh lazy state; it does not perform
that root check. No check is invented in the formal model. Their exact
acceptance domains are therefore stated separately.

Python's root check is proved equivalent to

```text
r(x)^2 mod m(x) = f(x) mod m(x).
```

This is a polynomial congruence, not an assumed successful initialization
or accepted execution trace. A valid root congruence ensures acceptance
in both hosts; an invalid root is rejected by Python and stored by the
actual C# constructor. The geometric/image theorem uses the valid-root
input domain. The complete cost/classification theorem includes the
invalid-root rejection path and C#'s distinct behavior.

## Generated initialization and signed entry

The generated eager/lazy construction derives every invariant needed by
[the preceding Frobenius-call theorem](SCHOOF_FROBENIUS_WORK.md):

- Canonical monic modulus and exact degree, obtained from the original input.
- Fresh positive reciprocal seed with its proved certificate.
- Correct eager Python X/F/a values, optional canonical reduced root and
  its degree bound, and every reached reciprocal-cache certificate.
- C#'s actual lazy cubic slot, unused stored-X placeholder and raw root.
- All coefficient/array/cache bounds and complete initialization work,
  including the root square and a conservative full coefficient-comparison
  charge. The comparison bound covers early exits by charging its full scan.

The signed entry follows the source order:

```text
even field parameter -> reject before X arithmetic
negative odd parameter -> read X, then reject inside the first power
nonnegative odd parameter -> execute the proved four-power call.
```

C#'s negative-odd X read performs a real reduction. Python reads stored X.
The existing short-input theorem proves that this C# read cannot change
the reciprocal cache. Every rejected entry therefore leaves the complete
arithmetic state unchanged. Its parity/sign/read costs are included.
The exact accepted signed domain is `field >= 0` and `field % 2 == 1`.

Initialization runs before entry validation in the full construction
model. Python's invalid-root exception therefore occurs before any field
parameter check. No later call is charged or executed on that branch.

## Complete parameterized work

Let `H` bound signed coefficient bits and the field modulus, `L` cover the
full original modulus, root input and literal cubic, and `E` bound the
absolute signed field-parameter bits. For the actual curve cubic,
`L >= 4` and the bounds on a and b derive its complete input bound.

The signed manual leading inverse has budget

```text
I(H) = EuclidInverseWork.inverseBudget(H) + (2*H+1)^2.
```

The extra term bounds normalization of an arbitrary signed leading input;
the Euclid loop and final normalization are included. Every coefficient
product has at most `2*H` bits. Python's full coefficient map has budget

```text
T(H,L) = L*((2*H+1)^2 + (3*H+1)^2 + 4) + 1.
```

If `M(H,L)` is the proved normalized polynomial-multiplication budget,
complete modulus construction costs at most

```text
N_python = I(H) + T(H,L) + L + 6
N_csharp = I(H) + M(H,L) + L + 6.
```

Let `R` be the complete reduction-call budget, `C` the lazy-cubic miss
budget, `U` modular multiplication, and

```text
Q(H,L) = L*((2*H+1)^2+5)+4
J_python = 3*R + C + U + Q + 22
J_csharp = 12.
```

`J` includes both accepted and rejected Python root checks. The native
C# initialization has only the explicit control/literal administration
charge after normalization. This is arithmetic-core work; native object
allocation and garbage collection remain outside the model.

For the previous complete Frobenius-call budget `B`, signed entry has
budget

```text
V = max(B(H,d,L,E), R + (E+3)^2 + (E+1)^2 + 5).
```

The full source construction and entry satisfy

```text
full cost + P(finalState)
  <= N_host + J_host + V + (C if C# else 0),
```

where `P` is the actual unspent lazy-cubic potential. Python pays the cubic
fill during eager initialization; C# pays it once when first read. Rejected
calls retain that allowance. Initialization rejection, even rejection,
negative-odd rejection, accepted calls and all final unused squares are
included in this one theorem.

## Actual images from the original modulus

The complete image theorem starts with the original signed nonmonic
modulus. It derives the normalized modulus, prepares the values and cache,
checks the exact root predicate, validates signed entry and applies the
actual call theorem. It has no supplied prepared-state, successful
initialization or accepted-trace premise.

For an original-modulus root x, the selected ordinate interpretation y
with `y*y=f(x)`, a valid optional root congruence and a nonnegative odd
parameter q, the returned points evaluate to

```text
(x^q, y^q, 1), ((x^q)^q, (y^q)^q, 1).
```

Taking q equal to the prime characteristic gives the actual Frobenius
images used by the counter. The arbitrary stored sign includes its
negative. Parameter one tests the literal zero half-exponent API edge;
it is not asserted to be a field characteristic.

## Native evidence and next gate

[The checker](../scripts/check_schoof_constructed_frobenius_work.py) passes
**306 fresh construction-to-entry calls over 51 original moduli**, including
**38 nonmonic moduli**, **258-bit signed coefficients**, widths through
**102**, and **131-bit signed field parameters**. It covers both sides of
the degree-96 dispatch boundary, 127-bit fields, valid roots of both signs,
long unreduced root representatives and four invalid-root components.

The requests include **102 negative-odd parameters** and **103 even
parameters**. Python's four invalid-root components reject initialization
on all six requested fields, for **24 initialization rejections**. It
returns 93 images; C# returns 101, including eight calls on those invalid
roots, exactly matching its actual constructor contract. Image equality
between hosts is checked on every valid-root input. Every separate power
also matches the independent manual schoolbook route.

Original bodies, instrumented copies and independent models agree on all
normalizations, generated eager values, optional roots, retained caches,
source traces, outcomes and complete cost projections. Every request
starts from the original polynomial and a fresh ring. No cached prepared
answer is supplied.

**A6d.1c and the parent A6d.1 preparation gate are subsequently closed**
by [complete weighted memo arithmetic](SCHOOF_WEIGHTED_DIVISION_WORK.md).
A6d.2 full counter/controller costs and A6e actual auxiliary-prime/degree
bounds remain open in [five remaining executable substeps](SCHOOF_COUNTER_COST_GAPS.md). No protocol, cryptographic distribution or recovery claim is
added by this deterministic arithmetic component.
