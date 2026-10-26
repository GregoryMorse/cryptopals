# Actual Frobenius and projection calls: semantics and complete work

**A6d.1b.3a closes 47 endpoints in four modules**, each directly compiled
without diagnostics at **2,048 MiB**. The combined audit passes **4,890
exact endpoints** across **2,012 local modules**, with **2,019 main
source pins** current and standard axioms only. The source-shaped call composes all
four polynomial powers, the extra product and both projections. It retains
real native cache/property reads and proves both returned Frobenius images.

The [proof receipt](benchmarks/schoof-frobenius-work-proofs.json) records
exact names, direct compilations and the combined standard-axiom audit.
The [native receipt](benchmarks/schoof-frobenius-work-checks.json) records
literal Python/C# bodies, source instrumentation and independent models.

**A6d.1b.3b remains open:** one-time monic-modulus construction, eager
X/F/a/root initialization, root-equation validation and complete signed
entry rejection/cost composition. The completed call takes explicit
prepared-ring invariants; those are not silently supplied by an assumed
successful execution. Memoized division polynomials and whole-counter/
selected-prime cost composition remain later gates.

| Module | Endpoints | Exact result |
| --- | ---: | --- |
| [SchoofPreparationPrimitivesWork](../lean/SchoofPreparationPrimitivesWork.lean) | 16 | Real reduction and four-parameter cached polynomial-power calls in reciprocal/lazy-cubic state; bounds, canonical values, exact manual arrays, complete work and state preservation. Any reduction input of at most 96 cells preserves the reciprocal cache. |
| [SchoofProjectionWork](../lean/SchoofProjectionWork.lean) | 11 | Both initial reductions, optional signed-root read/reduction, product and sum; exact state, bounds, arrays and evaluation at every quotient root. |
| [SchoofFrobeniusWork](../lean/SchoofFrobeniusWork.lean) | 13 | Actual X/F reads, four separate powers, one extra product and two projections; complete work with one-time cubic potential, every returned coordinate/state bound, ready cubic and exact power rounds/calls. |
| [SchoofFrobeniusWorkMeaning](../lean/SchoofFrobeniusWorkMeaning.lean) | 7 | Exact erasure of the full returned images to manual arrays, host-policy equality on the stated common prepared-root domain, and actual first/second Frobenius image semantics. |

## Actual native dataflow

The modeled call is literal:

```text
x           = readX()
xToP        = power(x, field)
xToPSquared = power(xToP, field)
f           = readCubic()
half        = power(f, (field-1)//2)
halfToP     = power(half, field)
second      = multiply(half, halfToP)
yToP        = project(([], half))
yToPSquared = project(([], second))
return ((xToP,[]), yToP, One), ((xToPSquared,[]), yToPSquared, One)
```

The first projection starts after the extra product, as in the source;
it threads that product's retained cache. The second projection uses the
first projection's resulting state. Every power keeps its source final
unused square. The projective Z coordinate is the literal pair identity.

Python reads the X and cubic values reduced during initialization. C#
reduces `[0,1]` for its X property and loads the cubic lazily. Both first
reduce the projection's constant and y-linear components. With a stored
root, C# additionally reduces the original root array on every projection;
Python reads its already reduced root. That read is an actual branch of
the model. A cached empty cubic is a hit, not a miss.

The generic reduction theorem proves that an input of at most 96 cells
cannot grow the reciprocal cache: a small-degree modulus uses schoolbook
reduction; a large-degree modulus takes the fast reducer's short-input
branch. Consequently neither the fixed two-cell X array nor the fixed
four-cell cubic can extend that cache. General longer signed root
representatives can do so, and their actual updates remain in the model.

## Quantitative contract

Let `H` bound absolute coefficient bits and satisfy `p < 2^H`. Choose
`L >= 2`, covering the monic modulus degree, cubic array, stored X,
root input and any retained reciprocal-cache length divided by two.
For the actual four-cell cubic, `L >= 4` suffices for that input. The
stored monic modulus and reciprocal cache are canonical; the latter has
its proved reciprocal certificate. An existing cubic slot contains its
canonical correct remainder. Initial signed arrays need not be reduced.

Python's stored X equals the manual remainder of `[0,1]`; its optional
stored root is normalized and at most the modulus degree wide. C# may
receive an arbitrary bounded root representative. The equality of the two
host policies is proved on a common prepared-root array. Their differing
raw/stored representations have the same image semantics at each quotient
root; the native checker additionally exercises unreduced C# representatives.

Let `D(H,H,L,d,2L)` be complete dispatched reduction work, `U` modular
multiplication work, `A` modular sum work, and `Bpow` the complete cached
polynomial-power API budget. Define

```text
R(H,d,L)    = D(H,H,L,d,2L) + L + 2
Bproject   = 3*R + U + A + 6
S(E)       = (E+2)^2 + 2*(E+3)^2 + 9
Bfrobenius = R + 4*Bpow(H,d,L,E) + U + 2*Bproject + S(E) + 14.
```

`S(E)` charges parity, subtraction and halving for arbitrary-size field
parameters. It includes validation/control administration. If `P` is the
previously proved cubic-miss potential, the actual call satisfies

```text
cost + P(finalState) <= Bfrobenius + P(initialState).
```

The cubic is ready afterward, so final potential is zero. The initial
miss allowance is charged once. Every returned component and retained
state has its derived height/width bound; cache correctness is preserved.
For `h=(field-1)//2`, the actual four power reports satisfy

```text
power rounds   = 3*bitlength(field) + bitlength(h)
power products = 3*(bitlength(field)+ones(field)) + bitlength(h)+ones(h).
```

The extra product and optional one product per projection are accounted
for separately. All final unused squares are present. At parameter one,
the half exponent is zero and literally returns `[1]`; no false
all-degree canonical-remainder claim is introduced.

## Complete manual and geometric meaning

Erasing the certified state gives exact manual arrays for both returned
points. The proof composes the actual four powers, real projections and
all property reads, rather than using an abstract successful-image premise.

For every field homomorphism, every root `x` of the quotient modulus,
odd natural parameter `q`, and the stored sign `y` satisfying both its
root interpretation and `y*y=f(x)`, the actual returned points evaluate to

```text
(x^q, y^q, 1)
((x^q)^q, (y^q)^q, 1).
```

Taking `q=p`, the prime characteristic, gives the actual Frobenius
images used by the counter. Other odd parameters are the stronger API
power-identity contract; parameter one is an edge check, not a field
characteristic. The stored sign is arbitrary: the same theorem applies to its negative
when the stored-root interpretation selects that sign. The half-factor
identities are proved ring algebra. Manual reduction preserves evaluation
at the quotient root by the proved remainder identity, so a reduction
oracle is not a semantic premise. The complete signed entry API is still
part of the initialization/rejection gate below.

## Native evidence and remaining initialization

[The checker](../scripts/check_schoof_frobenius_work.py) passes **135 calls
across 27 components**: 81 accepted calls, 27 even rejections and 27
negative-odd rejections. Fourteen components use signed roots, seven of
each sign. They include signed unreduced representatives beyond the
modulus degree, degrees 0/1/4/7/8/95/96/97/98, reused cache state,
characteristic parameters 1/17/257, and 127-bit fields.

For each host, accepted calls execute **324 polynomial powers**, **4,419
binary rounds**, **7,878 power products**, **165 additional products**,
**84 polynomial sums**, **162 projections** and **297 final unused
squares**. Python performs 324 explicit reductions; C# performs 516.
Each reads the cubic 81 times; C# performs 27 first fills, while Python
starts with its actual eager cubic. Every separate power also matches an
independent manual schoolbook route. Full returned arrays, cache states,
reduction/property/product/sum traces and projected costs agree across
the original bodies, instrumented bodies and independent models.

The native checker observes a real rejection distinction: even parameters
reject before arithmetic in both hosts. For a negative odd parameter,
C# first reduces X and then its inner power rejects; Python reads stored
X and the inner power rejects. Those traces pass but are not promoted to
a formal complete signed rejection/cost theorem.

The next mathematical exit is **A6d.1b.3b**:

1. Normalize the original possibly nonmonic modulus using the computed
   manual scalar inverse, and derive the canonical monic modulus,
   degree/root equivalence and complete source normalization work.
2. Generate Python's eager X/F/a values and optional reduced root, include
   root-square validation and all reached arithmetic, and derive the
   prepared-state invariants used above. Account for C#'s distinct lazy
   initialization and stored raw root.
3. Compose the complete signed field-parameter guards, including the
   negative-odd C# X read before inner rejection, with the accepted call.

Then continue with A6d.1c memoized division polynomials, A6d.2 complete
counter/controller costs and A6e auxiliary-prime/degree bounds. No parent
challenge row closes from this component alone. This conservative
arithmetic-work model makes no compiler, allocation, wall-time,
protocol, cryptographic distribution or recovery claim.
