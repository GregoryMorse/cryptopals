# Exact Karatsuba source arithmetic and bit work

Checkpoint: 2026-10-26. **A6b closes 78 endpoints in ten modules**.
Each directly compiles without diagnostics at `-M 2048`. The
[focused receipt](benchmarks/schoof-karatsuba-work-proofs.json) records
the complete current-source mathematical audit.
The combined gate passes **5,488 exact endpoints** across **2,170 local
modules**, with **2,177 main source pins** current and standard axioms only.

The existing Python/C# algorithm uses three recursive products only when
both arrays have at least 64 cells and the longer length is at most twice
the shorter. Every other nonempty input uses schoolbook multiplication.
Consequently, its general worst-case bound includes quadratic unbalanced
leaves. A separate sharper bound applies to equal-length inputs, whose
three child pairs also have equal lengths. These are proved properties of
the implemented algorithm; the optimization threshold is unchanged.

## Exact arrays and all reached prefixes

The source model retains precisely `n+m-1` cells for nonempty operands
and zero cells when either operand is empty. It models the two padded
half sums, two successive middle subtractions and three writes into the
fixed output array. Leading zero cells remain present throughout recursion.

Every read/write boundary follows from the computed split and returned
child lengths. The fitted-write theorem applies after those bounds are
proved. The total model's default lookup is unreachable at every source
write. Neither a successful trace nor a supplied intermediate bound is an
input to the complete source theorem. The resulting integer polynomial
is the product, and prime-field normalization equals the existing manual
reference route exactly.

Let `mass(v)` be the sum of absolute integer coefficients, `A=mass(left)`,
`C=mass(right)`, and `N=max(n,m) <= 2^d`. The proofs establish:

- Every recursive input has mass at most the corresponding root input.
- Every recursive returned product has mass at most `5^d*A*C`.
- Every raw scalar product and every prefix of the two subtractions and
  three recombination writes lies below
  `H = 5^(d+1)*(A+1)*(C+1)`.
- The schoolbook leaves inherit the already-proved complete partial-row
  envelope. Zero inputs and cancellation are included.

## Proof map

| Module | Endpoints | Exact result |
| --- | ---: | --- |
| [SchoofKaratsubaShape](../lean/SchoofKaratsubaShape.lean) | 13 | Raw source spans, both half lengths, depth decrease, subtraction/assembly safety and local iteration bounds. |
| [SchoofSignedArrayWrites](../lean/SchoofSignedArrayWrites.lean) | 9 | Fixed-array writes, fitted-loop equality, signed full/prefix masses and integer polynomial interpretation. |
| [SchoofKaratsubaSource](../lean/SchoofKaratsubaSource.lean) | 11 | Complete fuel-free source, exact untrimmed lengths, derived node safety, integer product and exact normalized reference equality. |
| [SchoofKaratsubaEnvelope](../lean/SchoofKaratsubaEnvelope.lean) | 10 | Every local signed prefix, recursive mass growth and computed strict envelopes. |
| [SchoofSignedArrayWork](../lean/SchoofSignedArrayWork.lean) | 7 | State-dependent fixed writes, padded sum costs and schoolbook cost under an ambient bit bound. |
| [SchoofKaratsubaNodeWork](../lean/SchoofKaratsubaNodeWork.lean) | 2 | Complete local charges for all seven coefficient loops and fixed node administration. |
| [SchoofKaratsubaRecurrence](../lean/SchoofKaratsubaRecurrence.lean) | 8 | Universal quadratic majorants, bounded leaves and exact sharper three-branch recurrence. |
| [SchoofKaratsubaRecursiveWork](../lean/SchoofKaratsubaRecursiveWork.lean) | 4 | Full source recursion cost, unbalanced fallbacks, equal-length recursion and its geometric upper bound. |
| [SchoofKaratsubaReachable](../lean/SchoofKaratsubaReachable.lean) | 6 | Every reachable call's input/output/product bounds and all recombination prefixes under one root envelope. |
| [SchoofKaratsubaBitBudget](../lean/SchoofKaratsubaBitBudget.lean) | 8 | Source-derived bit lengths, all reachable outputs and complete normalized quadratic/equal-length budgets. |

## Complete explicit budgets

Use the elementary charge `(bits(abs(x))+bits(abs(y))+1)^2` for integer
arithmetic, as in A6a. Signed writes conservatively charge multiplication
by `1` or `-1` as well as the addition/subtraction. The native assignment
itself needs no extra sign multiplication. Both host leaf policies are
included: Python skips zero left rows; C# visits every row.

Given coefficient bit bounds `bL,bR`, set

```text
d = bitlength(max(n,m))
B = bitlength(n) + bitlength(m) + bL + bR + 3*(d+1) + 1
U = 2*(2*B+1)^2 + 6
R = (n+m)*((B+bitlength(p)+1)^2 + 2) + 1.
```

The complete normalized arithmetic-core work is at most

```text
64*(max(n,m)+1)^2*U + R                   for every input shape;
5104*3^d*U + R                            when n=m.
```

The sharper intermediate recurrence is `T(0)=5000` and
`T(d+1)=3*T(d)+52*2^(d+1)`. Lean proves the exact identity
`T(d)+104*2^d=5104*3^d`, including all local loop administration.
No real-logarithm approximation or expected-input assumption is required.
Final coefficient normalization is charged in both complete budgets.
For equal lengths, use the smaller of the two proved bounds. The constants
in the three-branch bound are conservative; its sharper feature is the
growth rate.

These are arithmetic-core bounds. Native allocation/GC, compiler code,
ABI and physical time are outside this model. Full Schoof/SEA cost still
requires the quotient, Euclid, Newton, Frobenius, controller and prime-search
components in [the remaining cost rounds](SCHOOF_COEFFICIENT_WORK.md).

## Source instrumentation

[The checker](../scripts/check_schoof_karatsuba_work.py) compares original
Python/C# functions, instrumented copies and independent fixed-array cost
models. All **244 signed pairs**, **131 equal-length cases** and **1,504
recursive calls per host** pass. The run observes **1,064,981 Python**
and **1,325,646 C# projected update visits**, including every padded-sum
store, multiply/add and signed recombination write. Lengths reach 513 and
coefficients reach 1,024 bits. Zero-heavy and empty inputs, lengths 63/64/65,
odd splits and both sides of the 2:1 cutoff are covered.

Python instrumentation rewrites selected arithmetic statements in the
actual function's AST; it leaves the recursive branch structure intact.
C# compiles exact original method slices alongside instrumented copies.
Every actual prefix checks its root mass envelope. Projected costs and
recursive node/update counts match the independent model exactly.
These finite checks supplement the universal Lean theorems.

```text
python scripts/check_schoof_karatsuba_work.py
python scripts/check_mathematical_proofs.py --refresh
```

No protocol, sampling, oracle or recovery implementation is changed by
this mathematics component.
