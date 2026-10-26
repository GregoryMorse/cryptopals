# Complete fast polynomial reduction and dispatch work

**A6c.3b closes 42 exact endpoints in four modules** for raw subtraction
operands, both native fast-call cost projections, the reciprocal verifier,
and degree-96 dispatch. All four modules compile without diagnostics at
**2,048 MiB**. The combined audit passes **5,352 exact endpoints** over
**2,125 local modules**, with all **2,132 main pins** current and standard
axioms only. Together with the 84-endpoint
[cache engine](SCHOOF_NEWTON_CACHE_WORK.md), this closes the **A6c.3
per-call Newton/reduction cost gate**. One-time modulus construction and
whole-counter composition belong to A6d.2.

The [proof receipt](benchmarks/schoof-fast-reducer-work-proofs.json)
records the exact names, standard-axiom audit and current source pins.
The [native receipt](benchmarks/schoof-fast-reducer-work-checks.json)
records unchanged production methods, instrumented source copies and
independent array/cost models. This is deterministic arithmetic.

## Source operands and finishing policies

For a monic stored modulus of degree `d`, a prepared input of length `n>d`
requests `q=n-d` reciprocal cells. The proof includes:

- The canonical reversed high slice has exactly `q` cells.
- The returned reciprocal prefix is canonical with exactly `q` cells.
- The reversed quotient is padded or retained to exactly `q` cells.
- Python's raw quotient-times-modulus convolution has exactly `n` cells,
  so its direct indexing is valid, including constant monic moduli.
- C#'s normalized product can be shorter; its zero-default lookup is
  included in the same operand bounds.

Let `p < 2^b`, and let `N` bound the original input length, stored modulus
length and retained cache length. The existing Karatsuba bound gives

```text
B = 5*bitlength(N) + 2*b + 4.
```

Every raw product cell has at most `B` absolute bits. Every difference
between a canonical input cell and a product cell has at most `B+1`
absolute bits. This includes negative differences and high zero cells;
raw Python products are not assumed smaller than `p`.

Python first reduces every low difference modulo `p`, then normalizes
that tuple. C# passes raw differences to its normalizer. Both literal
policies produce exactly the previously proved canonical output array.
No extra normalization is charged for C#'s short-input return; Python's
short-input normalizer is included. Input preparation also respects
Python's retained high zeros and C#'s initial trimming.

## Complete per-call projection

Costs use the same conservative combined-bit primitive as the preceding
components: `charge(x,y)=(bitlength(abs(x))+bitlength(abs(y))+1)^2`.
Mapping, indexing, copying, loop administration and terminal trim checks
are included explicitly. This projection bounds arithmetic work; it is
not a compiler, allocation, garbage-collection or wall-time model.

Let `M(b,N)` be the complete multiplication budget from A6c.2 and
`S(b,N)` the complete Newton-step budget from A6c.3a. Define

```text
T = (B+b+1)^2 + 2
R = (2*B+1)^2 + (B+b+2)^2 + (b+1)^2 + 6
F = (B+b+2)^2 + 3

preparation(b,A,n) = n*((A+b+1)^2+4) + 4
short(b,N) = N*((2*b+1)^2+4) + 5
long(b,N) = bitlength(N)*(S(b,N)+3) + 2*M(b,N)
            + N*(T+R+F+9) + 18
fast(b,A,n,N) = preparation(b,A,n) + max(short(b,N),long(b,N)).
```

Here `A` bounds the absolute bits of every original, possibly signed input
cell. The state-dependent cost follows the actual selected branch.
The universal budget bounds that full cost, including:

1. Initial modulo mapping, optional initial trim and preparation copies.
2. The generated cache request, even on a hit.
3. High-slice construction, quotient convolution, prefix normalization or
   padding, and reflection.
4. The quotient-times-modulus product.
5. Every high cancellation guard, including modulo and equality work.
6. Low differences, Python's extra modulo pass, final normalization and
   every terminal trim check.
7. Copying and administration between these stages.

The high and low scans visit `q+d=n` cells altogether; their budgets are
combined using that identity. Functional correctness and guard acceptance
come from the certified reciprocal invariant, rather than a supplied
successful-guard premise. Charging the full scan also bounds an early
failed guard outside that invariant.

## Reciprocal verifier

The source `VerifyReverseInverse` rejects widths below one. The natural
width model represents zero-width rejection as `false`; the native helper
throws `ArgumentOutOfRangeException`. Its positive-width proof derives all
three actual checks:

- The returned inverse length equals the requested width.
- Retained cache length equals the maximum of old and requested lengths.
- Every low product cell is the corresponding coefficient of one.

The last check follows coefficient-by-coefficient from the reciprocal
polynomial congruence. It is not an assumed successful scan.

For a limit `N` also bounding the full reversed modulus length and target,
the complete verifier cost is at most

```text
V = (2*b+1)^2 + (b+2)^2 + 6
bitlength(N)*(S(b,N)+3) + M(b,N) + N*(V+3) + 13.
```

This charges the cache request, full verification product, every modulo
and equality check, the second modulus reversal, length checks and
administration. Zero-width rejection costs one in this projection.

## Dispatch and retained state

The generated dispatch uses the literal threshold `d>=96`. Its fast branch
uses the new source-shaped Newton execution; its schoolbook branch uses
the already certified manual reduction. Both return the polynomial
remainder as a canonical integer array. Python and C# return identical
arrays even when preparation lengths and retained cache precision differ.

The returned cache remains canonical, positive and reciprocal. Its exact
length is the maximum of its previous length and the dispatched fast
request; schoolbook calls retain it unchanged. The per-call cost selects
the corresponding complete schoolbook or fast budget and includes dispatch
administration. This composes both thresholds without claiming a full
curve-counter lifecycle bound.

| Module | Endpoints |
| --- | ---: |
| [SchoofFastCellWork](../lean/SchoofFastCellWork.lean) | 13 |
| [SchoofFastReducerWork](../lean/SchoofFastReducerWork.lean) | 8 |
| [SchoofReverseInverseVerification](../lean/SchoofReverseInverseVerification.lean) | 9 |
| [SchoofReductionDispatchWork](../lean/SchoofReductionDispatchWork.lean) | 12 |

## Native evidence and next obligations

The [checker](../scripts/check_schoof_fast_reducer_work.py) passes **42 fresh
rings**, **420 direct fast calls**, **378 dispatch calls** and **336 verifier
calls**, including **84 zero-width rejections**. It includes characteristic
two, fields through 127 bits, dense/sparse monic degrees 0, 1, 7, 95, 96, 97
and 128, signed inputs, high zero cells, short returns, tiny requests,
cache hits and subsequent calls after verification.

Unchanged methods, exact source-instrumented copies and independent models
agree at every recorded fast intermediate and cache update. Every complete
fast-call and verifier projection obeys its universal budget. Schoolbook
dispatch here checks returned arrays and cache retention; its full work
projection has the separate A6c.1 native checker and Lean certificate.

**A6d.1 preparation is subsequently closed** by
[complete weighted memo composition](SCHOOF_WEIGHTED_DIVISION_WORK.md).
Two parent cost gates remain: A6d.2 complete curve-counter/controller
composition and A6e auxiliary-prime/degree bounds. Their
[eight remaining executable substeps](SCHOOF_COUNTER_COST_GAPS.md) retain the remaining
coefficient-bit complexity obligation.
