# Actual shrinking prime-divisor loop

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Subgate
**A6d.2e.4b is source-closed in 65 endpoints across nine modules**.
All sources have zero diagnostics. Exact-name inspection permits only
`propext`, `Quot.sound` and `Classical.choice`. The
[self-contained receipt](benchmarks/sea-atkin-divisor-source-checkpoint.json)
pins source/prerequisite hashes, exact names and axioms, compiler evidence,
query hashes and measured caps. It supersedes the historical WIP receipt.
Aggregate query sources were removed after hash/name/axiom verification;
individual audit sources remain. Combined publication is pending.

Source caps: 65 endpoints at 2048 MiB. Axiom inspections: 34 exact-name queries at 2048 MiB; 16 exact-name queries at 2048 MiB; 15 exact-name queries at 2048 MiB.
Owned compilers ran serially; earlier dependency caps are unchanged.

| Source module | Endpoints | Successful source cap, MiB |
| --- | --- | --- |
| `SEAAtkinDivisorPrices` | 9 | 2048 |
| `SEAAtkinDivisorStrip` | 10 | 2048 |
| `SEAAtkinDivisorInvariant` | 7 | 2048 |
| `SEAAtkinDivisorPrograms` | 3 | 2048 |
| `SEAAtkinDivisorBounds` | 5 | 2048 |
| `SEAAtkinDivisorCounts` | 11 | 2048 |
| `SEAAtkinDivisorWork` | 5 | 2048 |
| `SEAAtkinDivisorMeaning` | 12 | 2048 |
| `SEAAtkinDivisorOrderBridge` | 3 | 2048 |

## Actual source schedule and termination

The proved route starts at divisor two and retains the actual shrinking
residual. Each candidate executes the original host guard. Python forms
the raw square d*d and compares it to the residual; C# compares d to
residual/d. The guard-equivalence proof derives their common domain,
including a positive residual and nonzero divisor on every entered branch.

A successful outer remainder test appends d and executes the actual inner
while loop, which repeats the remainder test before dividing. Both tests
are charged. Every repeated division, final nonzero remainder test,
rejected candidate, divisor increment, final residual and output copy is
retained. The result is constructed in source order. The once-only tuple/
array conversion is priced separately from appending factors.

The inner loop terminates by strict residual decrease. The outer loop
uses the proved decreasing measure residual+2-divisor, with natural
subtraction. Domain proofs are erased; no new runtime checks or artificial
fuel cutoff are inserted into the reached source route.

## Derived primality and complete output

The inner loop proves the exact identity
`input = divisor^division_count * residual`, positive residual and
complete removal of the divisor. The residual divides the original input.
For a prime appended divisor, each original prime factor is either that
divisor or a prime factor of the residual.

The outer invariant excludes every prime smaller than the next tested
divisor from the current residual. If that divisor divides the residual,
a smaller prime factor would contradict the invariant, so the newly
appended divisor is prime. After stripping, the invariant advances to
d+1. An unsuccessful test advances it directly. At the stopping guard,
any nontrivial composite residual would have a prime factor below d;
therefore the final residual is one or prime.

For every positive original input, the returned list contains **exactly
all its prime divisors**, in strictly increasing order without duplicates.
It literally equals the earlier exhaustive manual specification and
agrees across the Python and C# guards. Inputs zero and one have their
actual empty-list behavior. The positive-input membership theorem does
not claim a finite list of all primes dividing zero.

The original exhaustive route remains available as a reference. No
library factoring routine, supplied factorization, favorable residual or
successful transcript replaces the actually shrinking route.

## Global counts and original-input costs

For an original natural input N, the source proofs derive:

- Outer candidate rounds <= sqrt(N)-1.
- Total divisions + final_residual.size <= N.size.
- Total divisions <= N.size-1.
- Returned length <= N.size-1; every returned factor <= N.

Subtractions are natural and saturate at zero. Each repeated division
reduces binary size, so the potential telescopes across **all** inner-loop
invocations. It is not charged as a fresh full bit-length allowance for
each discovered factor. The final nontrivial residual and the case one
are included in the logarithmic output bound.

`SEAAtkinDivisorWork.complete_cost` has no factorization, transcript or
coefficient-size premise. Original N derives height H=N.size+2 for every
reached residual, divisor and increment; the raw square has at most 2*H bits. Separate
host guard prices and complete stripping prices compose with the actual
round/division counts; the output copy uses its derived length and factor
sizes. The explicit budget is:

`(sqrt(N)+1)*outerUnit(H) + (N.size-1)*stripUnit(H)`
`+ (N.size-1)*(unit(N.size)+2) + 3 + charge(2,0) + 8`.

`unit`, `stripUnit` and `outerUnit` are explicit arithmetic-price formulas
in the source. Square root appears in the analytical bound; it is not an
extra execution step in the divisor algorithm. The unbounded-integer
model includes original temporaries, not just canonical final residues.

## Connection to exact projective order

`SEAAtkinDivisorOrderBridge.exact_projective_order` replaces the preceding
quantified prime-divisor criterion with membership in this **actual
computed list**. Each entry derives primality, nonzeroness, divisibility,
its original-input size bound and a positive quotient exponent bounded
by the original order. The existing actual matrix-power/scalar proofs
therefore give exact projective order for invertible matrices over the
prime field. The divisor host and matrix host can be chosen independently.

`complete_correctness` combines the original-input cost, strict order,
no duplicates, logarithmic output/division bounds and exact positive-input
prime membership. All conclusions come from the actual source route.

## Remaining scope

Next is **4c**, actual quotient composition and the retained binary
Frobenius cache. Equal-factor-degree arithmetic, finite divisor traversal
inside the full signed candidate scan, and the complete Atkin parent
remain open. See the [ordered queue](PURE_MATH_NEXT.md).

The four coarse mathematical source gates remain Atkin, SEA controller/
fallback, auxiliary-prime/degree bounds and supported asymptotics.
Combined publication is separate; its published baseline remains 8,691
endpoints. No complete Atkin/SEA complexity, whole-challenge probability,
literal AST/compiler/library/allocator or wall-time theorem is claimed.
Protocol/recovery files were neither changed nor run.
