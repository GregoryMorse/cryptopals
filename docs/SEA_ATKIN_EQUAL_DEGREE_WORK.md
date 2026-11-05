# Complete Atkin equal-factor-degree routine

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Subgate
**A6d.2e.4d is source-closed in 91 endpoints across 20 modules**.
All sources have zero diagnostics and exact-name inspections use only
`propext`, `Quot.sound` and `Classical.choice`. Source caps: 52 endpoints at 2048 MiB; 39 endpoints at 3072 MiB.
Axiom-query caps: 31 endpoints at 2048 MiB; 20 endpoints at 2048 MiB; 23 endpoints at 2048 MiB; 17 endpoints at 3072 MiB. Exact-source 2 GiB memory failures are
preserved before justified 3 GiB retries; older failed revisions remain
labeled as historical. The current passing caps are authoritative.

The [self-contained receipt](benchmarks/sea-atkin-equal-degree-source-checkpoint.json)
pins source/prerequisite hashes, exact names, axioms and compiler evidence.
It supersedes the WIP receipt. Temporary aggregate query sources were
removed after verified hashes, exact names and axioms; individual audits
remain. This is source closure, not a fresh combined aggregate publication.

| Source module | Endpoints | Source cap, MiB |
| --- | --- | --- |
| `SEAAtkinDegreeInput` | 7 | 2048 |
| `SEAAtkinDegreeCacheDomain` | 6 | 2048 |
| `SEAAtkinDegreePrices` | 4 | 2048 |
| `SEAAtkinDegreeCacheWork` | 6 | 2048 |
| `SEAAtkinDegreeDivisorBounds` | 8 | 2048 |
| `SEAAtkinDegreeSquarefreeWork` | 5 | 2048 |
| `SEAAtkinDegreeFixedWork` | 6 | 2048 |
| `SEAAtkinDegreePreludeWork` | 7 | 2048 |
| `SEAAtkinDegreeShapeWork` | 2 | 2048 |
| `SEAAtkinDegreeProperWork` | 4 | 3072 |
| `SEAAtkinDegreeOrdersWork` | 8 | 3072 |
| `SEAAtkinDegreeOrdersBounds` | 1 | 2048 |
| `SEAAtkinDegreeWork` | 10 | 3072 |
| `SEAAtkinDegreeCacheMeaning` | 3 | 3072 |
| `SEAAtkinDegreeProperMeaning` | 1 | 3072 |
| `SEAAtkinDegreeOrdersMeaning` | 1 | 3072 |
| `SEAAtkinDegreePreludeMeaning` | 2 | 3072 |
| `SEAAtkinDegreeMeaning` | 5 | 3072 |
| `SEAAtkinDegreeFactorMeaning` | 1 | 3072 |
| `SEAAtkinDegreeRejectMeaning` | 4 | 3072 |

## Original input and complete control order

The domain is prime p, natural ell>=1 and an original canonical integer
coefficient array. Invalid length and nonunit leading cells remain real
inputs and take the actual shape-rejection branch. The literal guard
derives a monic polynomial of degree d=ell+1 and its low-array quotient
input. It is not a supplied factorization or accepted degree certificate.
The Atkin parent later derives this domain from its auxiliary-prime guards.

The indexed derivative and fresh manual Euclid/monic gcd run first.
If squarefreeness fails, no quotient or Frobenius cache is constructed.
Otherwise the actual constructor and initial X^p modular power run once,
followed by the separate first fixed-root gcd. That call negates X anew,
performs padded normalized addition and fresh Euclid/monic normalization;
it does not substitute a cached gcd. Rejection retains the reached prefix
price and exits before the finite order scan.

The scan visits orders 2..ell+1 in source order. Every reached remainder
test is priced; a nondividing order skips its Frobenius call. A dividing
order executes the actual integer/cache routine. An unequal array retains
all powers and reciprocal extensions before moving to the next order.
The first equal-X candidate alone executes the actual shrinking divisor
enumeration and proper-suborder calls. Each proper call computes the
quotient exponent, uses the retained cache and executes another fresh
fixed-root gcd. The first failed proper check returns None immediately;
it does not proceed to the next order. No artificial fuel cutoff is added.

The two arithmetic schedules retain their inherited normalization,
ordinary/dispatched reduction and reciprocal-cache differences. Their
complete public values agree literally, for Some and None.

## Actual counts and original-input costs

Write c=d.size. The returned report derives, for every outcome:

- At most ell reached outer rounds and outer Frobenius calls.
- At most c-1 proper-suborder checks and at most one factorization.
- At most ell+c-1 total requested Frobenius calls, excluding the one
  fresh initial modular power that is already priced in the prelude.
- At most c-1 cache extensions over the entire routine. The equality
  final powers length = initial length + extensions telescopes through
  every rejected order and proper-suborder call; it is not reset per call.

All raw/index/comparison operands follow from original p, ell and array
length. The early array comparison, last-cell read, remainder/division,
loop increment, normalization, copy, terminal and empty-list cases are
included. Divisor enumeration uses the actual shrinking routine's proved
monotone original-input budget and logarithmic factor count.

`SEAAtkinDegreeWork.complete_cost` has no accepted-output, successful
execution, ideal-cache, supplied-factorization or callback-price premise.
Its explicit budget is

`H + D + I + (c-1)*G + ell*O + A + T + 6`,

where H is the complete short-circuit shape budget, D the indexed
derivative/squarefreeness-gcd budget, I the fresh seed/first-fixed-gcd/setup
budget, G the closed cache-extension budget, O the complete reached-order
unit, A the once-only factorization/proper-check allowance, and T the last
outer-loop test. All are explicit arithmetic formulas in the source. In
particular,

`A = divisorBudget(d) + (c-1)*properCheckBudget + 1`.

Only one candidate can reach A, regardless of whether it returns a degree
or rejects. The budget is conservative for unreached phases but every
actually executed operation is covered. Malformed canonical input arrays
need only the actual shape-prefix work; no false monicity is assumed.

## Mathematical result and rejection meaning

The actual stateful routine refines `SEAAtkinDegreeController.sourceDegreeModel`
for every outcome. The proof derives the reciprocal/tower-prefix invariant
from the computed seed and preserves it through the returned state of
every reached call. It never supplies an ideal Frobenius stream.

A returned order r derives the original shape, squarefreeness, r>1,
d%r=0, literal source Frobenius array X, and every proper-prime-divisor
length-one gcd. The original polynomial is separable. Every root over
every field extension has exact Frobenius orbit r. The AdjoinRoot argument
then proves that **every irreducible factor has degree exactly r**, rather
than merely that the degrees have lcm r; both divisibilities are derived.

The source rejection bridges also establish the exact squarefree gate,
a failed proper-check witness in the actual divisor list, exclusion of
uniform degrees >=2 after the first fixed-root rejection, and exclusion
of every later uniform degree after a reached failed proper-suborder gcd.
These compose the existing finite-field early-rejection mathematics with
the actual computed arrays and actual prime-divisor enumeration.

This does not assert universal availability of an optional Atkin fast
path or reinterpret squarefreeness as ordinary reduction. Complete signed
candidate generation and the parent geometric handoff remain next.

## Next execution rounds

Next is **R1 / A6d.2e.4e**, the complete signed trace candidate traversal;
then **R2 / 4f**, the complete Atkin parent. The comprehensive
[round-by-round plan](PURE_MATH_ROUNDS.md) covers all remaining mathematics
through controller/fallback, prime/degree bounds, supported asymptotics and
fresh combined publication. The [ordered queue](PURE_MATH_NEXT.md) remains
the short current-state view.

Four coarse mathematical source gates remain, and combined publication
is a separate gate. Its published baseline remains 8,691 endpoints.
No complete Atkin/SEA, whole-challenge reliability, literal AST/compiler/
library/allocator or wall-clock claim is made by this source checkpoint.
Protocol/recovery files were not edited or run.
