# Actual quotient composition and retained Frobenius cache

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Subgate
**A6d.2e.4c is source-closed in 93 endpoints across 16 modules**.
Every source has zero diagnostics at **2048 MiB**. Exact-name inspections
also pass at 2048 MiB and permit only `propext`, `Quot.sound` and
`Classical.choice`. The [self-contained receipt](benchmarks/sea-atkin-composition-cache-source-checkpoint.json)
pins source/prerequisite hashes, theorem names, axioms and compiler evidence.
It supersedes the historical WIP receipt. Individual audit sources remain;
temporary aggregate query sources were removed after verified hashes,
exact names and axioms. Combined publication remains pending.

| Source module | Endpoints |
| --- | --- |
| `SEAAtkinComposeCellWork` | 10 |
| `SEAAtkinComposeCellMeaning` | 5 |
| `SEAAtkinComposeWork` | 8 |
| `SEAAtkinComposeMeaning` | 4 |
| `SEAAtkinFrobeniusSeedWork` | 6 |
| `SEAAtkinFrobeniusSeedMeaning` | 5 |
| `SEAAtkinFrobeniusStepWork` | 9 |
| `SEAAtkinFrobeniusStepBounds` | 6 |
| `SEAAtkinFrobeniusScanWork` | 6 |
| `SEAAtkinFrobeniusScanBounds` | 2 |
| `SEAAtkinFrobeniusCallsWork` | 8 |
| `SEAAtkinFrobeniusWork` | 8 |
| `SEAAtkinFrobeniusStepMeaning` | 3 |
| `SEAAtkinFrobeniusScanMeaning` | 4 |
| `SEAAtkinFrobeniusCallsMeaning` | 2 |
| `SEAAtkinFrobeniusMeaning` | 7 |

## Domain and actual two-host Horner schedules

The original input is a prime p and a canonical low coefficient array
of length d>=2. Appending one gives the original monic quotient modulus.
All polynomial widths derive from d and all canonical coefficient bit
heights from p.size. The proofs cover every finite list of natural
Frobenius iteration requests. No successful factor-degree result,
supplied ideal tower, reciprocal certificate or callback price is an input.

Each coefficient is consumed in backward Horner order. C# normalizes its
raw convolution in Mul, normalizes the padded Add, then performs ordinary
division with a fresh leading-coefficient inverse. Python computes the
raw convolution, performs its degree-96-dispatched reduction, adds the
constant, then performs a second dispatched reduction. Its Newton reverse
reciprocal is retained through both reductions and all later cells/calls.
Both schedules price raw product widths, canonicalization, addition,
reduction, coefficient copies and the once-only reverse traversal setup.
The reference route remains the earlier proved manual integer composition;
literal canonical-array agreement and evaluation at roots are proved.

## Fresh seed, actual integer scan and global retention

The quotient constructor and initial X^p modular power are executed and
priced once. The seed power retains the original binary power routine's
unused final square. Both its actual reciprocal and first tower entry
are derived from the original monic input, not supplied by the caller.

The subsequent Frobenius loop consumes the actual natural iteration
count with parity tests and right shifts. It extends the shared powers
list exactly when bit==length, before testing whether the bit is set.
Thus a zero bit can still append a cache entry and is charged. A selected
bit performs a separate accumulator composition. The source's operand
orientation, every cache read, append and returned reciprocal are retained.
There is no fresh cache per request and no artificial fuel cutoff.

For requests n_1,...,n_k, write
L=max(1,max_i n_i.size), B=sum_i n_i.size and U=sum_i popcount(n_i).
The source proofs establish exactly:

- Final powers length = L, including empty/all-zero request lists.
- Total cache extensions = L-1 across all calls.
- Selected accumulator compositions = U, with U<=B.
- Total scan rounds = B and output count = k.

The extension potential telescopes through every reached state; it is
not a per-call cache-growth allowance. Every output polynomial is bounded
by d coefficients of at most p.size bits, and the reciprocal cache remains
canonical and bounded by the inherited quotient-state invariant.

## Complete original-input arithmetic price

`SEAAtkinFrobeniusWork.complete_cost` derives its budget solely from p,
d and the request list. Write C for `composeBudget host p d`, Q(L) for
`controlBudget L`, P(L) for the integer binary-loop `bitBudget L`, and
I for the complete fresh constructor/initial-power budget. Then

`G=C+2*Q(L)+L+9`, `S=Q(L)+C`,
`R=2*Q(L)+P(L)+7`, `A=d+P(L)+10`,

and the complete budget is

`I + (L-1)*G + U*S + B*R + k*A + 1`.

These are explicit source definitions, not assumed unit-cost callbacks.
G includes both last-entry reads and the actual append. S includes the
selected cache read/composition. R covers boundary tests, parity/shift,
bit increment and loop control. A covers per-call/output copying and
setup, including each scan's terminal test. All Horner/reduction operand
prices are substituted by the composition theorem. Original parameter
bounds hold even for a request later rejected by the surrounding routine.

## Source and finite-field meaning

The actual integer shift loop is proved equal to the earlier low-first
bit-list source scan. Every retained powers list is a derived prefix of
the source tower; no cached entry is recomputed or discarded. Consecutive
calls return the source Frobenius polynomials in exact request order,
independently of prior cache length. Both host schedules return literally
identical arrays and retained powers.

For every field extension K of ZMod p and every root a of the original
modulus, output i evaluates to a^(p^(n_i)); cache entry bit evaluates to
a^(p^(2^bit)). The theorems use the equivalent cardinality Nat.card(ZMod p).
This reuses the existing exact orbit/factor-degree mathematics through
the proved source-array bridge.

## Precise remaining mathematics

Next is **4d**, the complete equal-factor-degree controller. It must derive
the actual reached request sequence, retain the cache through every order
and proper-suborder call, and compose derivative, squarefreeness gcd,
first fixed-root rejection, divisor enumeration, every gcd and early exit.
The arbitrary-request envelope here does not prove that controller's
reachability or costs. Then follow complete signed candidates 4e and the
Atkin parent 4f. See the [ordered queue](PURE_MATH_NEXT.md).

The four coarse source gates remain Atkin, SEA controller/fallback,
auxiliary-prime/degree bounds and supported asymptotics. The combined
published baseline remains 8,691 endpoints; source closure is not a fresh
aggregate audit. No whole-challenge probability, literal AST/compiler/
library/allocator or wall-clock theorem is claimed. This checkpoint is
pure unbounded-integer and finite-field mathematics; delegated protocol/
recovery files were neither changed nor run.
