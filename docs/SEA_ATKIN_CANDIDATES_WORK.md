# Complete signed Atkin candidate scan

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Round **R1 /
A6d.2e.4e is source-closed in 74 endpoints across 13 modules**.
All sources have zero diagnostics; exact-name inspections use only
`propext`, `Quot.sound` and `Classical.choice`. Source caps: 74 endpoints at 2048 MiB.
Axiom-query caps: 25 endpoints at 2048 MiB; 13 endpoints at 2048 MiB; 16 endpoints at 2048 MiB; 20 endpoints at 2048 MiB.

The [self-contained receipt](benchmarks/sea-atkin-candidates-source-checkpoint.json)
contains source/prerequisite hashes, exact names, axioms and compiler
evidence. The temporary aggregate query sources were removed after their
hashes, names and axioms were verified; individual audits remain. This is
source closure; the published combined baseline remains 8,691 endpoints.

| Source module | Endpoints | Source cap, MiB |
| --- | --- | --- |
| `SEAAtkinCandidateDiscriminantWork` | 4 | 2048 |
| `SEAAtkinCandidateLegendreWork` | 5 | 2048 |
| `SEAAtkinCandidateLegendreMeaning` | 6 | 2048 |
| `SEAAtkinCandidateEulerDomain` | 4 | 2048 |
| `SEAAtkinCandidateHeaderWork` | 6 | 2048 |
| `SEAAtkinCandidateProperWork` | 5 | 2048 |
| `SEAAtkinCandidateRowWork` | 3 | 2048 |
| `SEAAtkinCandidateRowMeaning` | 5 | 2048 |
| `SEAAtkinCandidateTraversalWork` | 5 | 2048 |
| `SEAAtkinCandidateTraversalMeaning` | 11 | 2048 |
| `SEAAtkinCandidatePublicWork` | 4 | 2048 |
| `SEAAtkinCandidatePublicMeaning` | 12 | 2048 |
| `SEAAtkinCandidateCompleteness` | 4 | 2048 |

## Actual algorithm and input domain

The entry points are `atkin_candidates_from_projective_order` in
[Python](../Python/Set8/sea_atkin.py) and `CandidatesFromProjectiveOrder` in
[C#](../CSharp/Set8/SeaAtkin.cs). Their arithmetic implementation is
unchanged. The proof models natural auxiliary/order arguments and an
arbitrary signed original determinant, including every invalid argument.
None represents the source argument exception. Negative auxiliary/order
values lie outside this natural-index interface, as in the parent model.

The actual minimum-auxiliary guard, handwritten trial-primality loop,
raw signed determinant remainder, minimum-order test and divisibility
test run in source order. Python's Euclidean remainder and C#'s truncated
remainder have exactly the same zero test. Only an accepted guard reaches
the separately executed canonical determinant normalization and actual
shrinking factorization of the order. No supplied factorization or
external prime certificate is an operational input.

The scan visits every trace from zero through ell-minus-one. Each trace
forms the raw integer square-minus-four-determinant expression before
normalization inside the handwritten Euler power. Its bit height is at
most `2*ell.size+4`. The integer Euler decision is exactly the field
nonsquare predicate, including zero. Oddness and the return alphabet
zero/one/minus-one are derived: the real helper cannot raise its Euler
validation error on the accepted odd-prime domain.

A nonsquare alone reaches the literal companion construction and whole
matrix power. A passing whole power alone reaches the actual early-exit
proper-prime-divisor traversal. Every quotient power is fresh; its matrix
loop retains the actual skipped-final-square schedule and host scalar
guard. A scalar proper quotient rejects immediately. No heuristic
generator, selected sign or favorable successful trace replaces this scan.
The result is copied exactly once after every trace has been visited.

## Complete meaning, signs and actual trace

`SEAAtkinCandidateRowMeaning.accepted_iff` equates each executed row with
the existing nonsquare/prime-divisor Atkin predicate, using the actual
shrinking factor list. The scalar-power transport and exact PGL-order
theorem are reused from the closed matrix/divisor packages.

`SEAAtkinCandidatePublicMeaning.returned_membership` gives exact natural
representative membership; `returned_field_membership` covers every field
element through its canonical value. `SEAAtkinCandidateCompleteness.exact_field_set`
proves equality of the entire mapped finite set with
`SEAAtkinCandidateScan.candidates`, rather than soundness of accepted
traces alone. The output is strictly increasing, has no duplicates and
has length at most ell. Its empty-list criterion is exact.

`returned_both_signs` retains a trace if and only if it retains its
negative. The host outputs agree literally in order and values for valid
and invalid arguments. Every returned member has the specified exact
projective order. Given the parent's actual Frobenius matrix, nonsquare
characteristic discriminant, matching determinant and exact projective
order, `actual_trace_retained` retains both actual trace signs and proves
the result nonempty. These are parent-facing mathematical premises, not
assumptions that a chosen output is already correct.

## All-outcome work and counts

The public theorem `SEAAtkinCandidatePublicWork.complete_cost` starts
from the original auxiliary, raw determinant and proposed order. It has
no prime, accepted-order, supplied-factorization, accepted-row, successful
transcript or callback-cost premise. The reached guard derives the domain
used to compose the subsequent arithmetic proofs. Invalid arguments pay
their actual reached prefix; the single bound conservatively includes
unreached work as well.

Write h=ell.size and k=order.size. The full bound is

`headerBudget + normalizeBudget + divisorBudget + ell*traversalUnit`
`+ ell*((2*h+1)^2+2) + 2*(2*h+1)^2 + 30`.

Here the header includes both actual argument-validation schedules;
normalization is priced from the original determinant's bit length; the
divisor budget prices the actual shrinking loop once; and traversalUnit
contains raw discriminant/Euler, companion, whole and every reached
proper power, loop comparison/increment and append control. The final two
terms pay the once-only output copy and terminal controls. Constructor,
comparison, quotient and empty-list work are included. Append work is
conservatively charged even for a rejected trace. The raw arithmetic
charge model is reused; no allocator or wall-clock assertion is made.

For a valid entry the executed scan has exactly ell rows/Euler calls,
at most `ell*k` matrix-power calls and `ell*(k-1)` proper checks. These
follow from the actual distinct-factor count, not an assumed small list.
The guards also derive `2 <= order <= ell+1`. All counts include rejected
rows and every reached early-exit prefix.

## Next round and limits

Next is **R2 / A6d.2e.4f**, the complete Atkin parent: original curve and
auxiliary guards, manual inverse, relation generation/specialization,
closed R0 factor-degree routine, separately executed all-roots guard and
this candidate scan, under both coefficient routes. Keep ordinary
reduction explicit; squarefreeness does not establish it.

The [detailed rounds plan](PURE_MATH_ROUNDS.md) has ten remaining rounds
R2–R11. Four coarse mathematical source gates and combined publication
remain. This checkpoint does not close complete Atkin/SEA, prove optional
fast-path availability, or establish whole-challenge reliability.
Delegated protocol/recovery files were not changed, compiled or run.
