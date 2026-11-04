# Complete signed half scan

Source checkpoint: **2026-11-04**. Subgate **A6d.2e.3d.2d is
source-closed in 49 endpoints across eleven modules**, using Lean
4.35.0-rc3, zero source diagnostics and standard axioms only. The
[source receipt](benchmarks/sea-elkies-half-scan-source-checkpoint.json)
pins the exact sources, prerequisites, theorem names, axiom sets and
compiler results. Combined registration is pending. The registered
8,691-endpoint audit and the preceding membership, preparation,
homogeneous-kernel and signed-row source checkpoints remain current.

Nine control/program/preparation modules and their 41-endpoint query pass
at **2048 MiB**. The group and eigenvalue/trace bridges and their separate
eight-endpoint query use **3072 MiB**. The pinned group source exhausted
2048 MiB even with sequential elaboration; that failed attempt is retained
in the receipt. This exception does not raise the other modules' caps.

The [eager recursive split package](SEA_ELKIES_EAGER_RETRY_WORK.md) is now
source-closed in 76 endpoints at 2 GiB. Next is **3d.4**, the checked
eigenvalue wrapper. Complete Elkies/Atkin/controller arithmetic and final
parameter/asymptotic bounds remain open: five coarse mathematical gates.

## The source program

For `d=(ell-1)/2`, the program visits the list `1,...,d`, carrying the
actual current point, ordered match history, arithmetic cache and unit
cache. Each row uses the already proved complete kernel/positive/negative
comparison body. A rejected closure returns immediately. An exception
preserves the state and work already reached.

After a returned row, addition is attempted only if another scalar
remains. A returned addition supplies the next current point. The scalar
increment and terminal loop test are charged on their reached branches.
The final row has no point addition. Ambiguous matches do not terminate
the loop early. Only after the scan completes does the count/head rule
return the sole entry; zero or multiple entries return no result.

`Completed` is derived from a successful execution of the concrete
reference program. It records the actual row and addition replies. Its
count theorem gives exactly **d rows and d-1 additions** on nonempty
completion. It is not a successful transcript supplied as a cost premise.
The converse return theorem, signed ranges and reference-split theorem
also follow from this derived trajectory.

## Complete arithmetic bounds

Let `C` be the proved scalar-control envelope, `A` the actual host-policy
addition budget, and `R` the complete signed-row budget. The row's history
count is bounded by the original `ell`, while every returned history has
at most `2d` entries. Its counter sizes are derived from that envelope.

The complete scan has the original-input arithmetic envelope

`C+5+d*(R+A+3*C+20)`.

This deliberately allows an arithmetic addition budget in every row;
the execution/count theorem still omits the last addition. Actual query
and cache growth use the sharper allowance

`Q = 8*d+6*(d-1)`.

For incoming cache length `N` and arithmetic potential `P`, every outcome
satisfies the proved state invariant, outgoing cache length at most
`N+Q`, and

`cost+P(out) <= Bscan+Q*queryBudget(N+Q)+P(in)`.

The final count/head selection pays its comparison and inspection
envelope. The full source entry separately composes manual component
modulus construction, fresh eager/lazy initialization, optional-root
validation, seed reads, one Frobenius image, the entire scan and final
selection. Original signed component/curve/root/kernel inputs determine
the budget. Prepared-point bounds, the runtime invariant and the empty
unit cache are output theorems of the actual constructor. Thus its entry
bound uses `Q*queryBudget(Q)` without assuming a favorable initial cache.
Optional-root rejection pays all reached preparation and reaches no scan.

The cost domain is `ell>=3`, a valid nonconstant component modulus and
the stated bounded input representation. Kernel closure and every
comparison/addition may fail. No successful membership, comparison,
addition or whole scan is a premise of these cost results.

## Field, group and signed eigenvalue meaning

At every compatible component root over every field extension, the whole
returned array scan equals the projective field scan with both signs in
source order. No intermediate-point finiteness assumption is introduced.
The group bridge uses the proved projective addition and equality laws,
including infinity, doubling and vertical cases, and the existing
ordinate-negation theorem.

Every emitted scalar represents the target in the cyclic group. Exact
order makes canonical scalar representatives unique. Crucially, the
membership bridge derives that order from the **executed fresh
division-polynomial check** at an original-kernel root. It does not assume
an unexplained torsion or prime-order callback. The accepted repeated
header supplies auxiliary primality and the characteristic separation.

With the prepared seed and Frobenius coordinate meanings, a returned
scalar lambda therefore satisfies `Frob(P)=[lambda]P`. The final theorem
uses the existing general Frobenius characteristic theorem to derive
the actual curve trace

`t = lambda+p/lambda (mod ell)`.

Curve nonsingularity, the compatible component/original-kernel root and
prepared coordinate meanings are explicit domains of these mathematical
statements. The preceding preparation and membership proofs supply their
respective facts. The [eager recursive split package](SEA_ELKIES_EAGER_RETRY_WORK.md)
now derives every child domain, prices the complete call tree and proves
original-point coverage to an accepted leaf. The whole wrapper's source
order remains the next gate. Membership is
executed after a returned signed scan; its success is used for meaning,
never to discount scan work.

## Exact failed prefixes

The row-split and closure-rejection theorems retain the complete row
report. A failed point advance retains the preceding row, advance guard
and partial addition, and reaches no scalar increment. Last-row completion
retains its row, guard, increment and terminal test, with the row's exact
outgoing state and no addition call. The all-outcome induction composes
these behaviors at every later row, including failed cache queries.

| Module | Checked endpoints |
| --- | ---: |
| `SEAElkiesScanControl` | 11 |
| `SEAElkiesScanProgram` | Program definitions, compiled in full |
| `SEAElkiesScanWork` | 1 |
| `SEAElkiesScanVisits` | 5 |
| `SEAElkiesScanBudget` | 5 |
| `SEAElkiesScanSelection` | 7 |
| `SEAElkiesScanFieldMeaning` | 4 |
| `SEAElkiesScanPrefixes` | 4 |
| `SEAElkiesPreparedScanWork` | 4 |
| `SEAElkiesScanGroupMeaning` | 5 |
| `SEAElkiesScanEigenvalue` | 3 |
| **Total** | **49** |

This checkpoint proves algorithmic mathematics and arithmetic bit-work,
not literal AST/compiler/library, native allocator or wall-clock behavior.
Protocol/recovery implementations were preserved. Permanent individual
audit sources retain all endpoint names; the temporary aggregate queries
were removed only after exact hash and name/axiom verification, with their
evidence retained in the self-contained receipt.
