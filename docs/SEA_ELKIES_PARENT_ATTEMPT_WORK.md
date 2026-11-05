# Complete Elkies parent attempt

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. The remaining
parent subgates **A6d.2e.3e.3 and 3e.4 are source-closed in 105 endpoints
across nineteen modules**. All sources have zero diagnostics; exact-name
axiom inspection allows only `propext`, `Quot.sound` and `Classical.choice`.
The [self-contained receipt](benchmarks/sea-elkies-parent-attempt-source-checkpoint.json)
contains exact names/axioms, source and prerequisite hashes, compiler
results, query hashes and measured memory-limit exceptions. It supersedes
the historical WIP receipt; it does not publish a fresh combined audit.
Temporary aggregate queries were removed after hash/name/axiom verification;
individual audit sources remain.

Source caps: 56 endpoints at 2048 MiB; 49 endpoints at 3072 MiB. Axiom inspections: 29 exact-name queries at 2048 MiB; 20 exact-name queries at 3072 MiB; 33 exact-name queries at 3072 MiB; 23 exact-name queries at 3072 MiB.
Prior dependency caps are unchanged. The 2 GiB preference is retained where
feasible; final combined imports are allowed the measured 3 GiB exception.

| Source module | Endpoints | Successful source cap, MiB |
| --- | --- | --- |
| `SEAElkiesPricingTransfer` | 11 | 2048 |
| `SEAElkiesKernelPriceInputs` | 12 | 2048 |
| `SEAElkiesInitializedPriceTransfer` | 2 | 2048 |
| `SEAElkiesCheckedKernelEnvelope` | 4 | 2048 |
| `SEAElkiesRegularProposalWork` | 8 | 2048 |
| `SEAElkiesConstructedKernelMeaning` | 9 | 2048 |
| `SEAElkiesConstructedKernelWork` | 1 | 2048 |
| `SEAElkiesRegularProposalMeaning` | 2 | 2048 |
| `SEAElkiesTraceFinishWork` | 7 | 2048 |
| `SEAElkiesAttemptInputs` | 4 | 3072 |
| `SEAElkiesCheckedAttemptWork` | 5 | 3072 |
| `SEAElkiesKernelAttemptWork` | 8 | 3072 |
| `SEAElkiesRegularAttemptWork` | 3 | 3072 |
| `SEAElkiesParentLoopWork` | 6 | 3072 |
| `SEAElkiesTraceFinishMeaning` | 4 | 3072 |
| `SEAElkiesCheckedAttemptMeaning` | 1 | 3072 |
| `SEAElkiesKernelAttemptMeaning` | 2 | 3072 |
| `SEAElkiesRegularAttemptMeaning` | 7 | 3072 |
| `SEAElkiesParentLoopMeaning` | 9 | 3072 |

## Original inputs and complete source order

`SEAElkiesParentLoopWork.complete_cost` starts with prime p, arbitrary
original signed curve coefficients a,b, arbitrary auxiliary input ell,
coefficient route, verification count and Newton order. The actual root
prefix derives the accepted domain, cached relation, canonical roots and
at most two candidates. It executes once. No supplied successful prefix,
root, favorable prime type or local cost callback is a principal cost premise.

Every root attempt uses that cached relation without recomputing the
generator. The executed regular proposal retains the full signed paper
target, inverse scale and exact formal forward derivative. Its local
normalization does not replace the parent's original signed a,b when
pricing later helpers. Raw products, inverses and copies are included.

The actual series constructor uses d=(ell-1)/2, including its real
coefficient precision d-1. Its returned array derives length d+1,
canonical cell sizes and the literal top coefficient one. The accepted
parent domain 3<=ell<p guarantees constructor completion for every target;
no favorable-target or arithmetic-consistency exception is assumed away.
The literal returned array's polynomial equals the formal host-kernel
construction, rather than an independently supplied ideal kernel.

The separate Vélu comparison executes before the checked eigenvalue
wrapper. It is charged independently, including normalization of all
three target coordinates. The wrapper includes its own guards, gcds,
Bézout checks, fresh initialized retries and fresh division-polynomial
membership after an eigenvalue is found. No earlier check is treated as
a cached replacement for a fresh execution. Every failed path is priced.

The final suffix performs a fresh manual inverse of the eigenvalue,
the raw p*inverse product and addition, then canonical reduction modulo
ell. A returned checked eigenvalue proves nonzeroness and invertibility.
Failed inverse work remains in the cost model even though that failure
is ruled out on this reached prime/nonzero branch.

## Kernel pricing without observed-data hypotheses

The checked-wrapper price is transferred from the actual constructed
array to an explicit original-parameter envelope. Actual canonical cells
derive the necessary bit bound and degree. Budget-only arrays of d copies
of p followed by one fix the exact coefficient-size envelope; they are
never passed to curve execution and are not offered as valid kernels.

The transfer proves the required context-height/width equalities and
coefficient-size monotonicity. It preserves the exact degree argument of
nonmonotone dispatch prices. It does not assume monotonicity in degree,
an observed small kernel or an externally supplied callback bound.
The original a,b sizes remain in the envelope.

## Complete loop and mathematical meaning

The parent root loop stops immediately at the first successful attempt.
When every root is rejected, `all_rejected_work` proves the exact sum of
all executed attempt costs plus loop charges. This differs from the
checked wrapper's eager recursive retry tree, whose two children are
both charged even after one rejects or disagrees. Argument errors,
deferrals, empty/rejected attempts and successful returns all satisfy
the original-input budget.

`SEAElkiesParentLoopMeaning.complete_correctness` combines that all-outcome
cost bound with canonical range and actual-trace correctness for every
returned value. Further endpoints derive membership of the selected root
in the universal eta fiber at the original curve j, the signed paper
target, literal constructor provenance, formal kernel polynomial and
separate accepted Vélu equality. Canonical returned traces agree across
both hosts, coefficient modes, verification counts and Newton orders,
even if their intermediate successful kernels differ.

## Remaining scope

This closes the **source mathematics** of the complete parent Elkies
attempt. Fast-path availability is not claimed: unsupported fibers,
failed guards and bounded square-root exhaustion can still defer. The
later deterministic Schoof fallback must absorb those outcomes.

Four mathematical source gates remain: Atkin arithmetic, the complete SEA
controller/fallback, actual auxiliary-prime and degree bounds, and the
supported asymptotic. See the [ordered execution queue](PURE_MATH_NEXT.md).
Combined registration/freshness/axiom publication remains a separate gate;
the published baseline is 8,691 endpoints. No complete SEA complexity,
whole-challenge reliability, literal AST/compiler/library/allocator or
wall-clock theorem is claimed. Protocol/recovery implementations were
neither modified nor run in this workstream.
