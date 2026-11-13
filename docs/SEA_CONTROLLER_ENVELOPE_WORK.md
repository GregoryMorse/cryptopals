# SEA controller: uniform bounds for every reached state

Current milestone: **R7 / A6d.2e.5 is source-closed** in the
[complete controller map](SEA_CONTROLLER_WORK.md), with a fresh full
358-name standard-axiom audit. Continue with the next selector/parameter round in
[the ordered plan](PURE_MATH_ROUNDS.md). The component details below
record their earlier checkpoint; selection, parameters, complexity and
whole-challenge reliability retain their explicit boundaries.

Checkpoint: 2026-11-13. **R7.4a is source-closed in 40 endpoints across
six modules**, with zero-diagnostic source checks, a fresh exact-name
standard-axiom query and 2,543 matching prerequisite pins, with source/native
pins checked too. See
[the envelope receipt](benchmarks/sea-envelope-source-checkpoint.json).
The subsequent [R7.4b uniform-price package](SEA_UNIFORM_PRICES_WORK.md) is
now source-closed. Next is **R7.4c**, actual whole-controller accumulation.
The full R7 milestone and complete 1–66 goal remain open.

## Original parameters and public contract

Let `N` be the original selected auxiliary list length, `M` its maximum
prime (default one on the empty list), and `F` its full product (empty
product one). Let `P = min p p.size` and `L` be the declared matching limit.
Every bound below uses these original inputs, not favorable observed
execution sizes or a successful transcript.

The central `SEAControllerStateEnvelope.Invariant` records sound actual
trace residues, modulus-prefix provenance, cache/cross-check storage bounds
and the ordinary witness's key bound. Collection derives it from the empty
state. Every in-place refinement preserves it, including cache data,
witness, modulus order and observation length. The actual complete
controller derives the invariant for every final branch from original
inputs. Generic loop/step contracts make it available at intermediate
transitions as well as first returns and fully declined phases.

| Retained quantity | Uniform bound |
| --- | --- |
| Observations, cache entries, cross-checks and pending indices | Each at most `N`. Every pending index is strictly below `N`. |
| One candidate array | Nonempty, length at most `M`; every retained residue is canonical. |
| Observation modulus/candidate, cache key/value and ordinary witness key/value | Bit width at most `M.size`. |
| Reached observation modulus product | Divides `F`, hence at most `F` with bit width at most `F.size`. |
| Retained state integer cells | At most `N*(M+3)+3`. |
| Temporary pending tagged-row cells | At most `N*(M+1)`, even counting a full candidate-array copy. |
| Aggregate cache/observation-modulus/candidate-count widths | Each at most `M.size`. |
| Paid exact-residue cache-width parameter | At most `2*M.size+N.size+2`. |
| Pending preparation width parameter | At most `N.size+2+M.size`. |
| Collection visits, resolves and fresh exact calls | Each at most `N`. |
| Refinement visits/resolves/fresh exact calls | Each at most `N`; exact counts from R7.2 remain available. |
| Both phases plus possible final resolve | At most `2*N+1` resolves and `2*N` fresh exact calls. |
| Accumulated matching work counter | At most `2*N*(P*L)`. Final verified certification adds zero. |

`retainedCells` counts the mathematical state model's integer/list cells,
including candidate entries, cache pairs, an optional witness and the
cross-check counter. It is not a bound on allocator-specific native RAM.
Temporary pending `ell` fields are source indices, with width bounded by
`N.size`; they are never substituted for CRT moduli.

## Exact source contracts

| Module | Endpoints | Contract |
| --- | ---: | --- |
| [SEAControllerStateEnvelope](../lean/SEAControllerStateEnvelope.lean) | 7 | Ordinary-witness key preservation, complete collector storage, generated original-prefix invariant, positive maximum and observation length/modulus bounds. |
| [SEAControllerEnvelopeBounds](../lean/SEAControllerEnvelopeBounds.lean) | 11 | Every retained candidate/cache/witness width and count, exact prefix-product divisibility, modulus width, candidate-cell sums and total retained cells. |
| [SEARefinementEnvelope](../lean/SEARefinementEnvelope.lean) | 4 | Invariant preserved by actual singleton update, paid step, first-return loop and actual pending-list entry. |
| [SEAControllerReachedEnvelope](../lean/SEAControllerReachedEnvelope.lean) | 3 | Actual collection-prefix, reached-refinement and complete-controller envelope from original input. |
| [SEAControllerEnvelopeWidths](../lean/SEAControllerEnvelopeWidths.lean) | 9 | Aggregate max-width folds, actual pending indices/tagged rows/cells and uniform cache-residue/pending preparation widths. |
| [SEAControllerEnvelopeCounters](../lean/SEAControllerEnvelopeCounters.lean) | 6 | Actual all-outcome collection counters, original collection/refinement/combined limits, zero final verified counter and manual-root/Hasse trace width. |

The collection counter theorem counts the resolve after every reached
observation, even if it defers or errors. Its induction carries the actual
matching counter, generated state soundness and ready remaining prefix.
Refinement uses the already proved exact visit/call equalities. The actual
once-only point entry bounds point count by `P`; a useful point is not a
premise. Zero limit, no sampled point, empty pending list, early returns
and discarded matching calls all satisfy these same bounds.

The original manual-root entry supplies the additional trace bound
`trace.natAbs.size <= (2*root+1).size`. Signed original coefficients retain
their separately priced entry/kernel budgets. A canonical modular output
does not replace a raw intermediate-height obligation.

## Evidence and remaining boundaries

All six sources and the
[40-name query](../lean/AuditSEAControllerEnvelopeCheckpoint.lean) pass
under Lean **4.35.0-rc3**, with standard axioms only, at **3072 MiB**.
Archived 2048 MiB memory exceptions justify each larger-cap check. Three
corrected source revisions reuse earlier failed hashes from the same
import closure; the receipt records both hashes, exact corrections and
whether the final hash itself had a 2048 MiB attempt. One compiler ran at
a time and checked sources stayed stable.

The receipt retains successful checks, dependency pins and memory logs.
Captured summaries of failed 3072 MiB development checks are labelled as
summaries: their intermediate logs were overwritten by subsequent checks.
Successful compiler time is not presented as total proof-development time.

No Python/C# arithmetic changed. The
[432 C# / 864 Python native receipt](benchmarks/sea-refinement-routes.json)
is reused after checking its full source and checker dependency closure.
The six protected/delegated source hashes match. Tests are corroborating
evidence; the general envelope is proved in Lean.

The actual refinement/complete-controller envelope still requires the
original skeleton's `PrimeReady` domain. R8 must derive the selected prefix
from original supported input. Width sufficiency is needed by the prior
cardinality theorem, not by these size bounds. R7.4b has now substituted
the envelopes into paid reached-call prices; R7.4c must sum all loops and once-only
entry. R9 substitutes field/coefficient sizes; R10 establishes supported
asymptotics and paper coverage; R11 performs fresh combined publication.

At the R7.4a checkpoint, R7 had **274 checked component endpoints in 50 modules**. This is
an accumulated component inventory, not a fresh combined 274-name audit.
The published combined baseline stays **8,691** until R11. Delegated
protocol/distribution/host reliability and the whole-challenge 2^-128
requirement remain outside this component claim.
