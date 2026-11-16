# R47-C1: checked complete callback controller

This checkpoint completes R47-C1. It does not complete R47-C2, R47-C3,
challenges 47-48 or F07. No recovery probability or convergence cap is
inferred from source soundness.

## Executed mathematical algorithms

`PaddingSourceSingle.search` composes consecutive quotient-window seeking
and bounded Boolean-callback scans with a shared remaining query budget.
It records every empty window, full rejected band and partially queried
terminal band. Successful returns satisfy the existing exact `SingleShape`
semantics, with every preceding rejection and exact query count.

`PaddingSourceController.choose` implements initial linear search, subsequent
multiple-interval linear search and the optimized single-interval search.
`run` computes interval refinement, insertion sorting, merging and the next
search, recursively decreasing the remaining query budget. The controller
derives its own `SourceExecution`; an execution certificate, successful
multiplier, correct message or correct interval sequence is not an input.
`enter` constructs the initial interval and probes multiplier one itself.
The Boolean callback is the only oracle observation.

These are total mathematical programs over public integer/Boolean data.
The original RSA ciphertext-to-callback adapter and blinding/unblinding are
the later R47-C3 composition, not inputs secretly supplied to this client.
A nonconforming initial input returns no result for that later adapter.

## Exact verified results

The fresh query checks 57 literal declarations: the earlier 17 scan/seek
primitives and 40 new declarations (9 single-search and 31 controller).

- Every completed step has the exact required search shape, accepted
  response and computed interval update; the whole generated step list
  satisfies `SourceExecution`.
- Every unfinished terminal query is retained in `pendingBands` and
  `pendingCalls`. The sum of band queries equals the actual consumed budget.
  The initial conforming probe is also charged, and no entry uses more calls
  than its supplied query budget.
- Refinement, sorting and merging preserve every interval endpoint inside
  [2B, 3B-1] and remove empty proposals. Every reached multiplier is positive.
- On admitted intervals, the finite empty-window allowance never fails;
  over the complete reachable controller, both `geometryExhausted` and
  `invalidHit` are false. At most 3B quotient windows are examined per
  actual oracle call, including failed windows.
- Under the honest prefix-oracle contract, positive B and modulus,
  `3B <= n`, and a canonical message, every returned entry value is that
  message. Thus the entire wrong-or-none event is exactly the no-result
  event, without assuming a completed trace.
- If the initial message is conforming, a no-result entry has consumed
  **all** of its query budget. There is no uncharged computation-fuel failure
  or hidden early-search exit on this domain.

Representative checked endpoints:

```text
Cryptopals.PaddingSourceSingle.search_spec
Cryptopals.PaddingSourceSingle.geometry_complete
Cryptopals.PaddingSourceSingle.absent_or_geometry
Cryptopals.PaddingSourceController.run_spec
Cryptopals.PaddingSourceController.entry_accounting
Cryptopals.PaddingSourceController.entry_execution
Cryptopals.PaddingSourceController.entry_recovers
Cryptopals.PaddingSourceController.entry_wrong_or_none_iff
Cryptopals.PaddingSourceController.entry_geometry
Cryptopals.PaddingSourceController.entry_absent_exhausts
```

Secret-message variables occur only in correctness statements and their
oracle contracts. They are not parameters of `search`, `choose`, `run` or
`enter`. Actual-domain admissions, all rejected calls, no-result outcomes and
finite query limits remain visible.

## Boundary and next proof

This closes the missing source-controller construction. It does **not** show
that the selected native two-million-query limit suffices, that a nonempty
band contains an accepted response, or that singleton convergence occurs
before any particular limit. The old coarse-domain reflection counterexample
still applies to a universal convergence claim on only `3B <= n`.

R47-C2 must now establish convergence/full exhaustion probability for the
actual byte-width and selected configuration, with a justified finite cap
and the actual dependence law. Consecutive multiplier probes are
deterministic; they are not independent uniform samples. Only then may
R47-C3 compose RSA, all blinding and bytes and accept 47 followed by 48.

## Retained evidence

Lean 4.35.0-rc3 freshly checks both new sources and the 57-name standard-axiom
audit under internal and Windows Job caps of 2048 MiB. Largest final Job
peak: 929.621 MiB. Source/import hashes, compiler records, failed development
checks, exact failed source snapshots and memory measurements are retained.
Only the allowed standard axioms occur. No placeholders, custom axioms or
`native_decide` are used.

Receipt: `docs/benchmarks/padding-controller47-entry-math-proofs.json`.
No native protocol source changed or ran; the six delegated file hashes
remain unchanged. The published combined baseline remains 8691 pending
the separate full fresh-build gate.

```text
python -X utf8 outputs/research/mathematics/checkpoint_padding_controller47.py verify
```
