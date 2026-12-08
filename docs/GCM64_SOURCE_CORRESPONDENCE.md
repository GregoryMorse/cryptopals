# Challenge 64 source correspondence

This records the algorithmic Python/C# to Lean mapping for F19-T4. The full
normalized mathematics is proved in `GCM64CertifiedByteResult64.lean`; this
review does not claim an AST-level proof of either host language.

## Pinned source

LF-normalized SHA-256:

| Source | Hash |
| --- | --- |
| `Python/Set8/Solution8_64.py` | `91ca0ddb1344e334bc6d3591412ccff3fe14e3144f364d5e32edd23530c14e0a` |
| `CSharp/Set8/Solution8_64.cs` | `bdf6cc4b306537ba238e60201f6560a7bfcc58d1fd2be9387ab39f017f848004` |
| `Python/Set8/binary_matrix.py` | `4796f0bf1500e0380de74aadde55e3f64ba4c6fe339f65f087a3982cfe5184f0` |
| `CSharp/Set8/BinaryMatrix.cs` | `312bd9d6b8113b754881752b89979b2429dbd49dff1c1e3005d3fa3977db0b0e` |

All four source hashes were refreshed on 2026-12-08. The older
hashes in `benchmarks/gcm64-source-result-join64.json` pin the historical
2026-11-27 source snapshot, not the current files. The intervening source
diff from commit `7fa88847` to the current tree adds a selectable list-based
delta cache and a manual explicit-span reference/check. The existing default
dictionary cache, selector and recovery branches are otherwise unchanged.
The binary-matrix sources add an opt-in `manual_dot` certificate check; their
default dot and basis-certificate logic is unchanged.
The challenge-64 public route still constructs `TruncatedTagOracle` with its
default `manual_cache=False`; the manual branch is opt-in. The manual span
function is used in the boundary check, while the production selector still
uses the original fast span routine. This source-diff review preserves the
default-route mapping below; it does not extend the zero-failure theorem to
an unchecked implementation route.

## Mapping

1. `variable_maps`, `MapForTweak` and the binary-matrix dot routes construct
   the 2,176 power-major edit columns. The exact every-bit source-map theorem
   is in `GCM64SourceMapDotJoin64`; the finite parity observation is in
   `GCM64PackedBoolean64`.
2. `TruncatedTagOracle.accepts_tweak` caches XOR effects. The Lean
   `GCM64MemoizedEffect64` and `GCM64MemoizedRecovery64` results establish its
   Boolean predicate after any finite hit, miss or cache-clear history.
3. Python `_select_progress_window` (line 247) and C#
   `SelectProgressWindow` (line 299) first try the preferred forced prefix,
   then the 16-row fallback. Both call a validator that checks window width,
   edit bounds, all forced equations and independence of the remaining
   signatures. Those are the four `GCM64OptimizedSelection.Valid` clauses.
   `GCM64CertifiedWindowController64` proves the result for **any** selector
   satisfying them; identical row order is unnecessary. The Lean
   `checkedSelector` constructs one such selector for every active state.
4. Python `_accepted_tweak` (line 280) and C# `Accepted` (line 444) start at
   nonzero Gray-code index 1. A validated window has `remaining + 1` entries,
   so its first scan is the entire certified subspace. `scan_correct` proves
   that an accepted, rank-improving edit appears in that first scan; the
   source's extra starting-offset loop is therefore unreachable on a valid
   window. The observed query count is at most 131,071 per active round.
5. Python `recover_authentication_key` (line 435) and C# `Recover` (line 553)
   canonicalize the current row basis, append the unforced suffix of the
   accepted edit, and stop when the remaining key dimension is at most one.
   `GCM64CertifiedWindowController64` proves exact recovery, at most 127
   rounds and 16,646,018 observations for this transition. The source
   rank-127 probe and full-rank zero answer match the terminal model.
6. Python `_apply_tweak` (line 320) and C# `ApplyTweak` (line 511) XOR the
   same 17 distinct 16-byte blocks. `GCM64ByteArrayFieldJoin64` proves the
   per-byte update's field effect; `GCM64CertifiedByteResult64` proves the
   resulting packet changes and retains the projected tag under the full
   GHASH recurrence. The final host `authenticate` call is an independent
   concrete packet check.

The source completion predicates now accept rank 127 **or** 128. Both are
valid terminal dimensions; requiring exactly 127 rejected a successful
full-rank recovery.

The hosts keep the appended `knowledge` list and recompute an independent
basis when needed; the Lean controller stores a canonical basis after each
accepted suffix. These lists need not be equal. The checked
`GCM64KnowledgeKernelBridge` proves that raw append on the host side and
canonical append on the controller side preserve equal solution kernels and
candidate counts for any shared sequence of accepted edits. Establishing
that the two source routes select corresponding edits is a separate host
refinement step; list equality is not used as a premise. The checked
`GCM64HostSuffixRowEquality` now identifies every visible 128-bit source map
row with the controller's `assembledRow`, proves the entire appended suffix
list equal, and lifts the kernel/count invariant to that literal row update.
`GCM64ParametricRecovery` removes any need for the source to choose the same
window as Lean's deterministic `select`: every policy returning a `Window`
with the checked `Valid` certificate has exact recovery, at most 127 rounds,
at most 16,646,018 observations, and an empty bad event under the exact
oracle law. The source review above must still establish that the Python/C#
selector's returned proposal satisfies that certificate at each active state.

## All-state source selector argument

This is an algorithmic review of the pinned host source, using the checked
Lean primitives above. It does not formalize Python or C# syntax.

1. At a loop head, the source condition gives row rank below 127. The manual
   highest-pivot `independent_rows`/`Independent` routines preserve row span;
   the manual RREF `nullspace`/`Nullspace128` routines produce its complete
   kernel, so the candidate count is at least two. The checked
   `HighestPivotOutput` and `ComputedBinaryKernel` results cover those
   algorithms. `preference_matches_source` places the first forced count
   between 16 and 31, inclusive.
2. At forced count 16, `base_input_rank` proves that the residual signatures
   of the computed homogeneous basis span at least 17 dimensions. The
   `len(basis) < width` guard is therefore false. The Python and C# fast
   loops both reduce each signature against a highest-bit pivot table,
   retain the original basis tweak on a new pivot, and stop at width 17.
   This is `HighestPivotPairedSelector.select`; `selected_count_eq_limit`
   and `fast_full_of_rank` prove that this loop returns 17 entries before
   exhaustion. Its explicit-span fallback is unreachable at forced count
   16. No independence assumption is supplied by the caller.
3. `fast_valid_of_length` proves the 17 returned tweaks are nonzero and
   bounded, satisfy every forced equation, and have independent residual
   signatures. `GCM64SourceMapDotJoin64` identifies the source's two ways
   of computing each signature, so the additional equality check passes.
   Thus every Python `_certify_progress_window` / C#
   `CertifyProgressWindow` guard passes on this fallback. Homogeneous RREF
   cannot report inconsistency; its pivot provenance and free-column minor
   satisfy the source certificate. A failed preferred window is caught and
   followed by this forced-16 branch. The two source routines therefore
   return a `Window` on every admitted active state.
4. Because the returned window has exactly `remaining + 1` entries, the
   source Gray-code scan uses one starting offset and visits each nonzero
   combination once. `scan_correct` proves one of them is accepted and
   strictly increases row rank. Source rank checks cannot fail on that edit;
   canonicalizing the new rows preserves the solution set. Every active
   iteration decreases the remaining key dimension. The zero- or one-
   dimensional terminal basis is handled by `terminal_correct` and the
   first-128-column probe theorem. `recover_correct`, `recover_resources`
   and `recover_valid_edit` give the exact key, at most 127 rounds and
   16,646,018 oracle observations, with a retained accepted nonzero edit.
5. The host byte mutations and final full-packet check instantiate the
   checked byte-array/field/GHASH join. The final authentication call is an
   additional execution check; the zero mathematical bad event is a
   consequence of the deterministic theorem on the admitted domain.

## Validation and disposition

- Lean 4.35.0-rc3 compiled the exact result and audit at `-M 2048`; the
  fifteen audited declarations use only standard Lean axioms. Receipt:
  `benchmarks/gcm64-certified-byte-result64-proofs.json`.
- The fifteen-name axiom audit was rerun on 2026-12-08 with
  `-M 2048 -DwarningAsError=true`, exit 0. The Lean source hashes still
  match that receipt; every named declaration reports only `propext`,
  `Classical.choice` and `Quot.sound`.
- Eight targeted Python selector, scan and terminal-probe cases passed.
- The C# boundary-window command passed; the C# project built with zero
  warnings and errors. Python source syntax parsing passed.
- Full Python and C# `8.64` runs each recovered
  `9e1b13854681f2f641daf1e1ecdc8563` in 74 rounds and 49,108 oracle
  queries, with a changed 2^17-block packet accepted by the independent
  full-packet authentication check.

The all-state argument above discharges the F19-T4 mathematical/source
correspondence at the algorithmic level requested for the host languages.
It relies on the pinned source implementing the named manual RREF, highest-
pivot, Gray-code and GHASH algorithms; it is not a byte-for-byte compiler or
AST verification of Python/C#. The full F19 mathematical result is ready for
its round receipt. Ordered acceptance still waits for its F18 predecessor
and the final source/name/build gate; those are distinct from a missing
challenge-64 mathematical theorem.
