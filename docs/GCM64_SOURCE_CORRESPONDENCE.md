# Challenge 64 source correspondence

This records the algorithmic Python/C# to Lean mapping for F19-T4. The full
normalized mathematics is proved in `GCM64CertifiedByteResult64.lean`; this
review does not claim an AST-level proof of either host language.

## Pinned source

LF-normalized SHA-256:

| Source | Hash |
| --- | --- |
| `Python/Set8/Solution8_64.py` | `df2f98369f984f3472fa500a536b4ed1377629e416743d8aefdccaf775d6a1d1` |
| `CSharp/Set8/Solution8_64.cs` | `4999f122e0c11ebe352cef60a1e12c54d2074fffef9a4b3ae7597c28df4238d2` |
| `Python/Set8/binary_matrix.py` | `31ddc922334b3311286d939a53275074a20bdd83a5d1e4e44f651456e885d70d` |
| `CSharp/Set8/BinaryMatrix.cs` | `7bb0f423617ad96ee9df0f4babf8838ee9d0158f5c64727412ee24d7d2b66f14` |

## Mapping

1. `variable_maps`, `MapForTweak` and the binary-matrix dot routes construct
   the 2,176 power-major edit columns. The exact every-bit source-map theorem
   is in `GCM64SourceMapDotJoin64`; the finite parity observation is in
   `GCM64PackedBoolean64`.
2. `TruncatedTagOracle.accepts_tweak` caches XOR effects. The Lean
   `GCM64MemoizedEffect64` and `GCM64MemoizedRecovery64` results establish its
   Boolean predicate after any finite hit, miss or cache-clear history.
3. Python `_select_progress_window` (line 228) and C#
   `SelectProgressWindow` (line 252) first try the preferred forced prefix,
   then the 16-row fallback. Both call a validator that checks window width,
   edit bounds, all forced equations and independence of the remaining
   signatures. Those are the four `GCM64OptimizedSelection.Valid` clauses.
   `GCM64CertifiedWindowController64` proves the result for **any** selector
   satisfying them; identical row order is unnecessary. The Lean
   `checkedSelector` constructs one such selector for every active state.
4. Python `_accepted_tweak` (line 261) and C# `Accepted` (line 394) start at
   nonzero Gray-code index 1. A validated window has `remaining + 1` entries,
   so its first scan is the entire certified subspace. `scan_correct` proves
   that an accepted, rank-improving edit appears in that first scan; the
   source's extra starting-offset loop is therefore unreachable on a valid
   window. The observed query count is at most 131,071 per active round.
5. Python `recover_authentication_key` (line 402) and C# `Recover` (line 503)
   canonicalize the current row basis, append the unforced suffix of the
   accepted edit, and stop when the remaining key dimension is at most one.
   `GCM64CertifiedWindowController64` proves exact recovery, at most 127
   rounds and 16,646,018 observations for this transition. The source
   rank-127 probe and full-rank zero answer match the terminal model.
6. Python `_apply_tweak` (line 301) and C# `ApplyTweak` (line 461) XOR the
   same 17 distinct 16-byte blocks. `GCM64ByteArrayFieldJoin64` proves the
   per-byte update's field effect; `GCM64CertifiedByteResult64` proves the
   resulting packet changes and retains the projected tag under the full
   GHASH recurrence. The final host `authenticate` call is an independent
   concrete packet check.

The source completion predicates now accept rank 127 **or** 128. Both are
valid terminal dimensions; requiring exactly 127 rejected a successful
full-rank recovery.

## Validation and remaining gate

- Lean 4.35.0-rc3 compiled the exact result and audit at `-M 2048`; the
  fifteen audited declarations use only standard Lean axioms. Receipt:
  `benchmarks/gcm64-certified-byte-result64-proofs.json`.
- Eight targeted Python selector, scan and terminal-probe cases passed.
- The C# boundary-window command passed; the C# project built with zero
  warnings and errors. Python source syntax parsing passed.

**Still open:** Show that the host preferred/fallback selection routines
always return a validated window on every admitted state, or give an
equivalent source-level totality certificate. Their runtime validators prove
soundness of any returned window, while the current Lean existence proof
constructs the corresponding selector in the normalized model. A full
Python/C# end-to-end run was not repeated in this review. F19-T4 stays open
until that totality and controller correspondence is discharged.
