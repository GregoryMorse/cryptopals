# Binary elimination: mathematical loop proofs

This is task M09 in the [mathematical queue](MATHEMATICAL_GAPS.md).
The first two subgates are closed; the complete solver is still open.
The domain is unsigned packed integers and finite matrices over GF(2).
Dimensions are parameters; 128 and 2,176 are concrete widths.

## Subgates in order

| Subgate | Mathematical endpoint | State |
| --- | --- | --- |
| M09.1 | Exact packing/truncation, manual parity, transposition and nested row order. | **Closed:** 31 exact endpoints. |
| M09.2 | First qualifying pivot, its computed swap/XOR sweep, cleared and preserved columns, row space, kernel, provenance and counted work. | **Closed:** 70 exact endpoints. |
| M09.3 | Complete column controller and RREF/rank invariant, including masking, zero-row filtering, skipped columns, dependent rows and early completion. | **Next.** The pivot stage is proved; the full controller must produce the invariant without an assumed RREF output. |
| M09.4 | Free-column enumeration, actual packed vectors and acceptance of the generated complete kernel-basis certificate. | Open; reuse the existing abstract free-vector and rank/nullity theorems. |
| M09.5 | Highest-pivot helper termination, independence and span preservation. | Open; M08 already supplies the complete subset-XOR fallback. |

## New proof map

| Module | Exact endpoints | Contribution |
| --- | ---: | --- |
| [PackedMatrixSemantics](../lean/PackedMatrixSemantics.lean) | 21 | OR packing and unpacking agree exactly; packing unpacked bits gives reduction modulo `2^width`. Manual shift-and-mask parity equals the GF(2) dot product for arbitrary unsigned operands. Transposition preserves every cell. Nested lists equal row-major indexed lists, including zero dimensions. |
| [PackedRowConstruction64](../lean/PackedRowConstruction64.lean) | 10 | The existing complete 128-bit source rows instantiate transposition/manual parity. Output-major, candidate-minor list construction is exactly the modeled forced/residual row ordering, with the actual numeric index and empty-list branches. |
| [BinaryRowSpan](../lean/BinaryRowSpan.lean) | 15 | Distinct-target XOR and swaps preserve the exact row span. Every finite computed trace commutes with source-row combination; applying the same operations to identity coefficients gives its row provenance. Equal-coordinate swaps preserve the relevant column. |
| [BinaryPivotSweep](../lean/BinaryPivotSweep.lean) | 18 | The conditional sweep preserves the pivot, clears every visited nonpivot entry and retains zero entries. A zero pivot coordinate preserves a prior column. Its actual computed operation trace executes to that sweep and preserves kernel, span and provenance. At most one XOR is emitted per visited row. |
| [BinaryPivotSearch](../lean/BinaryPivotSearch.lean) | 19 | The exact first eligible row is the minimum qualifying index at or beyond the starting row. No result means every remaining entry is zero; exhausted searches are included. The counted search refines the loop. The computed swap/sweep stage has a unit pivot column, preserves prior zero-tail columns, and has at most `rows + 1` emitted operations. |
| [PackedPivotRefinement](../lean/PackedPivotRefinement.lean) | 18 | Packed integer XOR/swap, literal shift guards, first-row search and saved-pivot sweep refine the algebraic stage. Packed bounds, kernel, row span, computed provenance and cleared/prior column bits are preserved. |

## What the stage theorem does and does not assume

`BinaryPivotSearch.first_some_iff_minimum` characterizes the actual returned
row; a qualifying pivot is not supplied independently of the search.
`stage_trace_exec` derives the executed operations from the computed search
and conditional sweep. `stage_provenance_from` carries already tracked
source coefficients through the same computed trace.

`PackedPivotRefinement.saved_sweep_eq` proves exact integer equality for
the implementation's saved pivot value and the mathematically equivalent
current-pivot recurrence. This uses pivot immutability, not a supplied
successful elimination trace. `packed_stage_refines` then identifies the
integer result with the algebraic result. Its guard bridge covers the
literal right-shift, mask and equality-to-one expression.

Prior-column preservation has a local invariant: every unprocessed row
has zero in that prior pivot coordinate. The new stage preserves that
entire column. M09.3 must establish and maintain this invariant through the
whole column loop; the present proofs do not assume a complete RREF and
then claim to have verified that controller.

Packing, manual dot, row lists and transpose cover zero sizes. Search with
no remaining rows returns no pivot. A pivot stage requires a valid row and
column index; handling empty matrices and zero columns in the complete
solver remains part of M09.3.

## Verification

All 101 new endpoints have diagnostic-free direct compilation on Lean
4.35.0-rc3 with `-M 2048`. Their exact axiom audit and fresh dependency
builds are recorded in the [elimination receipt](benchmarks/binary-elimination-proofs.json)
and [aggregate mathematical receipt](benchmarks/mathematics-first-proofs.json).
The gate permits only `propext`, `Quot.sound` and `Classical.choice`.

No native runtime implementation or protocol distribution is claimed here.
The remaining work is the three explicit mathematical subgates above.

## Next controller invariant

The next state should retain the matrix, the number of selected pivot rows,
the increasing pivot-column list, and coefficients expressing each current
row in the original input rows. After visiting the first `c` columns:

- The pivot list has length `rank`; its columns are distinct and below `c`.
- Every selected pivot column is the corresponding unit column in the
  entire current matrix, including its unprocessed rows.
- Every row at or beyond `rank` is zero in every column below `c`.
- Row span and source-row combinations agree with the original input.

The proved stage supplies each nonempty-search update. The exact empty-search
theorem supplies the skipped-column branch. At full column coverage, or
when all rows have pivots, the remaining coefficient rows are zero and the
unit minor determines the exact rank.

Keep the number of **pivotable** columns separate from total matrix width.
Homogeneous systems use the full width; the later affine solver uses its
coefficient width while retaining one additional right-hand-side column.
This lets M10 reuse the controller and its provenance proof, while checking
inconsistent terminal rows explicitly. Input width masking and removal of
zero rows must preserve span and keep each retained row's original index;
they are not an assumed preprocessing certificate.
