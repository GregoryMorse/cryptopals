# Binary elimination: mathematical loop proofs

This is task M09 in the [mathematical queue](MATHEMATICAL_GAPS.md).
The first three subgates are closed; kernel extraction and the highest-pivot
helper remain open.
The domain is unsigned packed integers and finite matrices over GF(2).
Dimensions are parameters; 128 and 2,176 are concrete widths.

## Subgates in order

| Subgate | Mathematical endpoint | State |
| --- | --- | --- |
| M09.1 | Exact packing/truncation, manual parity, transposition and nested row order. | **Closed:** 31 exact endpoints. |
| M09.2 | First qualifying pivot, its computed swap/XOR sweep, cleared and preserved columns, row space, kernel, provenance and counted work. | **Closed:** 70 exact endpoints. |
| M09.3 | Complete column controller and RREF/rank invariant, including masking, zero-row filtering, skipped columns, dependent rows and early completion. | **Closed:** 108 exact endpoints. The computed packed result has the original rank and bounded original-row provenance; no preprocessing or RREF certificate is supplied. |
| M09.4 | Free-column enumeration, actual packed vectors and acceptance of the generated complete kernel-basis certificate. | **Next.** Reuse the computed RREF/rank/provenance and existing abstract free-vector and rank/nullity theorems. |
| M09.5 | Highest-pivot helper termination, independence and span preservation. | Open; M08 already supplies the complete subset-XOR fallback. |

## Proof map

| Module | Exact endpoints | Contribution |
| --- | ---: | --- |
| [PackedMatrixSemantics](../lean/PackedMatrixSemantics.lean) | 21 | OR packing and unpacking agree exactly; packing unpacked bits gives reduction modulo `2^width`. Manual shift-and-mask parity equals the GF(2) dot product for arbitrary unsigned operands. Transposition preserves every cell. Nested lists equal row-major indexed lists, including zero dimensions. |
| [PackedRowConstruction64](../lean/PackedRowConstruction64.lean) | 10 | The existing complete 128-bit source rows instantiate transposition/manual parity. Output-major, candidate-minor list construction is exactly the modeled forced/residual row ordering, with the actual numeric index and empty-list branches. |
| [BinaryRowSpan](../lean/BinaryRowSpan.lean) | 15 | Distinct-target XOR and swaps preserve the exact row span. Every finite computed trace commutes with source-row combination; applying the same operations to identity coefficients gives its row provenance. Equal-coordinate swaps preserve the relevant column. |
| [BinaryPivotSweep](../lean/BinaryPivotSweep.lean) | 18 | The conditional sweep preserves the pivot, clears every visited nonpivot entry and retains zero entries. A zero pivot coordinate preserves a prior column. Its actual computed operation trace executes to that sweep and preserves kernel, span and provenance. At most one XOR is emitted per visited row. |
| [BinaryPivotSearch](../lean/BinaryPivotSearch.lean) | 19 | The exact first eligible row is the minimum qualifying index at or beyond the starting row. No result means every remaining entry is zero; exhausted searches are included. The counted search refines the loop. The computed swap/sweep stage has a unit pivot column, preserves prior zero-tail columns, and has at most `rows + 1` emitted operations. |
| [PackedPivotRefinement](../lean/PackedPivotRefinement.lean) | 18 | Packed integer XOR/swap, literal shift guards, first-row search and saved-pivot sweep refine the algebraic stage. Packed bounds, kernel, row span, computed provenance and cleared/prior column bits are preserved. |
| [BinaryColumnController](../lean/BinaryColumnController.lean) | 20 | Finite column controller, computed pivot list and operation trace, skip/full/column-exhaustion branches, exact execution, row space/kernel/provenance and operation bounds. |
| [BinaryColumnInvariant](../lean/BinaryColumnInvariant.lean) | 13 | Initialize and preserve ordered pivots, global unit minor, leading zeros and zero unprocessed tails through actual searches, swaps and sweeps. Early full-row completion preserves the final invariant. |
| [BinaryColumnRank](../lean/BinaryColumnRank.lean) | 13 | Column projection commutes with every computed operation. Active rows have the same kernel and an onto row map, proving the computed pivot count is the original coefficient rank, including a separate unpivoted affine column. |
| [PackedColumnController](../lean/PackedColumnController.lean) | 15 | Integer controller refines the proved binary controller. It retains width bounds, RREF prefix, exact rank and computed trace, including empty budgets and rows. |
| [BinaryInputPreparation](../lean/BinaryInputPreparation.lean) | 21 | Literal width masking and zero-row filtering preserve span, kernel and rank. Retained original indices are injective; the actual source loop returns precisely the prepared rows and bounded one-bit provenance masks. |
| [BinaryControllerWork](../lean/BinaryControllerWork.lean) | 4 | Counted execution refines the controller and bounds visited columns, pivot-search tests and conditional sweep visits. |
| [CompleteBinaryController](../lean/CompleteBinaryController.lean) | 22 | Actual preparation and packed elimination compose into an RREF of the original rank with ordered unique pivots, zero remaining rows and bounded computed original-row provenance masks. Original span/kernel and finite work are preserved. |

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
entire column. `BinaryColumnInvariant` establishes and maintains this
invariant through the whole column loop, from an empty initial pivot list.
The final RREF is derived from that computation.

Packing, manual dot, row lists and transpose cover zero sizes. Search with
no remaining rows returns no pivot. A pivot stage requires a valid row and
column index. The complete controller handles empty matrices, zero columns,
zero budgets and early full-row completion without requiring such an index.

## Verification

All 209 endpoints have diagnostic-free direct compilation on Lean
4.35.0-rc3 with `-M 2048`. Their exact axiom audit and fresh dependency
builds are recorded in the [elimination receipt](benchmarks/binary-elimination-proofs.json)
and [aggregate mathematical receipt](benchmarks/mathematics-first-proofs.json).
The gate permits only `propext`, `Quot.sound` and `Classical.choice`.

No native runtime implementation or protocol distribution is claimed here.
The remaining work is M09.4 and M09.5 above.

## Derived controller invariant and rank

The state retains its matrix, increasing pivot list and computed elementary
operation trace. Rank is the pivot-list length. After the first `c` columns,
the proved invariant states:

- The pivot list has length `rank`; its columns are distinct and below `c`.
- Every selected pivot column is the corresponding unit column in the
  entire current matrix, including its unprocessed rows.
- Every row at or beyond `rank` is zero in every column below `c`.
- The computed trace gives exact row span, kernel and source provenance.

The proved stage supplies every nonempty-search update. The exact empty-search
theorem supplies the skipped-column branch. At full column coverage, or
when all rows have pivots, the remaining coefficient rows are zero and the
unit minor determines the exact rank. Active rows have the same kernel as
the whole coefficient matrix; surjectivity on their unit minor and
rank-nullity identify the computed pivot count with the original rank.

The number of **pivotable** columns is separate from total matrix width.
Homogeneous systems use the full width; the later affine solver uses its
coefficient width while retaining one additional right-hand-side column.
M10 can reuse this controller and provenance proof while checking
inconsistent terminal rows explicitly.

`BinaryInputPreparation` masks each original row and drops it exactly when
the masked integer is zero. Its retained-index list gives the actual
prepared row order and the exact original-index one-bit masks. The complete
controller applies its computed swaps/XORs to those masks. They remain
below `2^originalRowCount`, and their unpacked coefficients reconstruct
every returned row from the original input. Preparation is proved directly;
it is not a supplied certificate.

For width `w` and original row count `r`, the proved loop-unit bounds are
at most `w` visited columns, `2*w*r` pivot-search/sweep row visits, and
`w*(r+1)` emitted swaps/XORs. Row visits and elementary operations are
explicit mathematical units; these are not measured runtime or a claim
about arbitrary-precision runtime internals.

## Next: generated complete kernel basis

M09.4 must enumerate exactly the nonpivot columns, prove the packed
free-vector OR loop equals the existing abstract `freeVector`, and show
the actual generated homogeneous certificate accepts. The unit minor,
rank/nullity equation and original-row provenance now come from the
computed controller. Include empty/full kernels and zero dimensions.
M09.5 then closes the separate decreasing highest-pivot helper.
