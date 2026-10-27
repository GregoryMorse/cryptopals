# Binary elimination: mathematical loop proofs

This is task M09 in the [mathematical queue](MATHEMATICAL_GAPS.md).
All five mathematical subgates are closed: 371 exact endpoints.
The domain is unsigned packed integers and finite matrices over GF(2).
Dimensions are parameters; 128 and 2,176 are concrete widths.

## Subgates in order

| Subgate | Mathematical endpoint | State |
| --- | --- | --- |
| M09.1 | Exact packing/truncation, manual parity, transposition and nested row order. | **Closed:** 31 exact endpoints. |
| M09.2 | First qualifying pivot, its computed swap/XOR sweep, cleared and preserved columns, row space, kernel, provenance and counted work. | **Closed:** 70 exact endpoints. |
| M09.3 | Complete column controller and RREF/rank invariant, including masking, zero-row filtering, skipped columns, dependent rows and early completion. | **Closed:** 108 exact endpoints. The computed packed result has the original rank and bounded original-row provenance; no preprocessing or RREF certificate is supplied. |
| M09.4 | Free-column enumeration, actual packed vectors and acceptance of the generated complete kernel-basis certificate. | **Closed:** 79 exact endpoints. The actual scan/OR loop returns a complete independent kernel basis. Provenance replays as exact integers; the finite-array checker is sound for basis and rank, and the generated data and exported shape/range guards accept. |
| M09.5 | Highest-pivot helper termination, independence and span preservation. | **Closed:** 83 exact audited endpoints. Includes exact descending output, counted work and the paired original-input selector. |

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
| [BinaryFreeColumns](../lean/BinaryFreeColumns.lean) | 12 | The exact ordered nonpivot scan is duplicate-free, covers every nonpivot coordinate and derives rank plus nullity equals width. Empty/full pivot sets and zero width are included. |
| [PackedFreeVector](../lean/PackedFreeVector.lean) | 8 | The literal free-bit initialization and conditional pivot-bit OR fold is bounded and equals the abstract `freeVector`, using derived pivot distinctness and free/pivot disjointness. |
| [ComputedBinaryKernel](../lean/ComputedBinaryKernel.lean) | 20 | The actual extracted vectors are bounded, nonzero, independent and span the original kernel. Their free-coordinate minor and original manual-dot equations hold. Output order/count, empty/full kernels and zero-rank unit vectors are proved. |
| [BinaryProvenanceReplay](../lean/BinaryProvenanceReplay.lean) | 7 | Original-row XOR recomputation unpacks to the generated linear combination and agrees with the existing low-bit loop. Width bounds make provenance replay exact integer equality. |
| [BinaryKernelCertificate](../lean/BinaryKernelCertificate.lean) | 10 | Executable finite-array checks cover bounds, distinctness, provenance, pivot/free minors and original manual equations. Acceptance proves the entire kernel basis and exact claimed rank; wrong count/provenance rejects. Exported shape and coordinate-range guards are proved. |
| [GeneratedBinaryCertificate](../lean/GeneratedBinaryCertificate.lean) | 22 | The actual computed certificate accepts on bounded input. The paired source scan, exported pivot/provenance prefixes and vector arrays match, with rank/nullity and a quadratic extraction bound. |
| [HighestBitElimination](../lean/HighestBitElimination.lean) | 12 | Matching highest bits cancel under XOR, strictly lowering the packed row and its nonzero highest index. Manual repeated-division bit length agrees with the positive bit-length index. Both branches of the split 128-bit leading-zero index calculation agree too. |
| [HighestPivotIndependence](../lean/HighestPivotIndependence.lean) | 10 | Distinct highest positions imply independence by the greatest active coefficient. Occupied dictionary keys are complete and duplicate-free; their ordered rows are independent, span the table and have its exact rank. |
| [HighestPivotReduction](../lean/HighestPivotReduction.lean) | 7 | Every sufficient counted execution is bounded and settled; its original-to-residue difference belongs to the table span. XOR count plus residual bit length never exceeds input bit length, giving at most `width` XORs. |
| [HighestPivotInsertion](../lean/HighestPivotInsertion.lean) | 9 | The empty table is valid; insertion preserves the highest-bit invariant. A settled nonzero residue lies outside the old span. Zero residue is equivalent to input span membership; original and reduced inputs extend that span identically. |
| [HighestPivotSourceLoop](../lean/HighestPivotSourceLoop.lean) | 4 | The literal unfuelled loop terminates by strictly decreasing packed row and equals every sufficiently fuelled counted execution. The returned residue and width-sized XOR bound follow; sufficient budgets give identical results. |
| [HighestPivotScan](../lean/HighestPivotScan.lean) | 15 | The actual masked scan preserves table validity and extends its span by each original input. The complete output is independent and has the original rank. Word-sized bounded inputs are unchanged by masking; empty input and zero width are included. |
| [HighestPivotPairedSelector](../lean/HighestPivotPairedSelector.lean) | 17 | Store reduced rows but retain original labelled pairs in input order. Their original signatures are independent and span the table. Early stopping preserves the count limit; enough original rank yields exactly that count, including seventeen. Returned pairs are an ordered input sublist. |
| [HighestPivotOutput](../lean/HighestPivotOutput.lean) | 9 | Actual returned lists have strictly descending highest positions, contain no zero, are independent and span precisely the original inputs. The complete scan uses at most `inputCount * width` XORs. |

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

All 288 endpoints have diagnostic-free direct compilation on Lean
4.35.0-rc3 with `-M 2048`. Their exact axiom audit and fresh dependency
builds are recorded in the [elimination receipt](benchmarks/binary-elimination-proofs.json)
and [aggregate mathematical receipt](benchmarks/mathematics-first-proofs.json).
The gate permits only `propext`, `Quot.sound` and `Classical.choice`.

No native runtime implementation or protocol distribution is claimed here.
The remaining work is M09.5 above.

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

## Computed kernel and generated certificate

`ComputedBinaryKernel.basis_spans_kernel` identifies the actual packed
extraction with the original kernel. Independence, nonzero vectors, their
free-coordinate identity minor and all original manual-dot equations are
proved. The paired outer scan preserves the exact free-column/vector order.
The vector list is empty exactly at full rank; zero rank produces ordinary
unit vectors, and zero width produces an empty list.

`GeneratedBinaryCertificate.complete_generated_basis` composes the computed
data with accepting finite certificate checks. Original input rows must be
unsigned and below `2^width`, matching the certificate checker's input
domain. Rank, RREF, basis vectors and provenance are all computed; none is
supplied as a successful-output premise. Pivot/provenance exports are
exactly the first `rank` rows of their computed arrays. The source extraction
performs at most `width^2` pivot-row tests.

`BinaryKernelCertificate.check_sound` and `checked_rank_exact` establish
soundness for any accepted data in the typed finite-array interface.
Arity and coordinate ranges are explicit in that interface; the generated
exports also pass their list-length/range guards. The core executes finite
loops for the remaining bounds, distinctness, integer provenance replay,
both minors and original equations. This is the mathematical checker and
generated-output route, not a claim about parsing arbitrary malformed raw
lists or native language/runtime internals.

## Highest-pivot dictionary and original paired inputs

`HighestPivotSourceLoop.loop_eq_reduce` identifies the actual unfuelled
highest-bit recurrence with its counted execution. A successful XOR always
cancels the current highest bit. Thus the proof derives termination and a
width-sized bound; it does not assume a successful trace or hide a fuel
exhaustion case. Manual repeated division proves the positive bit-length
formula. The C# high/low 64-bit branches use the same mathematical index,
with leading zeros defined by the bounded word's bit length.

`HighestPivotInsertion.residue_zero_iff_member` proves the dictionary test
decides span membership. `HighestPivotOutput.complete_helper` composes the
whole masked input scan with the exact returned list: independence, original
span, exact rank and at most `inputCount * width` XORs. The key list is the
occupied finite index range in reverse order, so the output matches sorting
occupied pivot positions descending. Widths zero, 128 and 2,176 are instances
of the same theorems. XOR counts are mathematical loop units, not a model
of a runtime library's arbitrary-precision cost.

The paired fast selector needs a separate invariant. Its table stores a
reduced signature while its selected list stores the **original labelled
input and original signature**. These are generally different integers.
`HighestPivotPairedSelector.selected_originals_independent` proves
independence of the originals; `selected_originals_span` proves they span
the reduced table. `selected_window` returns exactly seventeen original
pairs in their input order when the available signature rank is at least
seventeen. This is a generic finite linear-algebra theorem. It supplies no
cryptographic distribution or protocol-success assumption. M08's complete
subset-XOR fallback remains available separately.

The eight new sources compile without diagnostics under `-M 2048`. The
combined audit passes 5,896 exact endpoints across 2281 local modules;
all 2288 current input hashes match. Only `propext`, `Quot.sound` and
`Classical.choice` occur. Each new target and family query uses `-M 2048`.
M10 is also closed; see [the complete affine solver map](AFFINE_SOLVER_LOOPS.md).
M11 and M12 are also closed; see [the table/root map](BOUNDED_GROUP_TABLES.md)
and [the limb arithmetic map](LIMB_ARITHMETIC_LOOPS.md).
