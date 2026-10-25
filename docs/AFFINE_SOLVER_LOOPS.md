# Affine binary solver: mathematical loop proofs

This is M10 in the [mathematical queue](MATHEMATICAL_GAPS.md).
All three mathematical subgates are closed: **115 exact audited endpoints**
in eleven modules.

The domain is arbitrary unsigned packed integers, nonnegative widths and
finite arrays whose equation/value arities agree. Coefficients are masked
to their requested width, and RHS values are reduced modulo two. Native
list parsing, runtime/library internals and protocol interpretation remain
separate from this mathematical program.

## Proof map

| Module | Endpoints | Mathematical contribution |
| --- | ---: | --- |
| [BinaryAffineSemantics](../lean/BinaryAffineSemantics.lean) | 14 | Coefficient/RHS projection and reconstruction, exact affine-to-homogeneous equivalence using `(x,1)`, identical solution sets through every computed row operation, identical RHS operations, and homogeneous coefficient-kernel projection using `(x,0)`. |
| [PackedAffineInput](../lean/PackedAffineInput.lean) | 14 | Literal coefficient mask, RHS parity/shift/OR, bounded augmented integer and exact coefficient/RHS bits. The actual nonzero augmented-row filter preserves precisely every original equation. Zero coefficient width retains the constant RHS equation. |
| [PackedAffineController](../lean/PackedAffineController.lean) | 13 | Complete packed controller with total width `columns+1` and only `columns` pivotable coordinates. Derive the RREF prefix, exact original coefficient rank, every original solution, zero coefficient tails, no RHS pivot, and counted controller work. |
| [BinaryAffineReadout](../lean/BinaryAffineReadout.lean) | 10 | Computed unit pivot minor and independent pivot positions. The RHS-weighted pivot vector solves all active rows. Zero-coefficient rows are exactly the tail rows; consistency is equivalent to solvability. Characterize the entire affine coset. |
| [PackedAffineParticular](../lean/PackedAffineParticular.lean) | 7 | Actual conditional pivot-bit OR fold starting at zero is bounded and equals the RHS-weighted vector. It uses exactly the computed pivot-row prefix and at most one visit per pivot. |
| [PackedAffineSolver](../lean/PackedAffineSolver.lean) | 11 | Literal terminal contradiction scan rejects iff no solution exists. Acceptance identifies the actual computed integer, proves its width bound and every original equation, and characterizes all solutions by the original homogeneous kernel. |
| [PackedAffineKernel](../lean/PackedAffineKernel.lean) | 12 | Actual pivot list, ordered free scan and pivot-row prefix generate the source free-bit/pivot-bit OR vectors. They are bounded, independent and span the complete original coefficient kernel; rank plus nullity is the coefficient width. The RHS is neither a pivot nor a free variable. |
| [PackedAffineComplete](../lean/PackedAffineComplete.lean) | 11 | Every binary vector has an exact bounded integer encoding. The solver returns a value iff a bounded solution exists. Every bounded integer solution is exactly the particular XOR a subset of the actual returned basis list. A unique bounded system produces its unique computed answer. |
| [PackedAffineUnique65](../lean/PackedAffineUnique65.lean) | 9 | Exact output-major/input-minor 17-by-128 equation order and count. The existing Moore/full-rank theorem proves that the computed solver accepts every target and returns its unique 2,176-bit integer. Actual selected-bit decoding returns the exact unique seventeen edit words. |
| [PackedAffineLength65](../lean/PackedAffineLength65.lean) | 5 | The actual Python/C# old/new byte-length and chunk loops give the affine target. Their manual edit-block byte-reversal routes agree and decode back to the computed words. Compose both routes with the actual successful unique solver output. |
| [PackedAffineWork](../lean/PackedAffineWork.lean) | 9 | Complete polynomial loop-visit bound and extraction/preparation bounds. Five kernel controls check contradictory/redundant constants, no equations, inconsistent duplicates and coefficient/RHS masking. |

M10.1 contributes 41 endpoints; M10.2 contributes 60, including work and
controls; M10.3 contributes 14. No successful rank, RREF, particular vector,
solution trace or accepted certificate is supplied to the computed route.

## Why the rejection proof is complete

For binary rows, `A*x=b` holds exactly when the augmented row annihilates
`(x,1)`. The already-proved homogeneous kernel preservation therefore
transports every original affine solution through masking/filtering and
the complete row-operation trace. A separate `(x,0)` argument transports
the coefficient kernel and gives the exact original rank.

Only coefficient columns may become pivots. At termination, every remaining
row has all coefficient coordinates zero. A nonzero RHS there is an
impossible constant equation. Conversely, if every such RHS is zero, the
actual OR-fold particular vector satisfies all pivot rows by their unit
minor and satisfies every remaining row. Thus rejection is equivalent to
unsatisfiability; checking a proposed successful solution is insufficient
and is not used as a replacement for this argument.

The homogeneous vectors come from the augmented result itself. Projecting
its pivot list to coefficient coordinates preserves the exact list, and
the original ordered free-column scan is reused. The existing manual OR
construction and free-coordinate minor prove independence and complete
kernel spanning. `PackedAffineComplete.all_packed_solutions` gives the
exact finite subset-XOR characterization, including deficient and full
rank and zero-dimensional systems.

## The complete 2,176-bit instance

`PackedAffineUnique65.computed_unique` composes the generic solver with the
existing full Moore-system uniqueness theorem. The rows are exactly the
seventeen output coordinates, each followed by all 128 input-bit basis
coordinates. Their flattened numeric index is the actual nested-loop
index. Every target has a solution, so the computed solver cannot reject.
The actual answer is unique among all integers below `2^2176`.

The selected-bit edit decoder is exact for that computed answer:
repacking its seventeen decoded 128-bit words returns the same integer.
Those words give exactly the requested packed row map. This discharges the
computation-to-uniqueness connection rather than restating an abstract
existence theorem or checking an independently supplied candidate.

`PackedAffineLength65.computed_length_equations` supplies the target from
the existing exact byte/chunk length-difference theorems in both source
variants. It returns the actual successful integer and its unique words,
and proves both manual byte-reversal block routes decode to those words.
This is finite-field, bit/byte and linear-algebra composition. It asserts
no authentication decision, rejected packet fixture, fallback, oracle call
or cryptographic recovery probability; those remain in the delegated
mixed parent rows.

## Finite work and verification

For `r` original equations and coefficient width `c`, the counted loop
visits are at most

```text
(2*c + 2)*r + c^2 + 3*c
```

This includes input preparation, visited elimination columns and
search/sweep rows, the terminal contradiction scan, particular pivot
visits, the free-coordinate scan and inner kernel pivot tests. Rejection
can only skip the later work. These are mathematical loop units; no claim
about a library's arbitrary-precision bit cost or measured runtime follows.

All eleven new sources compile without diagnostics on Lean 4.35.0-rc3
with `-M 2048`. The combined audit passes **2,342 exact endpoints**
across **901 local modules**, with all **908 current input hashes**
matching. Only `propext`, `Quot.sound` and `Classical.choice` occur.
Each new source/audit target and each family query use `-M 2048`;
retained dependency caps are unchanged. After this gate, M11 connects finite
coordinate/group-table computations to the already-proved bounded search;
M12 connects limb/carry arithmetic to its proved subtraction interval.

See the [exact affine receipt](benchmarks/affine-solver-proofs.json) and
[combined mathematics receipt](benchmarks/mathematics-first-proofs.json).
