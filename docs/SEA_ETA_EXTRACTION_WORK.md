# Complete eta extraction work

**A6d.2e.2c.1** closes the complete extraction helper for its stated
well-allocated input domain. The parent Newton/extraction and eta-generator gates are closed; complete
SEA costs remain open. Both priced Newton loops are closed in [83 endpoints](SEA_ETA_NEWTON_LOOPS.md); actual-input composition is closed in [122 further endpoints](SEA_ETA_NEWTON_COMPOSITION.md), completing parent **2c**.

The reference is `Python/Set8/eta_modular.py::_extract_j_rows` and the C#
`ExtractJRows` method, together with their actually computed j basis.
This work is pure mathematics.

## Exact proof contracts

| Module | Endpoints | Contract |
| --- | ---: | --- |
| `SEAEtaResidualScan` | 12 | Eager accepted/rejected scans, exact first nonzero, rejecting-cell payment and skipped suffixes. |
| `SEAEtaExtractionLoop` | 18 | Complete signed degree stream, exact writes, triangular count and cleared pole cells. |
| `SEAEtaExtractionBounds` | 12 | Every reached input-derived residual/coefficient bound; raw highest pivot and canonical later pivots. |
| `SEAEtaExtractionSemantics` | 4 | Every source prefix refines the existing triangular solve at all retained cells. |
| `SEAEtaExtractionBasis` | 9 | Actually computed basis dimensions, raw leading ones, heights and integer/composite-ring formal coefficients. |
| `SEAEtaExtractionRowWork` | 18 | Copy/allocation, every degree, final scan, complete costs and exact failure position. |
| `SEAEtaExtractionRowCorrectness` | 7 | Acceptance iff retained polynomial representability; exact coefficient recovery and finite certificates. |
| `SEAEtaExtractionRows` | 10 | Complete outer-loop cost and exact first-failure work, including all prior rows and no subsequent processing. |
| `SEAEtaExtractionPrepared` | 6 | One basis preparation plus the complete extractor, with computed bounds, finite certificates and recovery. |

These **96 endpoints** all compile directly with zero diagnostics at
2048 MiB. They use Lean 4.35.0-rc3. Registered compilation and the combined
current-source axiom audit pass. The subsequent Newton-kernel extension
retains all preceding 6,809 names
and passes **7,531 exact endpoints** across **3,011 local source/audit
modules**, with **3,018 matching main pins** and standard axioms only. All
**75 focused receipts** are current. See [the exact proof receipt](benchmarks/sea-eta-extraction-work-proofs.json).

## Bounds and source control

For incoming integer height R and basis height B, the residual after k
degrees has at most `R+k*(B+1)` bits. Distinct inner indices touch distinct
cells, so height increases once per degree. For a modular context, the
first degree canonicalizes every residual cell, but its saved pivot remains
raw. The highest emitted coefficient equals the original first cell;
later emitted coefficients are canonical. Composite rings require no field
assumption for this unit-diagonal solve.

After s degrees, the exact update count U satisfies

```
2*U + s*(s-1) = 2*s*P,       s <= P.
```

If the first failed residual is cell j of row i, exactly `i+1` rows have
been processed and exactly `i*P+j+1` residual cells checked. Every preceding
row remains paid, including its append. Appending allows copying all
existing row references; the bound does not assume an amortized constant
container operation. Copying, zero allocation, signed degree decrement,
repeated inner indices, final failed guards, raw arithmetic and normalization
are included. The rejected cell itself is paid, and later rows are not run.

The basis bound is derived from original precision and maximum degree via
`SEAEtaJBasisWork`. Its dimensions and raw leading one are proved from the
actual computation. The complete prepared-call theorem charges that basis
once and composes it with all extraction work. No computed answer, output
height, successful residual test or coefficient table is a cost premise.

## Finite-series meaning

Every priced residual prefix maps to the existing `extractedPrefix`
triangular recurrence. The completed integer and composite-ring helper
accepts exactly when a degree-bounded polynomial represents all retained
cells. When such a representation exists, it recovers its coefficients.
Acceptance also constructs the finite representation from actual output.

This is a finite-series result. A finite residual check alone does not prove
global modularity or identify an isogeny kernel. The subsequent [122-endpoint actual-input composition](SEA_ETA_NEWTON_COMPOSITION.md)
discharges representation from the established eta norm and Newton
mathematics, completing that obligation.

## Native validation

Run `python scripts/check_sea_eta_extraction.py`.

The literal offline matrix passes **147 calls per language**: 99 complete
extractor calls and 48 separate basis calls. Independent repeated products
check computed basis coefficients. Tests cover integers, moduli 4, 9 and
101, empty matrices, full-precision triangular interpolation, unreduced
highest pivots and first/middle/last rejected rows.

Per language it checks 172 separate powers, 3,029 writes, 1,026 residual
cells and 143 processed rows. There are 36 deliberate rejections and 36
unvisited later rows. Raw arithmetic reaches 199 bits. Generated complete
extractor work is 27,087,767 units for Python and 27,571,960 for C#, each
below the original-input allowance 136,333,192,376,854. These are arithmetic
model units, not wall-clock measurements. The costs include every completed
row and all work through the rejecting cell of the final row.

The checker and exact endpoints are integrated into the standard application
and mathematics checks. Stable replay, all 11 audit-configuration tests and
owned lint/format pass. The combined audit retains every preceding name.
The [native receipt](benchmarks/sea-eta-extraction-checks.json) pins all
observed host and proof sources.

## Remaining ordered mathematics

1. **A6d.2e.2c.2a kernels are closed in [59 endpoints](SEA_ETA_NEWTON_WORK.md).**
   **2c.2b** is also closed in [83 complete-loop endpoints](SEA_ETA_NEWTON_LOOPS.md): generated products, stage/outer controls, integer acceptance and composite recovery from mathematical recurrences.
2. **A6d.2e.2c.3 is closed in [122 endpoints](SEA_ETA_NEWTON_COMPOSITION.md):** actual weighted sums, computed basis, both recovery orders and complete costs, every retained residual and exact returned arrays.
3. **2d is closed in [142 endpoints](SEA_ETA_GENERATOR_WORK.md):** whole-generator validation/rejection, final trimming, reversal and metadata.
4. Elkies, Atkin and complete SEA controller/fallback costs, then actual
   auxiliary-prime/degree bounds and the supported final asymptotic.

## Current Elkies continuation

Scalar partials **A6d.2e.3a** are closed in [148 endpoints](SEA_ELKIES_COST_WORK.md):
all raw/reduced scalar routes, complete original-input costs, general-ring
iterated derivatives and actual eta caller/native bounds.
The complete target, Elkies and SEA cost gates remain open.

Scalar inverse/division and literal tangent operation bodies **3b.1** are
now closed in [73 endpoints](SEA_FIELD_TANGENT_WORK.md). Quotient-polynomial
bodies, complete sparse tangent/quotient partials and all target-program
cost compositions remain the next **3b.2** boundary.
