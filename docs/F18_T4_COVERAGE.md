# Challenge 63 checked-route work coverage

Status: **F18-T4 open**. This document tracks the mathematical work bound
for the checked `PolynomialPostcondition63.factor` route on the nonzero,
six-coefficient challenge transcript. It does not transfer a bound from the
separate `GF128WordFullFactorization.factorWords` route.

## Checked result and accounted charge

`PolynomialCheckedRouteComposedWork63.checked_route_manual_result` proves
the division-free manual certificate returns the accepted checked pipeline
result. `chosen_checked_route_accounted` supplies its nonzero witness and
proves that the named charge is at most
`checkedRouteCap 6 4 = 2,544,555,595,493,540`. The Lean 4.35.0-rc3 module
and audit pass with `-M 2048`; the declared axioms are the standard Lean
`propext`, `Classical.choice`, and `Quot.sound` only.

`PolynomialCheckedRouteExtendedWork63.chosen_checked_route_extended`
adds the cached-DDF controller cells and a conservative charge for every
accepted certificate entry's two monic normalizations, six trims, two list
equality tests and two last-word walks. The added per-entry arithmetic uses
the source-shaped field inversion/multiplication bit charge. The accepted
degree budget bounds the number and length of entries. The extended charge
is at most `extendedCap 6 4 = 2,544,555,801,307,744` mixed units for the
same transcript. The module and exact-name axiom audit passed with Lean
4.35.0-rc3 at `-M 2048`; only the three standard axioms appear. Receipt:
`benchmarks/polynomial-checked-route-extended-work63-proofs.json`.

The checked pipeline's layer map/append and final entry map now have a
recursive execution trace. Its result matches the checked source, its cost
equals the named output-cell charge, and that charge is included in the
extended route sum. It costs at most three output cells per input polynomial
degree. Square-free, DDF and EDF internals remain outside this trace.
Receipt: benchmarks/polynomial-checked-pipeline-output-trace63-proofs.json.

The cached DDF loop has a result-preserving branch-sensitive trace that
jointly counts repeated source calls and controller/guard cells. Its terminal
factorDegrees append and branch are traced and bounded as well. The terminal
charge is summed over the exact checked square-free layers and added to the
route charge. For the six-coefficient degree-four transcript, the new
accounted mixed-unit cap is 2,544,555,801,307,804. This is still not a
whole-route bit-work bound. Receipts:
benchmarks/ddf-cached-loop-trace63-proofs.json and
benchmarks/polynomial-checked-route-terminal-work63-proofs.json.

The square-free source recursion now has one result-preserving trace
for its derivative/root primitives, candidate doubling/append cells, and
stable-sort cells. Its charge equals the sum of those three existing
components and is covered by the square-free aggregate cap. Yun extraction
and field-operation internals remain separate. Receipt:
benchmarks/squarefree-source-structural-trace63-proofs.json.

A second result-preserving Yun trace follows the same root recursion,
executes the source-equivalent emission path, and enumerates its initial
and per-round GCD and quotient calls. Its charge equals the seven named
Yun categories. Joined with the structural trace, root bit charge and
control calls, the whole square-free stage charge equals
coveredSquareFreeCharge and obeys coveredSquareFreeCap. The costed
GCD/division results are proved source-equivalent in dependencies but
are evaluated separately in this trace. The checked-pipeline operational
refinement remains open. Receipt:
benchmarks/squarefree-yun-execution-work63-proofs.json.

The checked EDF tree now has a result-preserving trace across selector
decisions, source quotient divisions, candidate counts, leaf append cells
and split controls. Lifting it across every cached-DDF bucket and
square-free layer returns monicRun, with charge exactly the named
selector-bit and source-EDF subtotals. The square-free trace feeds this
layer traversal, giving one joined stage result and degree-four charge
bound. DDF work, final sorting, certificate and byte framing remain
separate. Receipt:
benchmarks/polynomial-checked-factor-stages-trace63-proofs.json.

The composed source trace now feeds the costed square-free result into every
cached-DDF loop and then into the checked EDF trace. It returns `monicRun` and
its exact charge is the square-free charge, source DDF cells, checked DDF
controller cells and terminal cells, selector bits, and EDF work. A separate
permutation theorem reconciles the source's sorted square-free layers with
the checked ledger's unsorted layers. For the normalized checked entry, this
whole stage charge is proved no greater than `terminalExtendedCharge`.
This covers the named source cell/controller categories on the same
factorization traversal; DDF field-bit/XOR operation coverage, final sort,
certificate and byte framing still need a full operational join. The
mixed-unit cap is unchanged. Receipt:
`benchmarks/polynomial-checked-ddf-edf-execution-trace63-proofs.json`.

The DDF field-bit folds are now also proved invariant under that same
layer permutation: the sum of source schoolbook, initial and loop
divisions, square divisions and GCD bit charges equals `tracedDdfBits`.
Adding this source sum to the composed stage trace preserves `monicRun`
and remains below `terminalExtendedCharge`. This proves that the
already-accounted DDF bit subtotal is the source-layer subtotal, though
the field bits are aggregated beside the branch trace in this intermediate
receipt. The following branch trace integrates them. Receipt:
`benchmarks/polynomial-checked-factor-bit-trace63-proofs.json`.

The DDF loop now has a stronger branch-sensitive execution trace. On each
active round it emits the same source result and charges source cells,
controller cells, schoolbook field bits, direct-division bits,
square-division bits and GCD bits together. Its terminal output is charged
on the same result. Feeding this trace through every DDF bucket and
square-free layer into EDF yields `monicRun`; its charge equals the
previous full-stage charge plus the exact source DDF bit subtotal and is
included in `terminalExtendedCharge`. This joins the source DDF field-bit and cell/controller categories branch by
branch. The following trace attaches the separately listed XOR charge.
Output map, final sort, certificate, public entry and a uniform bit-work
convention remain open. Receipt:
`benchmarks/polynomial-checked-branch-bit-trace63-proofs.json`.
The complete cached-DDF source trace now also charges the separately
listed XOR bits on those same active rounds: bucket addition, schoolbook
coefficient XORs, square-division XORs and non-square division/GCD XORs.
Initial division XORs are charged at each layer entry. The combined trace
returns `monicRun`; its cost equals the earlier branch trace plus exactly
`totalSourceListedXorBits`, and Lean proves that cost is included in
`terminalExtendedCharge`. All named DDF source bit and cell categories now
follow one branch-sensitive factorization trace. Output mapping, final
sorting, certificate, public entry, byte framing and one uniform work unit
remain to join. Receipt:
`benchmarks/polynomial-checked-full-bit-trace63-proofs.json`.
The checked nonzero factorization entry now feeds the composed
square-free/DDF/EDF trace into output entries, the source-shaped stable
final sort, and the accepted manual certificate trace. Its option result
is exactly `PolynomialPostcondition63.factor`, and its whole traced charge
is at most `terminalExtendedCharge + 1`. For the three-block, degree-four
transcript, the Lean theorem gives a concrete cap of
`2,544,555,801,307,805` mixed units. This closes the factorization
result and named-cost join for this admitted input. Host byte framing and
root readout, an explicit uniform work convention, and Python/C# source
route correspondence are still outside this theorem. Receipt:
`benchmarks/polynomial-checked-accepted-route-trace63-proofs.json`.
The named charge composes these separately proved source-shaped quantities:

`PolynomialCertificateTraceWork63` now executes a result-preserving manual
certificate trace, recording the visited entry checks, early exit, outer
trim/last-word read and final coefficient comparison. The accepted trace
is bounded by the extended charge plus one terminal zero test. The concrete
six-coefficient result has a checked trace bound of
`2,544,555,801,307,745` mixed units. This is coverage of the certificate
branch only; it is not a trace for the factorization pipeline. Receipt:
`benchmarks/polynomial-checked-route-certificate-trace63-proofs.json`.

| Stage | Charged quantity |
| --- | --- |
| Initial word normalization | `monicWordsWithBitWork` |
| Computed square-free layers | `coveredSquareFreeCharge` |
| Computed cached DDF field arithmetic | `tracedDdfBits` |
| Cached DDF branch and controller cells | `checkedControlCells` (extended charge) |
| Cached DDF cells, listed XORs, output cells | `checkedSourceAndOutputCharge` |
| Computed EDF selector trees across every layer and bucket | `checkedSourceSelectorBitCharge` |
| EDF selector counts, append cells, quotient divisions | `checkedSourceEdfCharge` |
| Checked final sort | `finalSortCharge` |
| Candidate encoding and root readout | `acceptedHostSteps`, `acceptedRootWork` |
| Accepted certificate and reconstruction | `acceptedPostconditionCharge` |
| Certificate per-entry normalization and list tests | `normalizationCharge` (extended charge) |
| Division-free budget arithmetic | `acceptedManualBudgetArithmeticWork` |
| Coefficient equality and outer trim/read | `acceptedEqualityWork`, `outerCertificateCharge` |

The sum deliberately overcharges some operations. Its components also use
different units: bit positions for arithmetic, one unit for several cell
and control operations. The number above is therefore an **accounted mixed
unit cap**, not a final bit-work or machine-time bound.

## Remaining mathematical proof obligations

1. Extend the admitted-input factorization trace through host byte
   framing, candidate encoding and root readout. The factorization
   output map, final sort and certificate now share one result-preserving
   route with a concrete named-charge cap.
2. State one explicit cost convention for bit arithmetic, list cells,
   comparisons and control steps, then prove a single finite bit-work
   cap for the admitted public entry path.
3. Account for repeated input normalization and outer list reads on the
   checked entry path, and for byte/word framing conversions if the work
   claim starts at transcript bytes rather than six coefficient words.
4. Convert list-cell and control-operation counts to an explicit bit-work
   convention, join all charged branches to one numeric cap, and audit the
   concrete Python/C# source route against that operational model.

The nonzero witness excludes the zero-polynomial rejection branch for the
chosen transcript. A general-input runtime theorem would need a separate
bound for that branch.
