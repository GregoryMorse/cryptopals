# Challenge 63 checked-route work coverage

Status: **F18-T4 closed for the admitted challenge-63 result** by `GCM63WholeRunWork63`; the component chronology below is historical. This document tracks the mathematical work bound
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

## Raw-byte host result

`GCM63ByteHostRoute63.host_from_bytes_public_result` composes the manual
byte packer, two framed packets, tag conversion, the source-shaped
coefficient builder, the accepted checked factorization, linear-root
readout, and host block conversion. For 9-byte AAD and 48-byte
ciphertexts, `chosen_byte_coefficients_charge` is exactly 2,645 charged
units. Under explicit packed-block shapes and differing first ciphertext
words, `chosen_byte_host_cap` proves nonzero input and a concrete
2,544,555,801,310,450 mixed-unit cap. Lean 4.35.0-rc3 passes at
`-M 2048`; the exact-name audit depends only on `propext`,
`Classical.choice`, and `Quot.sound`. Receipt:
`benchmarks/gcm63-byte-host-route-proofs.json`.

This result follows the mathematical host-block computation. It does not
establish a uniform bit-work cost, victim encryption correspondence,
candidate selection/forgery work, or complete Python/C# source-route
correspondence.

## Remaining mathematical proof obligations

1. Define one explicit bit-work convention for bit arithmetic, list
   cells, comparisons, byte conversion, and control steps. Prove a finite
   cap on the admitted public entry under that convention; the current
   2,544,555,801,310,450 bound uses mixed charged units.
2. Join the proven common-stream first-byte admission to the victim
   encryption source route. Byte lengths now derive the packed-block
   shapes and the chosen `T`/`A` plaintext bytes differ after one
   shared stream byte; the source correspondence is still open.
3. Join the full source-level entry, byte mutation, tag conversion and
   packet construction work to the checked mathematical route. The
   candidate scan, one-block inverse/certificate and two-GHASH forgery
   have result-preserving bit-position caps; confirm complete Python/C#
   source correspondence and combine every category in one unit.

The nonzero witness excludes the zero-polynomial rejection branch for the
chosen transcript. A general-input runtime theorem would need a separate
bound for that branch.

`GCM63ByteAdmission63.chosen_byte_host_cap_from_common_stream` now
derives the packed-block shapes from 9/48 byte lengths and the nonzero
first-word condition from the concrete first plaintext bytes `T` and `A`
under one common stream byte. It inherits the same host result and mixed
cap. The link to the host encryption source is an explicit remaining
correspondence obligation. Receipt:
`benchmarks/gcm63-byte-admission-proofs.json`.

## Checked candidate and forgery result

`GCM63CheckedCertificate63.true_key_in_checked_roots` transfers the true
key root theorem to the checked source factorizer used by the host routes. `recoverChecked` filters every computed candidate
against all three packet masks before checking the one-block certificate.
`attack_checked_accepts_fresh` proves that certificate produces a changed,
authentic packet. `GCM63ByteCheckedAttack63.byte_checked_attack_accepts_fresh`
joins the same result to the raw-byte framing and coefficient path and
retains the 2,544,555,801,310,450 mixed-unit cap for construction through
host roots. This cap excludes candidate scanning, inverse/certificate,
GHASH checks, and forgery construction. The theorem explicitly assumes
valid captured tags, common-stream first bytes, a correct one-block
inverse, and a distinct new block list. Lean 4.35.0-rc3 passes at
`-M 2048`; exact-name axiom audits have only standard Lean axioms.
Receipt: `benchmarks/gcm63-checked-byte-attack-proofs.json`.
## Downstream work joined to the admitted result

`GCM63ByteFullCostJoin63.chosen_byte_attack_with_charged_scan_and_certificate`
now proves a fresh authentic packet with zero recovery failure under its
stated valid-capture, common-stream, distinct one-block and five-block
forge premises. Lean derives the byte polynomial's degree-four bound and
at most four checked roots, then charges all three five-block candidate
mask checks. The result-preserving downstream caps are:

| Stage | Bit-position upper bound |
| --- | ---: |
| Full checked candidate scan | 6,925,440 |
| Inverse, multiply, 127 squarings for one-block certificate | 44,220,672 |
| Two GHASH passes and fresh tag/packet construction | 1,153,792 |

Their arithmetic sum is 52,299,904 bit-position units. The earlier
2,544,555,801,310,450 host-root cap remains in mixed units and cannot
be added as a certified bit-work total. The model still needs the actual
victim capture and byte mutation source correspondence, the full host
entry/control work convention, and Python/C# validation. The seven-result
checkpoint remains 1 of 7. Lean 4.35.0-rc3 passes at `-M 2048`; its
exact-name audit shows only standard Lean axioms. Receipt:
`benchmarks/gcm63-byte-downstream-work-proofs.json`.
## Deterministic capture model

GCM63CaptureModel63.captured_chosen_attack_recovers_and_forges now
constructs the full-tag victim transcript from one deterministic CTR
stream. Lean proves captured authenticity, common first ciphertext stream
byte, and distinct chosen one-block field words. The actual captured
one-block tags recover the true key within 44,220,672 bit-position units;
the checked route returns an authentic fresh packet after the actual
first-byte mutation. The exact-name audit uses only propext,
Classical.choice, and Quot.sound. Source-language AES/CTR equivalence and
a uniform host-factorization bit-work cap remain open, so F18-T4 and the
seven-result checkpoint remain open and 1 of 7 respectively. Receipt:
benchmarks/gcm63-capture-model-proofs.json.

## Manual AES counter instance

GCM63AesCounterModel63.aes_chosen_capture_recovers_and_forges
instantiates the deterministic capture theorem with Lean AES-128, the
96-bit nonce prefix, big-endian 32-bit J0 counter and first data counters
2, 3, 4. The captured GHASH key and tag mask are derived from AES on the
zero and J0 blocks respectively. Lean 4.35.0-rc3 passes at -M 2048;
the exact-name audit depends only on propext, Classical.choice and
Quot.sound. This closes the arbitrary-stream premise for the mathematical
AES model. Full Python/C# execution correspondence and a uniform
host-factorization bit-work cap remain open. Receipt:
benchmarks/gcm63-aes-counter-model-proofs.json.

## AES receiver boundary (2026-12-03)

`GCM63AesCounterModel63.receiver_accepts_iff_authentic` proves that the
modeled AES-CTR decrypt/reencrypt and full-tag check is exactly GHASH
packet authenticity. `aes_chosen_forgery_accepted_by_receiver` passes the
actual first-byte-mutated raw ciphertext and checked forged tag through that
receiver. The forward AES S-box has 256/256 parity across pinned Python,
C# and Lean implementations. This closes the mathematical receiver predicate,
while source operational equivalence and one uniform full-route bit-work
bound remain F18-T4 obligations. Whole-result progress remains 1/7.

## Single-witness AES route (2026-12-03)

`GCM63AesFullCostJoin63.captured_full_accounted_route` carries all four
named work bounds on the same captured transcript, checked factor result,
true-key selection and fresh packet accepted by the modeled full-tag
receiver. The host bound is 2,544,555,801,310,450 mixed units; the other
three stages total 52,299,904 bit positions. The theorem does not equate
these units. Its exact-name Lean audit has only `propext`,
`Classical.choice` and `Quot.sound`. Remaining F18-T4 work is the
uniform host bit-cost convention and complete source-loop correspondence.
The whole-result count remains 1/7. Receipt:
`benchmarks/gcm63-aes-full-cost-join-proofs.json`.

The former library-sort mismatch now has a manual host route in both
Python and C#. The Challenge 63 attacks use it, while the library route is
retained and compared in differential checks. The manual route follows the
Lean insertion-sort decision order for square-free layers and factor
entries; root extraction reads the already sorted factors. Final factor
insertion shifts now have an explicit charge below. The remaining
factorizer/host list and control operations still need a uniform
bit-cost account before F18-T4 closes.

## Manual array insertion charge (2026-12-03)

`PolynomialManualArraySortBitWork63` follows the checked final factor insertion decisions and counts each key comparison and array entry shifted by insertion. Its sorted output equals `PolynomialFinalSort63.sort`. The comparison and shift charge is at most 32,768 bit positions. Adding the existing key scanning and construction trace at 128 bit positions per visited component or built cell gives one final-sort cap of 94,208 for the admitted degree-four factor list. Lean 4.35.0-rc3 passes with `-M 2048`; ten exact-name axiom checks show only `propext`, `Classical.choice`, and `Quot.sound`. Receipt: `benchmarks/polynomial-manual-array-sort-bit-work63-proofs.json`.

This is an explicit abstract bit-position charge for the final factor insertion route, not a measured runtime bound or a proof of Python/C# machine-level allocation cost. The other list/control categories, source operational correspondence, and the complete uniform host bound remain open. Whole-result progress remains 1/7.

## Both manual insertion sorts (2026-12-03)

`SquareFreeArraySortBitWork63` follows the source's tail-first stable insertion order at every recursive square-root layer. It proves the exact sorted result and bounds shifted entries across all layers by twice the input degree squared. Its declared 128-bit-position charge for a bounded list cell or multiplicity comparison, plus 1,024 positions for a shifted factor reference, is at most 45,056 for degree four. `PolynomialManualSortsBitWork63.admitted_both_sorts_bit_cap` joins that result with the 94,208 final factor-sort cap on the same normalized admitted input: both manual sorts together cost at most 139,264 charged bit positions. All ten new exact-name Lean axiom checks show only standard axioms at `-M 2048`. Receipt: `benchmarks/polynomial-manual-sorts-bit-work63-proofs.json`.

This completes the abstract bit-position charge for the two manual sorting routes. It does not measure runtime or account for all other factorizer and host list/control operations. F18-T4 and the whole challenge result remain open at 1/7.

## Root-validation source pass (2026-12-03)

Both host `linear_roots` implementations perform a polynomial remainder check for every extracted root after factorization. `PolynomialRootValidationBitWork63` proves each certified root's two-word divisor divides the input polynomial, so the extra check always returns an empty remainder on an accepted result. It bounds the repeated word-division field work by 1,220,567,044 bit positions and the division list visits by 76,800 charged bit positions for at most four roots and six input coefficients. `PolynomialCheckedRootValidationTrace63` follows the source's short-circuit branch, adds a 512-position root projection copy, and preserves the host block result. `GCM63ByteRootValidationJoin63.chosen_byte_host_with_validation_cap` joins that trace to the actual 9-byte AAD and 48-byte ciphertext admission: the returned blocks are unchanged and the total accounted host cap becomes 2,544,557,021,954,806 mixed units. Exact-name audits of 19 theorems under Lean 4.35.0-rc3 `-M 2048` report only standard axioms. Receipt: `benchmarks/gcm63-byte-root-validation-join-proofs.json`.

The 1,220,644,356 newly added positions cover the repeated division's field-bit and coefficient-list categories plus projection. The older host cap still contains unconverted list/control units; this join is not a uniform whole-route bit-work bound. The source-language loops have an algorithmic correspondence review, not a parsed operational equivalence theorem. Challenge 63 remains open at 1/7.
