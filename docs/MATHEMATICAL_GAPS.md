# Mathematics-first work queue

Checkpoint: 2026-10-24. This is a decomposition of the existing
[remaining-gap queue](REMAINING_GAPS.md), not a new claim that every parent
row is a missing mathematical theorem. Per the current instruction, this
workstream handles pure mathematics and Lean proofs. Protocol execution,
attack implementation, cryptographic distribution hypotheses and operational
failure accounting belong to the separately delegated workstream.

Five of the twelve mathematical tasks are closed; seven remain open or
partial. The current task is M06. Its initialization, invariant,
termination, representation, complete bit-work and quantitative quality
subgates are closed in their stated models. The latest 101 endpoints
prove actual-output approximation, attained squared successive minima
over real radii, volume preservation and input-determinant product/Hermite
bounds. See [the exact quality scope](LLL_QUALITY.md). Another 87 prove
complete checked decision traces, source-generated accepting schedules,
exact nested-array replay and the final receipt-composition theorem. The
fixed witness's first-vector direction gap is now proved false, so its
row-one correspondence is essential. See [the decision scope](LLL_DECISION_TRACE.md).

Next, in order: the full published numerical decision certificate, then
the justified wider extraction domain; polynomial factorization; packed binary
independence; row reduction/nullspaces; affine solving; bounded group
tables; historical integer arithmetic. The table below states the endpoint
and delegation boundary for each. The parent queue still has 26 open rows.

Schoof and SEA's mathematical obligations, including actual curve cardinality,
signed Frobenius residues, Elkies kernels, guarded Atkin observations and the
complete controller, are already recorded as closed in rows 13–19. Do not
reimplement them. Their repository-wide release audit remains a different gate.

## Ordered mathematical tasks

Each task has a concrete endpoint. A checked existing theorem is reused;
an unproved host-to-model bridge is not described as missing group theory.

| Task | Parent rows | Mathematical endpoint | State |
|---|---|---|---|
| M01: generalized CRT solution set | 11, 21, 23 | For arbitrary integer residues and positive, possibly overlapping moduli, prove the manual fold rejects exactly the unsatisfiable systems. Characterize every solution modulo the LCM and prove uniqueness of the canonical representative. Include signed remainder/division semantics. | **Closed for this mathematical endpoint.** Eight endpoints in `GeneralizedCrtCorrectness`, reusing the proved manual arithmetic and CRT update. |
| M02: bounded group search and finite work | 12, mathematical part of 22 | Relate a counted first-success scan and counted first-insert table to the already-proved bounded search. Prove finite lookup/iteration/table-entry bounds, including duplicate points and early termination. | **Closed for this mathematical endpoint.** Thirteen endpoints in `BoundedSearchBudget`. Search completeness does not require unique exponents. Table cardinality is at most the width; counted work is at most twice the width. |
| M03: finite coordinate selection | 20 | Prove complete coverage, injectivity and predicate-scan termination over all canonical coordinates from any start. Reuse the certified accepted coordinates for the published curves. | **Closed for this mathematical endpoint.** Nine endpoints in `CyclicCoordinateEnumeration` prove generic coverage/counting. Existing `ConcreteChallenge60HostPredicate.published_prime_host_scans_succeed` and `published_combined_host_scan_succeeds` supply accepted-coordinate existence. Remaining host arithmetic/predicate correspondence belongs to the mixed parent row. |
| M04: signed residue combinations | 21 | Prove finite enumeration retains exactly all compatible combinations of the two residue signs; handle zero and coincident signs without losing the actual class. Compose with generalized CRT. | **Closed for this mathematical endpoint.** Twelve endpoints in `SignedCongruenceEnumeration` characterize the full union of solution classes and prove a `2^n` combination bound. The separate public-point-lift/source composition remains in parent row 21; `ConcreteChallenge60Sign` already proves the coordinate translation and published sign distinction. |
| M05: alternative-domain algebra and finite selection | 23–24 | Reuse the concrete prime/exact-order certificates; prove the finite arithmetic candidate selector preserves its specified domain and its defining group/exponent equations. | **Closed for this mathematical endpoint.** Seventy-eight new endpoints pass the combined 2 GiB audit: exact-order screens, finite affine selection, full projected-search/CRT reconstruction, exact square-free helper widths/guards, published instances, actual curve-point orders and manual integer Newton roots with logarithmic iteration bounds. See [the precise scope and program map](FINITE_GROUP_SELECTION.md). Remaining protocol/host adapters stay in parent rows 23–24. |
| M06: lattice reduction and extraction | 25–26 | Prove integer row updates preserve the lattice and connect the reduction decisions to the certified replay. Arbitrary-data success must retain an explicit justified short-vector/exposure hypothesis. | **Partial; mathematical M06.1, M06.2 and M06.3a closed.** Complete default untraced reducer/checker bit work is bounded by an explicit degree-eleven polynomial in the stated elementary model. Another 101 endpoints prove actual-output first/all-row approximation, attained squared successive minima over real radii, volume preservation and product/Hermite bounds against the input determinant. Relative primitivity gives both signs under a meaningful direction gap; the stronger gap excluding only zero and the signs is impossible from dimension six. The published matrix instantiates quality and work. Another 87 endpoints close M06.3b.1: complete decision checking, source-generated accepting traces, exact sparse/nested-array replay and a single Boolean guard sufficient for final row-one receipt composition. The fixed target's meaningful direction gap is proved false too. Remaining: M06.3b.2's full numerical certificate, then a justified wider extraction scope. A 2 GiB monolithic probe failed after 61 seconds; use bounded certificates rather than repeat it. See [the exact gate](LLL_DECISION_TRACE.md). |
| M07: finite-field polynomial factorization | 27 | Prove the implemented square-free, distinct-degree, equal-degree and trace-basis loops preserve their polynomial product/root invariants, with multiplicities, first-match selection and finite termination. | Open loop refinement. `GF128WordFactorization` and `GF128WordFullFactorization` contain the existing finite splitter mathematics. |
| M08: packed linear independence and selected windows | 29 | Convert independence of the 17 selected binary vectors into injectivity of their exact integer-packed signature. Connect the selected window to the finite nonzero Gray enumeration and its 131,071-step bound. | Open composition. Abstract independence, bit packing, explicit spans and Gray enumeration have existing proofs. |
| M09: binary row reduction and nullspaces | 30 | Prove the mathematical row-generation and elimination loops implement the specified linear maps for dimensions 1–128, preserving their row space and returning a certified kernel basis. | Open loop refinement; existing packed row, RREF and nullspace certificates are reusable. |
| M10: affine linear solver and length equations | 33 | Connect the source-shaped 17-equation affine solver and packed edits to the proved unique 2,176-bit solution, with both consistency and rejection branches. | Open loop composition. The abstract and packed full-rank, byte-length and GHASH-difference mathematics is already proved. |
| M11: coordinate search and bounded group tables | Mathematical part of 35 | Reuse the finite coordinate enumeration and group-search lemmas to identify the source-shaped bounded table computation with its existing fixed-fixture and 32-bit-domain mathematical completion theorem. | Open refinement. Fault predicates and oracle interpretation are delegated. |
| M12: historical integer arithmetic | Mathematical part of 37 | Identify the isolated limb/carry computation with the proved noncanonical subtraction interval, including all boundary cases. | Mathematical interval theorem exists; literal arithmetic-loop correspondence is open. The historical fault implementation and adaptive recovery are delegated. |

M06.3b.1's general checker, source trace generation and exact array/receipt
composition are proved. M06.3b.2 must kernel-check the proposed complete
numerical schedule: 9,966 rounds, 106,380 decisions, 95,956 zeros and
4,993 swaps, emitting the existing 15,417 operations. The bounded
monolithic attempt exceeded 2 GiB after 61 seconds and is stopped. Use a
bounded checkpoint representation; no generated proposal counts as a
certificate. The fixed witness is in row 1, and its first-vector direction
gap is proved false. The later arbitrary-input claim still needs a
justified wider domain.

These are twelve scoped mathematical/refinement tasks, not twelve new parent
rows. A task closes only after its Lean source compiles, its exact theorem
names pass an axiom audit, and its scope is recorded. Use the pinned Lean
4.35.0-rc3 toolchain and a 2,048 MiB compiler ceiling where feasible.

## Verification of this pass

The initial mathematics checkpoint added **50** exact endpoints: 42 for
M01–M04 and eight for general lattice preservation. The next checkpoint adds
**93**: 78 for M05 and 15 for M06's literal array/fixture subgate. A further
**67** cover M06's rational, local-update and structural-rank mathematics.
Another **61** prove its complete guarded Gram–Schmidt initialization.
Another **93** prove its global update/iteration and processed-prefix invariants.
Another **58** prove total reduction, the integer potential and quantitative
input-height swap/outer-iteration bounds.
Another **74** prove uniform norms and every reached descending frontier's
integer row/multiplier/raw-coordinate magnitude bounds.
Another **89** prove exact integer denominators, normalized rational
representations, decomposition uniqueness and the guarded fresh source checker.
Another **91** prove raw scalar heights, nonincreasing normalization,
actual Euclidean iterations, explicit scalar bit-model work and
every normalized initialization dot prefix.
Another **80** prove canonical operation bridges, raw dot operands,
actual initialization projection-loop work, and reached
size/swap/Lovasz expression and call-graph bounds.
Another **63** compose complete initialization, constructors/guards,
descending/outer loops, integer rows, administration and fresh
checking into an explicit degree-eleven whole-program bit bound.
Another **101** prove quantitative output quality, actual attained squared
successive minima over real radii, volume/product/Hermite bounds, relative
primitivity and meaningful conditional direction exposure. A negative
control proves the stronger gap impossible from dimension six.
Another **87** prove checked complete decision traces, unique execution,
source-generated accepting schedules, exact sparse/array replay and
receipt composition. Eighteen kernel controls check malformed and valid
schedules. An exact shorter lattice vector disproves the fixed target's
first-vector direction gap. The full numerical schedule remains open.
The combined **433-local-module** freshness check and **1,029-endpoint**
axiom audit pass.
The other 22 endpoints are existing manual Euclid/inverse and CRT
update/fold theorems. All 440 pinned input hashes match. Only `propext`,
`Quot.sound` and `Classical.choice` occur. The focused source/audit targets
and combined query use `-M 2048`; retained dependency caps are unchanged.

The numerical host checks separately pass 4,112 integer-root values and
nine group-search cases in both Python and C#, including manual/reference
routes and negative/zero-order controls. Seven focused Python tests pass;
C# builds with no warnings or errors. See the
[runtime receipt](benchmarks/integer-square-root-host-routes.json).

The LLL mathematics checker additionally passes 1,584 rational cases and
29 complete matrix traces in all four manual/reference Python/C# routes.
These include every one of the published 22-dimensional matrix's 15,417
instructions, plus 127 smaller-case instructions. Ten focused Python
tests pass. The [LLL runtime receipt](benchmarks/lll-mathematics-host-routes.json)
pins the current sources, input receipt and compiled assembly. Runtime
agreement does not replace the remaining global LLL proof obligations.

Run `python scripts/check_mathematical_proofs.py --refresh`. The checker
retains the original registry blocks and compiler options for the exact
local mathematical dependency closure, verifies source hashes before/after,
and compares the exact expected theorem list with the actual axiom output.
The final [focused receipt](benchmarks/mathematics-first-proofs.json) records
its completed scope. No parent challenge row closes just from this receipt.

The separate repository inventory command currently fails on the preserved,
unregistered `SubgroupHost57.lean` draft. The existing global inventory totals
are consequently labeled as the last successful snapshot in
[PROOF_COVERAGE.md](PROOF_COVERAGE.md). This pass does not register or repair
that unfinished protocol composition as part of a mathematical proof claim.

## Delegation boundary

The following remain visible in the parent queue but are outside this
mathematics-only execution pass:

- Row 11's complete derived-tag collision law, probability composition and
  protocol final-return bridge; corresponding ideal-tag/oracle parts of 12
  and 22. Generic counting/union lemmas may be reused, but this pass does not
  assert a cryptographic distribution law. The preserved, unregistered
  `SubgroupHost57.lean` draft has not passed compilation and must not be
  cited as a finished theorem. Compose its residue-scan result with the now
  proved manual CRT semantics, then account for both wrong and absent output.
- Protocol, oracle and cross-language execution refinements in 24, 28,
  31–32, 34–35, and their operational resource/failure accounting.
- Row 36's actual adaptive SHA-coordinate hazard; the existing conditional
  `1/512` theorem does not establish that premise.
- Historical fault reproduction and adaptive five-bit recovery in 37–38.
- RC4 distribution/security work and remote RC4 build operations. The accepted
  conditional result remains documented; this pass does not reopen it.
- Global generated audits and release work in 39.1–40. These validate proofs
  and software but are not additional missing mathematical arguments.

No new remote job is started by this workstream. Earlier partial source work
is preserved. A mathematics task closing does not automatically close its
mixed parent challenge row.
