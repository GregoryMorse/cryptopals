# Set 8 implementation and proof scope

Checkpoints are newest first. The current remaining obligations are in
[the gap queue](REMAINING_GAPS.md); earlier notes retain their dated scope.

**General exact integer weighted Newton division (2026-10-23):**
The actual cyclic conjugate product is a resultant over `PowerSeries Int`.
Its whole coefficient stream is integral, with the correct phase support;
the exceptional integer series is included. Normalization gives the exact
host weights, indices, filtered power sums and carry shifts. Newton's
identities now prove every retained checked integer division accepts.
`integer_source_prefix_complete` constructs the complex root of unity
internally, and `valid_prefix_next_cell_accepts` proves the source's next
step from a correct prior prefix. No supplied successful generation,
division receipt or numerical coefficient certificate remains. All 48
new endpoints pass foundational-only audits at 2 GiB:
[integral norm](benchmarks/sea-integer-series-norm-audit.json),
[source division](benchmarks/sea-integer-newton-source-audit.json).
All 65 prior scoped eta/kernel/Frobenius/Atkin endpoints were also rebuilt
after generalizing the resultant theorem to integral domains. Hosts are
unchanged. Still connect j extraction, retained residuals, serialization
and the polynomial-first integer alternative, then finish exceptional
fibers, root handling and the full fast controller.

**Actual eta Frobenius and original-curve Atkin trace (2026-10-23):**
The complete accepted labeling now intertwines actual torsion Frobenius
and the source roots. It derives the projective eta norm and matrix step,
with a derived torsion basis and ellipticity. Literal and cached source-array
order returns then retain the real curve trace, without supplied abstract
order/gcd or geometric premises. The final original-curve theorem handles
nonsquare canonical scaling: paired point counts negate the trace, while
all companion/suborder tests preserve both signs. Sixteen new endpoints
pass foundational-only audits: [geometry/source](benchmarks/sea-actual-eta-frobenius-audit.json),
[sign/original curve](benchmarks/sea-original-atkin-sign-audit.json).
Four pairs use 3 GiB after actual 2 GiB exits; sign algebra uses 2 GiB.
The explicit denominator-norm condition is additional to the current
host's squarefree/equal-degree checks. Zero-denominator and exceptional
fibers, actual generated rows/roots and the full fast controller remain open.

**Guarded eta-kernel product and complete accepted fiber (2026-10-23):**
The literal guarded resultant satisfies the division-polynomial product
identity over the integer localization, without assuming eventual analytic
acceptance. On the nonzero denominator-norm domain, its specialization
forces distinct actual kernels and a bijection onto all order-ell torsion
lines. Root injectivity, source separability, complete factorization and
an actual torsion basis are derived. The final constructor supplies its
own complex root of unity. All 49 endpoints pass foundational-only audits:
[product/bijection receipt](benchmarks/sea-kernel-norm-audit.json),
[complete-fiber receipt](benchmarks/sea-complete-fiber-audit.json).
Seven pairs use 2 GiB; seven use 3 GiB after actual 2 GiB failures.
The inverse-bijection/Frobenius handoff, zero-denominator and exceptional
fibers, root/integer generation, Atkin and fast-controller integration
remain open. No unconditional full SEA correctness claim follows yet.

**Accepted Elkies retry completion and budget (2026-10-23):**
`SEAReconstructedBounded59.accepted_literal_retry_bounded` derives the
literal original kernel, initial checks, source context, successful signed
retry and actual trace from an eta root and the original proposal's
acceptance. No supplied subgroup, returned scalar, completed scan,
no-failure premise or callback receipt remains. Geometric zero is proved
to be the literal reduced pair zero, and split children return the same
signed eigenvalue. The whole retry takes at most `4d-1` component attempts,
including internal failed scans. All 29 endpoints pass foundational-only
audits: [completion receipt](benchmarks/sea-retry-completion-audit.json),
[budget receipt](benchmarks/sea-retry-budget-audit.json). Seven modules use
2 GiB; five use 3 GiB after actual 2 GiB failures. This closes the accepted
retry subgate. Eta norm/bijection, modular/root generation, exceptional and
rejected branches, Atkin and the full fast controller remain open.

**Literal initial checks and source context (2026-10-23):** The actual
direct kernel derives the exact odd-division factor, squarefreeness and
cubic coprimality. Its reified low-first integer array's derivative and
cubic gcd checks both return `[1]`, supplying a valid normalized checked
source context for either host. No caller-supplied gcd success, inverse
receipt or array encoding is needed. All seven endpoints pass
foundational-only audits at 3 GiB after actual 2 GiB failures:
[receipt](benchmarks/sea-initial-source-checks-audit.json). The signed retry
subgate is closed by the later checkpoint above; the exceptional/eta/Atkin/
controller gates remain open.

**Direct original-source kernel (2026-10-23):** The complete literal
ODE, logarithm, exponential and descending kernel program now has proved
scale covariance. Its direct original-curve output equals the unscaled
canonical kernel. Native guards are equivalent to inverse acceptance and
supply canonical acceptance; the actual original-source endpoint derives
the direct cyclic kernel and signed trace from the actual eta root and
literal proposal acceptance, with no canonical-success, supplied subgroup
or analytic premise. All 29 endpoints pass foundational-only audits:
[receipt](benchmarks/sea-direct-original-source-audit.json). Three algebra
modules use 2 GiB; five composed modules use 3 GiB after measured 2 GiB
failures. The real Python/C# full-kernel programs also pass
[364 paired scaling regressions](benchmarks/sea-kernel-scale-parity.json),
including nonsquare/zero scales and zero parameters. The signed source
return loop, exceptional paths, eta bijection, integer divisions, Atkin
and controller integration remain open.

**Actual subgroup Frobenius and original trace (2026-10-23):** Every
Frobenius iterate of an accepted generic eta root remains a root and
accepted; its computed kernel follows its unique actual subgroup, with
matching kernel/subgroup periods. An accepted prime-field root supplies
the rational cyclic kernel, nonzero signed eigenvalue, actual trace and
separable base-field quotient. Rational polynomial unscaling transports
the kernel to the original curve even for nonsquare scales and recovers
that curve's signed trace. All 27 further endpoints pass foundational-only
audits, at 2 GiB for polynomial algebra and 3 GiB for combined geometry:
[9-endpoint receipt](benchmarks/sea-computed-subgroup-frobenius-audit.json),
[7-endpoint receipt](benchmarks/sea-accepted-rational-kernel-audit.json),
[11-endpoint receipt](benchmarks/sea-original-curve-kernel-audit.json).
The root/kernel bijection, integer division acceptance, direct original-
host reconstruction/return refinement and exceptional/Atkin/controller
gates remain open.

The [published Schoof receipt](benchmarks/schoof-published-host-routes.json)
is now complete: all sixteen full executions pass with current source/
assembly hashes and independent certified orders. Wall times are
1,847.566-6,820.450 seconds and measured peak working sets 40.56-91.91 MiB.
This closes parent round 15; Challenge 59 parent rounds 16-19 remain open.

**Accepted generic kernels and scalar closure (2026-10-23):** Every
accepted specialized eta root now gives an actual prime cyclic kernel.
Universal integer scalar remainders specialize without new inverses;
source smoothness, exact division, closure and subgroup root membership
are derived. Generic b-output acceptance is equivalent to the full
recovery witness. The computed kernel and acceptance domain commute with
field embeddings and coefficient Frobenius. All 34 endpoints pass
foundational-only audits, at 2 GiB for scalar/naturality algebra and 3 GiB
for combined geometry after observed 2 GiB failures:
[31-endpoint receipt](benchmarks/sea-compiled-cyclic-audit.json),
[3-endpoint receipt](benchmarks/sea-recovery-acceptance-audit.json).
The eta-root/kernel bijection, actual subgroup Frobenius identification,
integer Newton division acceptance and exceptional/Atkin/controller
integration remain open. Parent rounds 16-19 remain open.

**Computed division identity in finite characteristic (2026-10-23):**
The native guards now supply every analytic guard of the literal generic
proposal. The localized norm, specialized partials and guarded compiler
give the genuine indexed kernel coefficients. A universal integer monic
remainder introduces no new inverses. Its actual analytic vanishing
transfers to every accepted specialized eta root, so the computed kernel
divides the actual curve's division polynomial, including over prime-field
extensions. No analytic identity, successful factor check, target or cyclic
kernel is an input premise. All 40 endpoints pass foundational-only audits;
scalar/analytic algebra uses 2 GiB and composed geometry 3 GiB. The
[receipt](benchmarks/sea-compiled-division-audit.json) pins all sixteen files.
Scalar-closure specialization, native acceptance/refinement, eta bijection/
Frobenius, integer division acceptance and later integrations remain open.

**Native inverse guards (2026-10-23):** Acceptance of the compiled
generic b-output now supplies eleven native nonzeros, including the
source weighted partials, difference/ratio, target E4/j/delta, dual partial
and eta root. The stage interpreter is exact; target fourth/delta weight
covariance and j invariance are proved. All seven endpoints pass at 2 GiB
with foundational-only dependencies in the
[receipt](benchmarks/sea-native-guard-audit.json). Instantiating the
corresponding analytic guards remains part of finite-field transfer.

**Literal proposal and default coefficient route (2026-10-23):** The
literal generic eta program now returns the actual indexed complex
quotient, coordinate sum and signed sixth-weight coefficient under its
explicit inverse guards. General field covariance identifies its exact
canonical target. Complete literal kernel recovery consequently has
proved cyclicity, monicity, degree, division and scalar closure. All 22
endpoints pass foundational-only audits, at 2 GiB except the combined
geometry's measured 3 GiB requirement; see its
[receipt](benchmarks/sea-literal-proposal-audit.json).

The default direct quadratic-convolution Weierstrass recurrence now
agrees with the independent ODE route and every subsequent kernel
coefficient. The finite-precision energy/second-order argument includes
`-a/5`, `-b/7` and all later convolution terms. All 16 endpoints pass
at 2 GiB, including prime-field extensions with `p>2d+1`; see its
[receipt](benchmarks/sea-weierstrass-convolution-audit.json).
Next are the concrete guarded finite-field division/closure identities,
eta-root/kernel bijection/Frobenius and exceptional/controller integration.

**Zero-j-partial correction (2026-10-23):** The eta proposal now includes
the second j-partial on the `dj=0` branch. The old shortcut was invalid
for a nonlinear-j relation; level 11 over F103 supplies a checked
counterexample. Python/C# now recover the corrected quotient/kernel and
signed eigenvalue with integer and reduced-field eta generation. The
independent curve order is 110. All 245 focused Python tests and 36 fresh
complete fast SEA host runs pass. Eleven Lean endpoints prove the actual
analytic derivative, scaling and generated quotient a4 at 2 GiB, with
foundational-only audits. See the
[correction and precise proof scope](SEA_DJ_ZERO_CORRECTION.md).
Finite-field eta identification, sign/square-root completeness, guards
and accepted/rejected controller composition remain open.

**Canonical complex recovery and conditional transfer (2026-10-23):**
The canonical model now has a genuine point-group isomorphism, with
explicit square root, exact torsion-order preservation and rational
x-kernel scaling independent of that root choice. Actual Velu targets
have the proved coefficient scale weights. For nonzero source E4/E6,
every indexed complex quotient has a canonical host-recovered cyclic
kernel with proved monicity, degree, annihilation and scalar closure.
The generator and target are derived from the quotient.

Conditional rational transfer now multiplies each cleared identity by
the complete source guard product. It cancels that product at accepted
finite-field roots, including a separate witness for upstream guards
unused by low-degree outputs. No eventual-all-conjugates-accept premise
is needed. All 58 endpoints pass focused foundational-only audits, at
2 GiB for point/transfer algebra and 3 GiB for combined geometry after
actual memory-limit failures; the
[scoped receipt](benchmarks/sea-canonical-recovery-audit.json) pins the files.
The literal generic proposal's equality with this canonical target and
coordinate sum, instantiation of the division/closure transfer, finite-
field eta bijection/Frobenius and the later branch/controller gates
remain open. The updated queue retains those exact obligations.

**Actual cyclic-kernel recovery over arbitrary fields (2026-10-23):**
The complete ODE, logarithm, exponential and descending extraction now
recover the actual cyclic kernel over characteristic-zero fields and
prime-field extensions. Both source and target use the literal host ODE
arrays. Every retained coefficient is justified despite the finite
invariant parameter's differential errors. `p>2d+1` supplies all numeric
units. The entire computed polynomial is the genuine kernel, divides
the odd division polynomial and has precisely that subgroup's nonzero
points as roots. All 66 endpoints pass focused foundational-only audits;
combined geometry uses 3 GiB after actual 2 GiB failures, while finite
prefix algebra retains 2 GiB. The
[scoped receipt](benchmarks/sea-field-recovery-audit.json) pins the files.
The literal eta-proposal identification and transfer of these
specific identities remain open, followed by the finite-field eta
bijection/Frobenius law and the branch/controller obligations below.

**Concrete guarded source compilation (2026-10-23):** The canonical j
model, exact native source normalizations, and rational coordinate scale
are proved. The localized norm is the exact bivariate generated relation.
The generic eta proposal, modular partials and reciprocal-root derivative,
ODE reference route, logarithm, exponential and descending kernel loop
now compile to polynomial fractions with every intermediate inverse
guard retained. Evaluation matches the existing field source models;
the kernel loop's additional guards follow from `p>2d+1`, including in
prime-field extensions. Guarded rational identities on the actual
complex conjugates transfer to every admissible norm root.
All 94 endpoints pass foundational-only audits at 2 GiB; the
[scoped receipt](benchmarks/sea-rational-source-audit.json) pins the files.
Literal eta-proposal identification, finite-field kernel
bijection/Frobenius, the `dj=0` branch, direct-convolution/ODE agreement,
integer Newton division acceptance and the later integrations remain
open. A nonsquare coordinate scale is not treated as a base-field
isomorphism.

**Algebraic specialization mechanism (2026-10-23):** Distinct eta leading
constants now prove generic separability. The actual j pole/density and
monic remainder argument promote identities on complex eta conjugates
to coefficient-ring divisibility. The source norm is constructed over
`Z[1/(ell+1)!]`, with its injective complex embedding and admissible
prime-field maps; identities then transfer to every specialized norm
root, including extension-field roots. All thirty-two endpoints in
`SEAEtaCuspSeparation59`, `SEAEtaAlgebraicTransfer59`, and
`SEAEtaLocalizedNorm59` pass foundational-only audits at 2 GiB.
Instantiating the specific kernel-recovery identities, proving the
finite-field kernel bijection/Frobenius law, and general integer Newton
division acceptance remain open. The new mechanism is not substituted
for those geometric obligations.

**Default source-order norm (2026-10-23):** The weighted-series and
polynomial-first orders now have a general equality proof. The entire
analytic trace coefficient identity descends through the integers to
arbitrary rings; homogenization proves the precise carry shifts and
weighted Newton recurrence. Bounded-prefix refinement and descending
extraction identify the default source fiber with the universal norm:
the actual complex eta product and its admissible prime-field integral
specialization. All thirty new endpoints in `SEAEtaTraceSeriesIdentity59`,
`SEAEtaWeightedPolynomial59`, and `SEAEtaWeightedSource59` pass
foundational-only audits at 2 GiB. The checked integer-source theorem
keeps successful exact division explicit. General division acceptance
and the finite-field geometric kernel/Frobenius transfer remain open,
followed by the later SEA integration gates. This supersedes the older
commutation status immediately below.

**Polynomial source-loop norm (2026-10-23):**
[`SEAEtaPolynomialNewtonLoop59`](../lean/SEAEtaPolynomialNewtonLoop59.lean)
proves every finite low-first array cell of polynomial Newton recovery,
the source sum reindexing and the degree bounds that make truncation
exact. Its full fiber is the universal norm construction. The complex
fiber is the actual eta norm; the admissible prime-field fiber is the
same integral specialization. All thirteen endpoints pass
foundational-only audits at 2 GiB. General equality with the default
weighted-series order and finite-field kernel/Frobenius transfer remain
open, along with the later SEA integration gates.

**Integral norm construction (2026-10-23):** The manual eta arithmetic
now has arbitrary coefficient-map proofs; its complex trace coefficients
are the finite integer j-polynomials. `SEAEtaUniversalNewton59` constructs
one integer polynomial under `(ell+1)!*t=1`, proves its complex norm
interpretation and its admissible prime-field Newton specialization.
All 31 endpoints pass foundational-only audits at 2 GiB. Python/C# also
offer `polynomial` Newton order alongside the default weighted-series
order. Both agree in all 28 tested level/ring cases; 243 Python tests and
36 complete fast SEA executions pass. The finite polynomial-array
refinement and finite-field geometric norm/Frobenius transfer remain open.

**Actual coordinate-sum handoff (2026-10-23):**
[`SEAComplexKernelRepresentatives59`](../lean/SEAComplexKernelRepresentatives59.lean)
proves that the explicit ordinary/exceptional points enumerate all actual
quotient-lattice cosets, with their exact P values.
[`SEAComplexKernelCoordinateSum59`](../lean/SEAComplexKernelCoordinateSum59.lean)
transfers the sum to actual curve-kernel x-coordinates and proves the
half-kernel factor, monic coefficient sign and generic source p1 expression,
including the period scale. All twelve endpoints pass foundational-only
audits at 2 GiB. The characteristic-zero coordinate-sum subgate is closed;
integral finite-field transfer, exceptional paths, Atkin integration and
fast-controller completion remain open.

**Ordered weight-two distribution (2026-10-23):** Four new modules prove
the horizontal/outer G2 convergence, the regularized P row decomposition,
the exact integer residue bijection and both ordinary/exceptional finite
P sums. All 24 endpoints pass foundational-only audits at 2 GiB. The
unregularized two-dimensional weight-two series is not rearranged.
Actual full-kernel reindexing, the half-kernel/source coordinate-sum
handoff and finite-field norm/Frobenius transfer remain open.

**Actual normalized coefficient/j handoff (2026-10-23):**
[`SEAEtaCurveTarget59`](../lean/SEAEtaCurveTarget59.lean) proves the exact
source and quotient period scale `pi^2/3`, a4/a6 and discriminants. It
derives the native target-j computation using the source's exact
`12/sourceS` exponent and composes the scaled fourth/sixth formulas with
the genuine quotient coefficients. Both source endpoints return the
actual curve's a4/a6 under explicit nonvanishing guards. All fifteen
endpoints pass foundational-only audits at 2 GiB. The coordinate sum,
finite-field norm/Frobenius transfer, exceptional source paths, Atkin
integration and fast controller remain open.

**Reciprocal/sixth-weight formula (2026-10-23):**
[`SEAEtaReciprocalRoot59`](../lean/SEAEtaReciprocalRoot59.lean) proves the
exact reciprocal eta value is a conjugate on the actual target parameter
and a root of the computed relation.
[`SEAEtaActualSixthTarget59`](../lean/SEAEtaActualSixthTarget59.lean)
derives the dual relation's target j derivative, including its extra ell
divisor, and the signed sixth-weight output with `ell^-6` normalization.
Its source endpoint substitutes f_dot explicitly. All eleven endpoints
pass foundational-only audits at 2 GiB. The source-curve scale,
discriminant-to-native target-j connection, coordinate sum, exceptional
paths and finite-field norm/Frobenius transfer remain open.

**Generated-relation fourth-weight formula (2026-10-23):** Six new modules
prove the actual source modular derivatives and weighted-partial chain
rules, construct the bivariate eta relation from the finite generator and
Newton recurrence, and recover the E2 difference and local E0/Ramanujan
derivative equality. The final
[`generated_source_fourth_target`](../lean/SEAEtaImplicitSource59.lean)
proves the guarded ordinary/Fricke fourth-weight output without an assumed
root or derivative identity. Sparse first/second partials are proved over
arbitrary commutative rings. All 45 endpoints pass foundational-only audits
at 2 GiB. The source-curve/host scale, sixth-weight and coordinate-sum
formulas, exceptional paths and integral finite-field norm/Frobenius
transfer remain separate open obligations.

**Eta derivative checkpoint (2026-10-23):**
[`SEAEtaLogDerivative59`](../lean/SEAEtaLogDerivative59.lean) proves the
actual ordinary/Fricke eta logarithmic derivatives, the source E2
difference, and the affine E2 Ramanujan derivative.
[`SEAEtaTargetAlgebra59`](../lean/SEAEtaTargetAlgebra59.lean) proves the
guarded fourth-weight algebra and its exact `ell^4` normalization over
fields of characteristic other than 2 or 3. All fifteen endpoints pass
foundational-only audits at 2 GiB. Connecting the source's modular-partial
E0 derivative to that algebra, the sixth-weight and coordinate-sum formulas,
and integral finite-field norm/Frobenius transfer remain open.

**Normalized algebraic quotient (2026-10-23):**
[`SEAVeluCyclicFullSums59`](../lean/SEAVeluCyclicFullSums59.lean) converts the
genuine Vélu coefficient theorem to full nonzero-kernel sums.
[`SEAComplexActualVelu59`](../lean/SEAComplexActualVelu59.lean) proves exact
equality of every odd prime-index analytic quotient curve with that
algebraic curve and constructs the separable degree-ell isogeny with exact
kernel and Vélu coordinate pullbacks. Every actual cyclic kernel supplies
a root of the computed complex eta fiber and that isogeny. Ten endpoints
pass foundational-only audits at 3 GiB after a 2 GiB memory-limit failure.
The eta derivative target formulas and integral finite-field
specialization/Frobenius connection remain open.

**Eta quotient normalization (2026-10-23):**
[`SEAEtaActualDiscriminant59`](../lean/SEAEtaActualDiscriminant59.lean)
proves the actual indexed quotient/source discriminant ratio to the exact
source-selected eta exponent, including exceptional `ell^12` scaling.
[`SEAComplexLatticeDistribution59`](../lean/SEAComplexLatticeDistribution59.lean)
proves lattice-to-finite-coset Eisenstein distribution and the fourth/sixth
power-sum formulas.
[`SEAComplexIndexedDistribution59`](../lean/SEAComplexIndexedDistribution59.lean)
identifies those cosets with actual source-curve kernel points and proves
the quotient target's finite Vélu `a4` and `a6` formulas. Its exact prime
index and finite enumeration are derived. All 29 new endpoints compile
and pass foundational-only axiom audits at 2 GiB. These are
characteristic-zero statements. Normalized algebraic quotient/eta-target
identification, integral reduction, and the finite-field eta norm remain
open; the discriminant power identity alone does not choose an eta root.

**Actual SEA kernel geometry (2026-10-23):**
[`SEACyclicKernelFrobenius59`](../lean/SEACyclicKernelFrobenius59.lean)
proves that an odd cyclic subgroup's monic x-kernel determines the subgroup,
intertwines every Frobenius iterate, and is defined over the prime field
exactly when the subgroup is Frobenius-stable.
[`SEARationalKernelQuotient59`](../lean/SEARationalKernelQuotient59.lean)
constructs a smooth base-field target and a genuine separable extension-field
Vélu quotient with exact degree and kernel from a rational kernel polynomial.
[`SEACyclicQuotientDescent59`](../lean/SEACyclicQuotientDescent59.lean)
descends the actual morphism to the base field, preserving degree,
separability and its geometric kernel.
[`SEAElkiesDescendedSource59`](../lean/SEAElkiesDescendedSource59.lean)
connects the checked accepted retry to that base-field isogeny and proves
the signed eigenvalue/actual-trace law without assuming a rational generator. All 19
endpoints pass foundational-only axiom audits; the three geometry modules use
2 GiB and the combined checked-source module uses 3 GiB. The general-prime
eta norm/quotient identification and the fast SEA controller remain open;
the x-kernel orbit theorem does not assert an eta-root interpretation.

**Schoof checkpoint (2026-10-23):** The depth-first memo table is now proved
equivalent, coefficient for coefficient, to the tagged classical recurrence
in [`SchoofDivisionMemo`](../lean/SchoofDivisionMemo.lean).
[`SchoofMemoizedResidue59`](../lean/SchoofMemoizedResidue59.lean) connects
that generator to the complete odd-prime split/retry scan and derives the
actual Frobenius residue for every admissible auxiliary prime.
[`SchoofCountReport59`](../lean/SchoofCountReport59.lean) retains all scan
counters, proves their aggregate bounds, and reconstructs actual cardinality
through the automatically selected prime prefix and CRT/Hasse. The memo core
uses a 2 GiB Lean limit; the combined geometry modules use 3 GiB after the
2 GiB compile exhausted its cap. These are mathematical and algorithmic
theorems. Current published-run resource receipts and the general-prime SEA
eta/isogeny identification remain open in [the queue](REMAINING_GAPS.md).
[`SchoofPublishedBudget59`](../lean/SchoofPublishedBudget59.lean) specializes
the complete bound to all smooth curves over the published field: exactly
16 odd-prime auxiliary residues, at most 33,456 component attempts and 15,941,068
zero-test calls. The report theorem rules out both wrong answers and search
exhaustion in this finite model. It does not assign an OS time/RAM cap.

The host benchmark now runs each counter in a fresh process and records both
counter time, process wall time and the OS peak working set, including runtime
overhead. Python uses [`GetProcessMemoryInfo`](https://learn.microsoft.com/en-us/windows/win32/psapi/process-memory-usage-information)
on Windows and `getrusage` on Unix; C# uses `Process.PeakWorkingSet64`.
Run `python scripts/check_schoof_host_routes.py --published` for all sixteen
published-curve executions. Progress is checkpointed after each route under
`outputs/benchmarks`; `--published --resume` accepts only matching source and
assembly hashes. The previous committed report is replaced only after every
new comparison passes. Memory is a process high-water measurement, not a
bound on allocation or a proof of portability to every machine.

**SEA checkpoint (2026-10-21):** Challenge 59's default Python and C#
counting path is the certified one: it checks every selected-prime observation
against independent manual Schoof, completes with exact CRT, and verifies the
returned transcript. The source-shaped Lean theorem proves that this route
returns the actual curve order even when every optional SEA candidate list is
wrong. The independently selectable fast SEA path still lacks the general-prime
eta/isogeny specialization and literal host refinement recorded in
[`RESEARCH_PAPERS.md`](RESEARCH_PAPERS.md). Work proceeds to Challenges 60–66
with that research obligation explicit; the certified path does not rely on it.

**Challenge 62 extractor (2026-10-20):**
[`ConcreteLll62Extractor`](../lean/ConcreteLll62Extractor.lean) proves that the
source-shaped first-match scan over the certified final matrix succeeds.
[`ConcreteLll62PublicCheck`](../lean/ConcreteLll62PublicCheck.lean) uses the
published generator's exact order to prove every accepted canonical scalar
is the true key, even if another row matches before row 1. Both focused and
integrated axiom audits compile under `-M2048` with foundational axioms.
The exact host LLL branch schedule remains a tested source-to-model boundary.

**Concrete 61–62 certificates (2026-10-20):** The Challenge 61 duplicated
ECDSA signature now has a Lean proof on the actual published curve base and
literal signature scalars: the new generator and public key are distinct,
and both verification paths reach the same finite point and x-coordinate.
See [`ConcreteDuplicateECDSA61`](../lean/ConcreteDuplicateECDSA61.lean) and
its separate arithmetic certificate. Challenge 62's generated
[`ConcreteBiasedECDSA62`](../lean/ConcreteBiasedECDSA62.lean) proves all twenty
integer lattice equations and the exact 22-coordinate witness. Python and
C# additionally check that their concrete LLL output contains that row.
The pinned 15,417-operation receipt matches both hosts, and the generated
Lean stages prove that replay from the exact host-shaped basis exposes the
witness at row 1 and recovers the fixture key. See
[`ConcreteLll62Result`](../lean/ConcreteLll62Result.lean) and the
[`receipt`](benchmarks/lll62-trace.json). These fixed-fixture results compile
and pass the integrated axiom audit at `-M2048`; general host control-flow
refinement and arbitrary-input LLL success remain open.

**SEA verification boundary (2026-10-20):** The default executable certified route
cross-checks accepted SEA observations with manual Schoof and completes by
exact CRT. The fast route is available by explicitly setting
`verify_observations=False` in Python or `verifyObservations: false` in C#.
Its general-prime eta/kernel interpretation and
source refinement remain unproved. The published parity harness now includes
all observation metadata, including diagnostics and Schoof cross-check count;
all sixteen full Python/C# published executions pass with identical metadata.
The independent `verify_certified_count` / `VerifyCertifiedCount` routines
recompute the full returned prime transcript, check its CRT width and Hasse
interval, and reject altered results. Both Challenge 59 checks invoke them.
The corresponding Lean certified-source theorem requires no fast SEA
eta/isogeny hypothesis; that optional research proof remains open.

**Challenge 60 finite search (2026-10-20):** Exact-order twist-coordinate
enumeration now visits each field residue at most once and reports exhaustion
explicitly. `TwistFiniteCoordinateSearch` proves the finite first-match loop
returns a witness when the published factor seed at offset four or combined
seed at offset zero passes the acceptance test. The existing concrete Lean
probe certificates establish the mathematical seed properties.
[`ConcreteChallenge60HostPredicate`](../lean/ConcreteChallenge60HostPredicate.lean)
identifies the modeled host acceptance test with all seven prime probes and
the combined-order probe, and proves that none of the eight modeled scans
exhausts. A source-language refinement of the Python/C# field, curve and
fixed-width ladder operations remains open.

Challenge 61's ECDSA verification now checks membership in the specified
prime-order subgroup for both generator and public point. The duplicate
domain helper validates the chosen private scalar and original signature
before changing the generator. Python and C# reject a concrete order-two
point on the same curve, matching the subgroup premise of the Lean model.

Run the certified counter with `python -m Python.Set8.sea 1009 2 3` or
`dotnet run --project CSharp -- --sea-count 1009 2 3`. Both commands emit the
same JSON report and progress on stderr. Add `--integer` for the integer eta
relation, or `--fast` to run the explicitly uncertified research path.

**Challenge 65 rank building block (2026-10-20):**
[`GCM64ProbeExistence`](../lean/GCM64ProbeExistence.lean) now uses the
verified word-to-field map and field basis to show that every nonzero
Challenge 64 candidate key has a distinguishing single-bit edit among the
first 128 columns, visible in the first tag bit. Its focused and integrated
axiom audits pass under `-M2048`. Literal packed-row and search-loop
refinement remain open.

[`GCM65Coordinates`](../lean/GCM65Coordinates.lean) proves the seventeen low
polynomial-bit coordinate functionals are independent.
[`GCM65TraceDual`](../lean/GCM65TraceDual.lean) constructs the corresponding
seventeen independent trace-dual power-basis elements in the verified
`GF(2^128)` field and proves their Moore matrix has trivial kernel.
[`GCM65RankObstruction`](../lean/GCM65RankObstruction.lean) and
[`GCM65AbstractFullRank`](../lean/GCM65AbstractFullRank.lean) give a direct
kernel proof for the abstract 2,176-column matrix using the first seventeen
output coordinates and all 128 input power-basis vectors. The abstract proof
explicitly covers the hosts' powers `2^1` through `2^17` by the bijective
field-squaring shift. The concrete affine rejection receipt is independent
of this rank theorem.
[`GCM65WordColumns`](../lean/GCM65WordColumns.lean) now proves each executable
word column denotes exactly its abstract field term and is binary-linear in
both its editable-bit coefficient and its input word. It also proves that
the source-shaped XOR accumulation of all seventeen columns denotes their
field sum. [`GCM65WordBasis`](../lean/GCM65WordBasis.lean) identifies the
hosts' 128 single-bit input words with the actual field power basis and each
low output bit with its field coordinate. Lean therefore proves the full
2,176-by-2,176 Boolean dependency matrix has a trivial homogeneous kernel.
The source-shaped map is proved XOR-linear in its editable coefficients, so
Lean also proves the entire square Boolean matrix map is bijective.
[`GCM65PackedRow`](../lean/GCM65PackedRow.lean) proves a source-shaped
bitwise-OR packer sets exactly the Boolean entry at each of the 2,176 column
positions, including the host's power-major/bit-minor ordering. The remaining
source refinement is the literal Python/C# row-building loop correspondence
and affine solver control flow.
[`GCM65DotParity`](../lean/GCM65DotParity.lean) proves that the fixed-width
manual shift-and-mask loop equals the parity of the packed row's Boolean inner
product. Python and C# compare their fast and manual routes on every affine
target, then validate all dense post-solve equations with the manual route. Its
seven focused endpoints and the integrated Set 8 audit use only standard
foundational axioms at `-M2048`.
The Set 8 cross-language report now hashes every one of the 2,176 by 17
forced packed `UInt128`/Python-int rows in the same little-endian order, so
the parity check detects any disagreement in the literal matrix contents.
The [pinned matrix receipt](benchmarks/gcm65-forced-matrix.json) is checked
against an independent direct word-column reconstruction of every forced
Python row; the C# report matches the same digest.

**SEA eta root-saturation bridge (2026-10-20):**
[`SEAEtaAssembledMonic`](../lean/SEAEtaAssembledMonic.lean)
proves monicity and exact `ell+1` degree for the finite source
relation and its serialized-array denotation.
[`SEAEtaAcceptedHostShape`](../lean/SEAEtaAcceptedHostShape.lean)
proves the accepted serialized array has `ell+2` cells and final
integer cell `1`, as checked by both hosts before factor-degree work.
[`SEAPrimeKernelRootSaturation`](../lean/SEAPrimeKernelRootSaturation.lean)
derives the complete order-`ell` kernel norm from a monic, degree-bounded
fiber with distinct eta roots at every actual cyclic kernel, and proves
that this root-saturated fiber is separable.
[`SEAPrimeRootCertifiedAtkin`](../lean/SEAPrimeRootCertifiedAtkin.lean)
therefore obtains the Atkin trace candidate from those conditions and
the explicit kernel Frobenius law.
[`SEAEtaSourceRootCertifiedAtkin`](../lean/SEAEtaSourceRootCertifiedAtkin.lean)
removes the separate monicity and degree premises for the source fiber.
[`SEAEtaAcceptedSourceAtkin`](../lean/SEAEtaAcceptedSourceAtkin.lean)
now consumes an accepted return from the actual low-first array degree
controller and derives inclusion of the curve's trace residue, using the
proved Newton-array denotation and kernel-root saturation. Its focused axiom
audit uses only `propext`, `Classical.choice`, and `Quot.sound`. This large
bridge compiles at `-M3072`; the smaller source and root-saturation modules
still compile at `-M2048`.
The root-saturation path now also avoids a separate squarefree-gcd premise:
distinct values on the actual kernels give an injective projective eta map,
which suffices for the Atkin trace argument. The executable host retains its
squarefree check. Lean now also proves that check succeeds for the exact
source Newton array whenever the stated distinct-kernel root laws hold;
the array denotation and manual derivative/Euclid steps are included.
The earlier focused `-M2048` audits pass.
The host relation's finite-field root, distinctness, and Frobenius
properties remain to be proved. The Frobenius premise is now restricted
to the enumerated order-`ell` kernels.

**SEA source budget and singleton (2026-10-20):**
[`SEAControllerGroupPrecheck`](../lean/SEAControllerGroupPrecheck.lean)
proves the Python/C# balancing-loop counts are exactly the lengths of
the lists produced by the CRT comprehension and signed-index steps.
[`SEAControllerBucketTable`](../lean/SEAControllerBucketTable.lean)
proves full-point dictionary lookup retains every colliding left
representative and its bounded scan equals the complete filter model.
[`SEAControllerSourceBudget`](../lean/SEAControllerSourceBudget.lean)
matches the candidate-count rejection guard to the pure bounded scan,
proves aborted scans return no result, and proves a returned singleton
is the actual trace under explicit per-prime and curve-order facts.
[`SEAControllerBudgetSufficiency`](../lean/SEAControllerBudgetSufficiency.lean)
proves the conservative `L + R(L + 1)` budget completes even if every
bucket collides. The four focused audits pass at `-M2048`. Literal host hash-map refinement
and derivation of all per-prime facts remain open.

**SEA complete prime-kernel enumeration (2026-10-20):**
[`SEAPrimeCyclicKernelExhaustive`](../lean/SEAPrimeCyclicKernelExhaustive.lean)
proves the projective list is an equivalence with every order-`ell`
subgroup of actual geometric torsion, then reindexes the eta product
over those kernels. [`SEAPrimeAllKernelEtaTrace`](../lean/SEAPrimeAllKernelEtaTrace.lean)
retains the actual curve trace from this all-kernel norm and a
kernel-level Frobenius law. The specialized finite-field eta identity
and equivariance remain explicit, unproved inputs; the focused axiom
audit passes at `-M2048`.

**SEA actual cyclic-kernel handoff (2026-10-20):**
[`SEAPrimeTorsionLineAction`](../lean/SEAPrimeTorsionLineAction.lean)
indexes `ell+1` distinct prime-order cyclic subgroups of actual
geometric torsion and proves actual Frobenius maps each full subgroup
onto its projective successor. A torsion basis is constructed by
[`SEAPrimeChosenTorsionBasis`](../lean/SEAPrimeChosenTorsionBasis.lean).
[`SEAPrimeChosenKernelEta`](../lean/SEAPrimeChosenKernelEta.lean)
transfers a geometric eta norm and kernel Frobenius law to the actual
Atkin trace candidate theorem. The audit passes at `-M2048`.
The general-prime modular equation to eta-kernel identity remains
unproved; the theorem keeps that premise explicit.

**SEA arbitrary-prime matrix bridge (2026-10-20):**
[`SEAPrimeProjectiveMatrixAction`](../lean/SEAPrimeProjectiveMatrixAction.lean)
proves the torsion-basis matrix's action on projective lines.
[`SEAPrimeActualTrace`](../lean/SEAPrimeActualTrace.lean)
and its determinant dependency prove that a represented actual
Frobenius matrix has trace equal to the cardinality trace and
determinant equal to the field size modulo any auxiliary prime.
These are audited at `-M2048`. The representation premise must still
be obtained from the accepted general-prime eta fiber, and source
branch refinement remains open.
[`SEAPrimeActualAtkin`](../lean/SEAPrimeActualAtkin.lean) proves
actual-trace inclusion in the Atkin candidate set once the squarefree
eta norm and one-step Frobenius law are supplied. It proves the field
size is nonzero modulo the auxiliary prime from the characteristic
assumption; those remaining eta hypotheses are not hidden.
[`SEAPrimeFrobeniusBasisMatrix`](../lean/SEAPrimeFrobeniusBasisMatrix.lean)
constructs the actual matrix in any chosen torsion basis. The newer
`checked_eta_retains_curve_trace_of_basis` endpoint uses that matrix
directly, so no external representation proof is required. It still
requires the eta norm and Frobenius law.

**SEA two-list early return (2026-10-20):**
The Lean modules from
[`SEAControllerCombinationList`](../lean/SEAControllerCombinationList.lean)
through [`SEAControllerEarlyReturn`](../lean/SEAControllerEarlyReturn.lean)
prove that the host-style CRT lists retain the true trace, its signed
indices create a full-point collision, and a complete singleton scan
returns that trace. [`SEAControllerBudgetedScan`](../lean/SEAControllerBudgetedScan.lean)
proves a modeled budget abort cannot return an incomplete match list.
All compile and pass focused axiom audits at `-M2048`. Sound per-prime
observations and literal Python/C# dictionary and
control-flow refinement remain open.

**SEA signed two-list inclusion (2026-10-20):**
[`SEAControllerTwoList`](../lean/SEAControllerTwoList.lean) proves that
the source's `r` and `r-m₂` lifts include the actual bounded trace and
that its order equation creates a full-point collision. The premise that
the host combination lists supply the correct congruences and the
dictionary/budget/source-loop refinement remain open. Its focused audit
passes at `-M2048`.

**SEA exact-completion controller (2026-10-20):**
[`SEAControllerFallback`](../lean/SEAControllerFallback.lean) and
[`SEAControllerExactCompletion`](../lean/SEAControllerExactCompletion.lean)
prove that full exact Schoof refinement of accepted multivalued Atkin
restrictions followed by the verified manual CRT recovers the actual
bounded trace. The finite auxiliary-prime selector supplies the CRT
coprimality and width. The proof assumes sound observations and exact
Schoof residues; early two-list/singleton returns and literal source
control flow still need a refinement proof. Both modules pass `-M2048`.

**Independent SEA observation check (2026-10-20):** The Python and C#
controllers use a certified default route that checks each Atkin or
Elkies candidate set with manual Schoof, repairs disagreements, and uses
exact CRT completion without point matching. The unchecked fast route is
available only when explicitly selected.
[`SEAControllerCertifiedObservations`](../lean/SEAControllerCertifiedObservations.lean)
proves soundness of this candidate check and recovery on the selected prime
prefix, conditional on exact Schoof and the observed-prefix correspondence.
[`SEACertifiedSchoofBridge`](../lean/SEACertifiedSchoofBridge.lean) then proves
the modeled source-shaped Schoof residue is exact at each selected prime and
derives the Hasse bounds. Its
[`arbitrary-candidate corollary`](../lean/SEACertifiedSourceCandidates.lean)
constructs the observation list from the selected prefix and proves recovery
for any candidate lists. The new modules and axiom audit pass at `-M2048`.
Literal host refinement remains open; the fast route still requires the
general-prime SEA geometry.
[`SEACertifiedHostFinish`](../lean/SEACertifiedHostFinish.lean) additionally
proves the exact raw candidate-membership guard used by the hosts after
canonicalization and full refinement. The certified host traversal now
follows selected-prime order. The theorem and focused audit pass `-M2048`.
[`SEACertifiedHostResult`](../lean/SEACertifiedHostResult.lean) composes the
selected-prime trace recovery, Hasse guard, and raw candidate-membership
guard with the host-shaped `finish` step. Its mathematical source model
returns the actual curve cardinality for arbitrary proposed SEA candidate
lists. Literal Python/C# execution refinement remains open.
In certified mode, an arithmetic/argument failure inside an SEA branch is
recorded on its observation and completed with manual Schoof. The default
fast mode still raises the error for investigation.

**Accepted level-three host Atkin route (2026-10-20):**
The checked Newton rows, trimmed low-first specialization, source or
fast cached degree return, geometric eta orbit, and actual curve trace
are now connected in Lean. A modeled successful nonexceptional
level-three branch retains the true trace residue using determinant
`q mod 3`. [`SEAThreeAcceptedHostTrace`](../lean/SEAThreeAcceptedHostTrace.lean)
is the final theorem; its axiom audit has only foundational axioms.
The dense host composition needs `-M3072`, while the fiber and
orbit-matrix components pass at `-M2048`. Acceptance totality, literal
runtime refinement, exceptional fibers, and general-prime SEA remain.

**Level-three actual trace transport (2026-10-20):**
The eta point Frobenius is now proved equal to the finite-field
point-count Frobenius, and its characteristic equation with the actual
curve-cardinality trace is proved through the additive point action
and geometric three-torsion. Generic conjugation through a torsion
basis and the moved-line matrix-trace rule are also proved. The
checked eta orbit is proved to move that line.
[`SEAThreeMatrixDefinition`](../lean/SEAThreeMatrixDefinition.lean) and
[`SEAThreeMatrixCharacteristic`](../lean/SEAThreeMatrixCharacteristic.lean)
prove the exact named-matrix equation, and
[`SEAThreeActualTrace`](../lean/SEAThreeActualTrace.lean) proves that the
Atkin candidates retain the actual cardinality trace modulo three.
The proved matrix determinant equals the field size modulo three, so
the candidate set has the host's expected determinant parameter.
This closes the generic nonexceptional level-three trace handoff.
The focused proofs and audits pass under the 2 GiB cap with only
foundational axioms. Exceptional fibers, general-prime eta geometry,
and literal host refinement remain.

**Generic level-three Atkin candidate (2026-10-20):**
[`SEAThreeAtkinCandidate`](../lean/SEAThreeAtkinCandidate.lean)
combines the checked nontrivial fiber orbit with the actual eta norm
and same-basis Frobenius matrix. It derives a nonsquare discriminant
and retains the torsion-matrix trace in the candidate set. The focused
audit passes at `-M2048` with foundational axioms. The later theorem
above relates this trace to the curve's integer point-count trace;
exceptional fibers,
general-prime eta geometry, and literal host refinement remain.

**Actual level-three eta matrix action (2026-10-20):**
[`SEAThreeProjectiveMatrixAction`](../lean/SEAThreeProjectiveMatrixAction.lean)
uses the same chosen three-torsion basis as the indexed eta norm to
construct the actual Frobenius matrix. Its projective action is proved
equal to Atkin's `powerImage`, and indexed eta values satisfy the
matching `q`-power law. The focused standard-axiom audit passes at
`-M2048`. The generic level-three norm and one-step matrix law are
closed; the newer theorem above also closes the nontrivial-orbit
candidate step. The integer-trace handoff is closed above; exceptional fibers,
general-prime norm, and literal host refinement remain.

**Indexed level-three eta norm and Frobenius (2026-10-20):**
[`SEAThreeEtaIndexedNorm`](../lean/SEAThreeEtaIndexedNorm.lean)
uses a chosen torsion basis to index all actual cyclic source kernels
by `Option (ZMod 3)` and proves the exact finite-base-field eta norm
in that index shape. [`SEAThreeEtaIndexedFrobenius`](../lean/SEAThreeEtaIndexedFrobenius.lean)
proves the conjugated actual Frobenius permutation acts on eta values
by `q`th powers. Both focused audits pass at `-M2048` with standard
foundational axioms. The matrix identity is proved in the newer entry
above; exceptional fibers and general-prime levels remain open.

**Generic level-three algebraic eta norm (2026-10-20):**
[`SEAThreeEtaAlgebraicNorm`](../lean/SEAThreeEtaAlgebraicNorm.lean)
proves the fiber polynomial equals the product of `X - eta(K)` over
every actual order-three cyclic source subgroup, also after
coefficient extension from a finite base field. Its focused
standard-axiom audit passes at `-M2304`. The indexed norm and its
matrix action are proved above; exceptional fibers and general-prime
norm remain.

**Actual generic level-three Frobenius law (2026-10-20):**
[`SEAThreeFrobeniusPoint`](../lean/SEAThreeFrobeniusPoint.lean)
constructs the coefficient-fixing field automorphism's additive action
on source points and cyclic order-three lines.
[`SEAThreeFiniteFrobenius`](../lean/SEAThreeFiniteFrobenius.lean)
specializes this to the actual `q`-power point map over an algebraic
closure of a finite field. Its eta-root permutation sends `h` to `h^q`.
The focused standard-axiom audits pass at `-M2304`. Exceptional fibers
and general-prime algebraic SEA remain.

**SEA level-three generic classification (2026-10-19):**
[`SEAThreeOrderThreeLines`](../lean/SEAThreeOrderThreeLines.lean)
proves the actual source curve has at most four cyclic order-three
subgroups, using its 3-torsion equivalence with `(ZMod 3)²`.
[`SEAThreeEtaLineBijection`](../lean/SEAThreeEtaLineBijection.lean)
then proves the four distinct generic eta roots biject with precisely
those subgroups, with a unique eta value for every subgroup. The value
is the proved rational expression `-9(3A+x²)/(A+3x²)` for the abscissa
of either nonzero kernel point. Focused
axiom audits pass at `-M2048` and `-M2304`. The canonical eta coordinate
is proved natural under a field automorphism with transported point
abscissa and line; the actual finite-field Frobenius point transport is
proved above.

**Earlier SEA level-three fiber update (2026-10-19):** Lean proves the eta fiber
has degree four and, away from `j=0,1728`, four distinct geometric roots.
Each generic root now has a unique actual cyclic order-three source
line, independent of the Tate cube-root and coordinate choices; distinct
roots yield distinct lines. The recovery equation
`h(A+3x²)+9(3A+x²)=0` has a proved nonzero coefficient of `h`.
The two exceptional fibers each have two distinct values, with
multiplicities `3+1` and `2+2` from their exact factorizations. The
focused `-M2048` axiom audits are clean. The generic surjectivity is
proved above; exceptional multiplicities remain. The generic
Frobenius action is proved in the newer entry above.
Python and C#
both defer `j=0,1728` to exact Schoof; focused tests check both Atkin
and Elkies branches make that choice. The complete counter gives orders
`102` and `100` for the two corresponding smooth curves over `F_101`,
and every observation uses Schoof.

**SEA accepted actual-target update (2026-10-19):** Lean now identifies
the accepted source-shaped integer Newton target with the actual
extension-field Velu quotient's `a4,a6` and complete kernel root sum.
The field-generic local proof also establishes the short quotient curve,
and Galois descent places it over the base field. These results hold for
`0 < d` and `max(7, 2d+1) < p`, pass the focused standard-axiom audit, and use
`-M2560` for the dense modules. A checked eta proposal is also proved to be
that quotient target, while eta completeness and literal Python/C#
control-flow refinement remain. The small-degree cases in characteristics
5 and 7 require a separate local argument.
The general Elkies hosts defer `p <= max(7, ell)` to exact Schoof rather
than accepting a target outside the proved coefficient range.
The finite eta Newton-row theorem derives `ell+1 < p` from this guard and
primality of `ell` and `p`.
The general Atkin candidate scan has a Lean proof that it retains the true
trace. The checked fiber remainder and gcds yield exact Frobenius periods
for every root. The sharpened handoff derives root membership, injective
eta values, nonsquare discriminant, and the actual trace candidate from a
finite-field norm over projective torsion lines and a one-step Frobenius law.
Proving that norm and law for the actual specialized eta equation, and
refining literal Python/C# arithmetic, remain open.

**SEA target update (2026-10-19):** Lean identifies the actual rational
cyclic Vélu quotient coefficients and every retained host recovery cell.
The low-first integer Newton check, including each `% p` reduction, now
maps to the complete cyclic-kernel root sums over an extension field.
`SEAVeluAcceptedSourceTarget` uses the source-factor and checked-retry
certificate to prove root closure for an accepted kernel in an algebraic
closure. All new bridge modules and
focused axiom audits pass at `-M2048`. The actual extension-field quotient identity is proved in the update above;
eta selection and literal Python/C# execution refinement remain open. Earlier SEA checkpoints
below record the path to this result; the current obligations are in
[RESEARCH_PAPERS.md](RESEARCH_PAPERS.md).

**SEA function-field update (2026-10-18):** the actual source curve now
has a proved embedding into the original-parameter Laurent field. Its
generic coordinates and cyclic polynomial evaluations map to the host
source series, and the even substitution is formally identified with
`t ↦ z²`. The invariant derivation and normalized Vélu target still need
transport, followed by eta-selected target identification. This
supersedes the earlier source-lift gap noted below.

**SEA source update (2026-10-18):** the actual cyclic kernel's Laurent
logarithmic derivative and its derivative are connected to the canonical
host quotient, including exact pole corrections. This is axiom-audited
source geometry. The normalized Vélu target and eta-selected target still
need finite-field transport proofs.
The actual source abscissa is now proved transcendental in the host's even
Laurent parameter. Extending this to the original curve parameter and
transporting the function-field derivation are the next geometric steps.

**SEA analytic update (2026-10-18):** Lean proves the full normalized and
indexed complex torus-to-curve group isomorphisms. The source-to-indexed
target point map is a surjective additive homomorphism with the proved
order-`ell` cyclic kernel. Earlier "addition open" notes below are historical
steps superseded by this result. The marked eta-value interpretation,
finite-field transfer, host refinement, and remaining Set 8 obligations
are still open.

Set 8 now means the ten officially published challenges 57–66.  The reviewed
code does not call Sage, Mathematica, a lattice package, a finite-field
package, or a GCM convenience API.  AES-ECB remains the primitive beneath the
repository's own CTR and GHASH implementation.

Current counting checkpoint (2026-10-16): general Schoof mathematical source
correctness now includes actual cardinality, automatic prime selection and
all four published result theorems. The general SEA implementation uses
both Elkies and Atkin, in Python and C#, with integer and field coefficient
routes, signed matching and bounded Schoof refinement. Sixteen complete
published SEA executions pass. Twelve complete published Schoof executions
pass on three of the four curves; the b=727 curve remains in the live batch.
The focused Lean gate passes 453 theorem
dependencies, including 102 general SEA results. Whole cyclic-kernel
identification, its normalized coordinate constant and the complete signed
Frobenius argument now pass. Complete SEA formalization still has the
analytic isogeny, finite-field specialization, and source/resource gates listed in
[RESEARCH_PAPERS.md](RESEARCH_PAPERS.md); the older progress notes below
are historical checkpoints.

Analytic SEA checkpoint (2026-10-17): Lean now identifies the analytic eta
quotient, after the source's exact pole shift, with a quotient of convergent
pentagonal coefficient sums. The complete ordinary translated quotient is
the expected primitive-root twist of that ratio, and the exceptional Fricke
quotient is its scaled reciprocal, including all Newton powers. These 20 new
theorems build and pass axiom
audit at `-M2048`;
the subsequent checkpoints below supply local formal-series evaluation and
the global modular trace identity.

The next twenty-four Lean theorems prove absolute convergence and analytic
evaluation of the formal Euler numerator powers, using the exact source
convolution as a Cauchy product. They build and pass axiom audit at `-M2048`.
They bound the source's recursive inverse coefficients by `2^n`, prove
convergence for the substituted Euler denominator on `2*|q|<1`, and evaluate
the complete formal quotient and all Newton powers as convergent Euler ratios
there. Reindexing proves the denominator is exactly `E(q^ell)`, and the source
unit's full series value matches the analytic eta quotient after its pole shift
at upper-half-plane arguments satisfying the cusp bound. Extending beyond
this cusp disk was not needed for the later global trace proof; the
cyclic-isogeny-fiber interpretation remains open.

The ordinary analytic-conjugate bridge now evaluates the same source unit
at every primitive-root-twisted local parameter and matches all Newton
powers, including the exact `i*v` phase. It also evaluates the literal
formal Laurent coefficient stream; the negative pole phase cancels the
analytic root phase. Alongside the previously proved finite host-prefix
theorem, this identifies the ordinary retained coefficients with that
analytic expansion locally. Its thirteen new Lean theorems pass a separate
`-M2048` serial build and axiom audit. The next fifteen Lean theorems identify
the complete manual reciprocal with a swapped Euler quotient, prove its local
absolute convergence, and evaluate the literal exceptional positive-shift
Laurent stream as the analytic Fricke conjugate with the exact source scalar.
They pass a separate `-M2048` serial build and axiom audit. Later Lean modules
now prove global modular descent and the exact finite `j` polynomial identity
for the analytic trace. A further bridge identifies the modeled finite
generator row with that trace polynomial through every coefficient needed by
extraction. Lean now also proves that Newton assembly of the finite row is
the product over the `ell+1` explicit analytic conjugates, including a root
theorem for each. A further Lean bridge identifies every prime-level
`Γ₀(ell)` coset with its canonical projective first-column direction.
`SEAPrimeCyclicSubgroups` identifies those coordinates with the `ell+1`
scalar-generated additive subgroups of `(ZMod ell)²`, each of order `ell`.
`SEAEtaCosetCyclicSubgroup` proves the complete coset-to-subgroup bijection
and reindexes the analytic norm over all those subgroups with multiplicity.
`SEAUnitTorusTorsion` proves the `ell`-torsion of the real two-torus is
`(ZMod ell)^2`. `SEAComplexLatticeCoordinates` proves that the upper-half-plane
basis `(1,tau)` carries `Z^2` precisely to its period lattice.
`SEAComplexTorusQuotient` descends this to an additive equivalence
`C/(Z+tau Z) ~= (R/Z)^2` and identifies the complex torus's full
`ell`-torsion with `(ZMod ell)^2`. `SEAComplexTorusCyclicFiber` then maps the
eta cosets injectively to `ell+1` order-`ell` subgroups in that torsion group,
with the reduced first column giving each generator.
`SEAPrimeLineExhaustive` proves every prime-order subgroup of `(ZMod ell)^2`
is a scalar line, and `SEAComplexTorusFiberComplete` transports this to a
bijection between eta cosets and **all** order-`ell` subgroups of the complex
torus torsion. `SEAComplexTorusAllCyclic` proves every order-`ell` subgroup
of the entire complex torus lies there and extends the bijection to the
ambient torus. `SEAComplexLatticeIsogeny` proves each such subgroup lifts to
a prime-index superlattice containing `Z+tau Z`, every prime-index
superlattice arises this way, and the two quotient groups are additively
equivalent. The analytic elliptic-curve and quotient-value identity, finite-field
specialization, and Python/C# runtime refinement remain open; see
[the research-paper ledger](RESEARCH_PAPERS.md).
`SEAComplexLatticeNormIndex` further checks the ordinary-coset sign:
the representative line `(r,-1)` becomes the positive-parameter line
`(r,1)` after `r ↦ -r`. Lean proves that `(tau+r)/ell` maps to this line
in the complex torus and belongs to the corresponding superlattice, then
indexes the analytic norm by those superlattices without losing repeated
values. The eta value on each quotient still needs proof.
`SEAComplexPeriodPair` now identifies the same base lattice with Mathlib's
period pair and imports the Weierstrass P periodicity and cubic equation at
that exact lattice. This is a curve-equation bridge; the torus-to-curve
bijection and eta quotient-value formula are still open.
`SEAComplexQuotientPeriods` further constructs each ordinary analytic
quotient parameter in the upper half-plane and proves its period lattice
is contained in the matched prime-index superlattice.
`SEAComplexOrdinaryPeriodEquality` proves the reverse inclusion: the finite
torsion line is generated by the complex class of `(tau+r)/ell`, and any
lift differs from an integral multiple of that generator by a base period.
The ordinary period lattice therefore equals the indexed superlattice.
`SEAComplexExceptionalPeriodEquality` identifies the exceptional
superlattice exactly with the period pair `(1/ell,tau)`. Together, the
ordinary and exceptional theorems give exact lattices for all `ell+1`
cyclic quotients. Their analytic eta values as elliptic-curve invariants
are the next geometric step.
`SEAComplexAllQuotientPeriods` provides a single all-index theorem and
an additive equivalence from each quotient complex torus to its exact
target-period torus. Analytic curve uniformization and the eta-value
identity remain separate.
The exceptional target pair `(1/ell,tau)` is homothetic to both
`(1,ell*tau)` and `(1,-1/(ell*tau))`; Lean proves the latter by scaling with
`-1/tau`, matching the exceptional Fricke analytic argument exactly.
`SEAComplexEtaQuotientCoordinates` gives one all-index parameter and proves
the existing analytic eta conjugate equals evaluation at that parameter;
ordinary branches use `(tau+r)/ell`, while the exceptional branch uses
`-1/(ell*tau)`. This is an exact coordinate identity, with modular
basis-independence still to establish.
`SEAComplexEtaNormFiber` now reindexes the completed finite SEA polynomial
as the product of those exact analytic quotient-parameter values over all
prime-index period lattices, retaining multiplicities.
The source eta quotient is also proved invariant under `Gamma0(ell)` at
each quotient parameter. The outstanding modular step is the equivalence
between marked-isogeny basis changes and that subgroup action.
Lean now proves this equivalence for integral determinant-one coordinate
matrices: equality of their marked first-column lines is equivalent to a
`Gamma0(ell)` transition, and the corresponding eta values agree. The
remaining step is to identify every marked elliptic-curve isomorphism with
that matrix model.
Weierstrass P is now proved periodic and satisfies the cubic equation at
each exact ordinary and exceptional quotient lattice. The torus-to-cubic
analytic bijection remains to prove.
The P function and its derivative now descend as well-defined functions on
each quotient torus; their cubic equation holds at every nonzero class.
`SEAComplexWeierstrassCurve` translates that equation into Mathlib's
elliptic-curve model, proves the exact discriminant formula
`g₂³ - 27g₃²`, and maps zero to infinity and nonzero torus classes to
`(℘, ℘'/2)` under an explicit nonvanishing premise. It also proves P is even
and its derivative odd on the quotient torus. Analytic discriminant
nonvanishing and bijectivity are established below; group-law correspondence
remains the uniformization step. `SEAComplexWeierstrassNegation` proves the first
group-law compatibility case: the curve-point map preserves additive
inverses for every torus class, assuming that discriminant is nonzero.
`SEAComplexCurveKernel` proves the source-to-quotient torus projection has
the previously classified analytic order-`ell` subgroup as its exact kernel,
identified by equality of their lifted period lattices. Under the same
nonzero-discriminant premise, precisely those `ell` source classes map to
infinity on the target Mathlib Weierstrass curve; the composite also
preserves inverses. Bijectivity is proved below; addition preservation is
still necessary before calling this a curve isogeny.
The raw cubic-point route proves the same `ell`-element infinity fiber
without a discriminant hypothesis. It records the equation and point at
infinity directly, then proves it agrees with the Mathlib elliptic-point
map. The curve group law still needs the addition proof.
`SEAComplexLatticeEisenstein` identifies Mathlib's lattice Eisenstein sums
with its modular Eisenstein series by reindexing through the period basis.
`SEAComplexLatticeEisensteinBase` proves the exact weight-four and weight-six
normalizations, including the zeta-six constant. `SEAComplexLatticeScaling`
and `SEAComplexExceptionalEisenstein` transfer those identities to the
exceptional quotient lattice. `SEAComplexAllDiscriminant` then proves the
normalized identities, nonzero discriminant, and elliptic-curve status for
every ordinary and exceptional quotient. The actual curve-point map has
an unconditional zero fiber of exactly `ell` source classes.
`indexedEllipticPointMap` supplies this map without a caller-provided
discriminant proof, identifies its zero fiber with the analytic subgroup,
and proves that it preserves negation. Bijectivity is proved below; its
addition law, marked-moduli interpretation, and finite-field
specialization remain separate obligations.
It is also constant on each coset of the exact analytic kernel: Lean proves
`map(q+k)=map(q)` for every kernel element `k`, and hence equal images for
source classes differing by that kernel. This does not establish the
addition law for two arbitrary source classes.
`SEAComplexJInvariant` identifies the actual source curve's algebraic `j`
with the repository's analytic `j` at the source parameter, and each
quotient curve's algebraic `j` with that function at the very parameter used
by its eta conjugate. For the exceptional branch, Lean proves that the
scaled parameter and Fricke parameter differ by the modular `S` action and
uses the proved modular invariance of `j`. The target-`j` coordinate link
therefore no longer depends on a uniformization assumption. Interpreting
the eta factor as an intrinsic marked-curve invariant still needs the
marked-moduli theorem; arbitrary-point addition is open. Bijectivity is
proved below.
`SEAComplexJNormBridge` rewrites the finite Newton generator in the actual
source curve's algebraic `j` and proves it equals the analytic eta norm over
all exact prime-index quotient period lattices, including repeated factors.
`SEAComplexJModelIsomorphism` proves ordinary quotient curves are the
standard Weierstrass curves at their eta parameters by definition. For
every index, including the exceptional branch, equality of proved `j`
values and Mathlib's separably closed-field theorem supply an invertible
Weierstrass change of variables to that standard curve over `ℂ`. This
establishes algebraic curve-model equivalence; the analytic point map and
marked subgroup still require addition, bijection, and marking proofs.
`SEAComplexExceptionalCurveScale` strengthens the exceptional branch with a
concrete invertible change of variables: scaling by `ell` carries its
Weierstrass cubic to the standard cubic at `ell*tau`. The weight-four and
weight-six coefficient identities follow from the proved period-lattice
Eisenstein scaling, not merely from equality of `j`. Its four focused
endpoints pass the standard-axiom audit. `SEAComplexFrickeCurveScale` then
proves the weight-four/six modular `S` transformations and supplies the
direct exceptional change `u=-1/tau` to the cubic at the Fricke eta
parameter. Its all-index theorem specifies this change for the exceptional
branch and the identity change for ordinary branches, strengthening the
earlier same-`j` existence result. All nine focused endpoints pass the
standard-axiom audit. The analytic group map, marked eta value and
finite-field descent remain open.
`SEAComplexTorusFirstIso` proves the indexed source-to-target torus
projection is onto and applies the additive first isomorphism theorem:
the source complex torus modulo its exact analytic order-`ell` kernel is
additively equivalent to the target-period torus. It also identifies the
range of the source-to-curve map with the range of the target torus's
Weierstrass point map. Three focused endpoints pass the standard-axiom
audit. The addition law is now isolated in that last torus-to-curve map;
bijectivity is proved below.
`SEAComplexFrickePointEquiv` lifts the exceptional Fricke scaling from
coefficients to actual nonsingular curve points. It proves both directions
of the transformed cubic equation, constructs inverse point maps, and shows
the forward map preserves negation. Its all-index equivalence uses the
Fricke map for the exceptional quotient and identity for ordinary quotients,
and preserves negation in both cases. Eight focused endpoints pass the
standard-axiom audit. `SEAComplexFrickeAddition` proves the vertical,
secant, and tangent branches of the affine group law are preserved by this
scaling, then supplies an additive equivalence for every quotient index.
Its twelve focused endpoints pass the standard-axiom audit.
`SEAComplexWeierstrassScaling` reindexes Mathlib's full lattice sums to
prove the exact `℘` and `℘'` homothety laws at every indexed SEA quotient,
including the exceptional Fricke period change. It also derives the
explicit Fricke coordinates `τ² ℘` and `-τ³ ℘'` of the normalized parameter,
matching the algebraic point equivalence. Its eight focused endpoints
pass the standard-axiom audit. Compatibility of the analytic Weierstrass
point map with torus addition and marked eta interpretation remain open;
its bijectivity is proved below.
`SEAComplexWeierstrassTorusScale` upgrades the same lattice homothety to an
explicit additive equivalence of each quotient torus with the normalized
parameter torus. It proves the representative formula for every index;
five focused endpoints pass the standard-axiom audit.
`SEAComplexAnalyticPointCompatibility` descends the analytic point maps to
the full quotient tori and proves their commuting square with the torus
and curve equivalences, including the lattice class at infinity and every
ordinary/Fricke index. Seventeen focused endpoints pass the standard-axiom
audit. `SEAComplexUniformizationReduction` then proves that addition and
bijectivity for one normalized analytic map transport to every indexed
quotient; its two endpoints pass the same audit. The normalized analytic
addition law remains open; bijectivity is proved below.
`SEAComplexNormalizedPointNegation` proves that this normalized torus map
sends zero to infinity and preserves inverses. Its two focused endpoints
pass the standard-axiom audit; arbitrary addition remains open.
`SEAComplexWeierstrassDifferential` derives the global second- and
third-derivative identities for `℘` from the cubic, using analytic
continuation across critical points. `SEAComplexWeierstrassLaurent` fixes
the leading coefficients `z²℘(z) → 1` and `z³℘'(z) → -2` at the origin.
`SEAComplexWeierstrassImmersion` uses smoothness of the actual curve to
prove that `℘'` and `℘''` cannot both vanish off the lattice. All eleven
focused endpoints pass the standard-axiom audit at `-M2048`. These are
inputs to the still-open full addition law. Surjective uniformization is
proved below.
`SEAComplexWeierstrassLocalInjectivity` uses the complex inverse function
theorem to make the coordinate pair `(℘, ℘')` injective on a lattice-free
neighborhood of each regular point. Its focused endpoint passes the same
audit. Global injectivity follows from the next proof.
`SEAComplexAnalyticODEUniqueness` proves local uniqueness for the second-order
equation by comparing analytic orders of zeros. Equal `℘` and `℘'` data
make the translated functions locally equal; analytic continuation extends
this across the connected complement of their pole sets. A pole-order
contradiction proves their inputs differ by a period.
`SEAComplexNormalizedTorusInjectivity` covers the point at infinity and
proves the full normalized torus map injective; the indexed theorem covers
every ordinary and exceptional Fricke quotient. The regular `℘` fibers
are classified up to sign. All nine focused endpoints pass the
standard-axiom audit at `-M2048`.
`SEAComplexWeierstrassReciprocalOrder` and
`SEAComplexWeierstrassSurjectivity` prove that `℘` attains every complex
value off the lattice: omitting a value would extend `1/(℘-a)` through
every double pole, giving a bounded entire periodic function contrary to
Liouville. `SEAComplexNormalizedTorusSurjectivity` then uses the cubic
equation and the two signs represented by `z` and `-z` to prove the full
torus-to-curve map bijective. `SEAComplexIndexedTorusSurjectivity`
transports this to every ordinary and exceptional Fricke quotient. The
four proof modules and four focused audits build at `-M2048` and report
only standard axioms. Arbitrary addition remains open.
The next addition step has a proved generic differential input:
`SEAComplexSecantAlgebra` verifies the cubic secant identity, and
`SEAComplexSecantDifferential` proves that the moving chord's slope
differentiates to `x-x₃` and its proposed `x₃` differentiates to the
proposed `y₃`, away from coincident `℘` values. Their focused audits use
only standard axioms. `SEAComplexSecantPoint` proves these proposed
coordinates are Mathlib's actual elliptic-curve sum; its three focused
endpoints use only standard axioms. Analytic identification with
`℘(z+w)` and the tangent/vertical cases remain.
The exact secant cancellation formula plus the existing Laurent limits
prove `(x₃(z)-℘(w))/z → ℘'(w)` as `z → 0` off the lattice.
`SEAComplexSecantOrigin` extends `x₃` with those initial data, and
`SEAComplexSecantAnalyticOrigin` proves the extension analytic at zero.
`SEAComplexSecantCubic` proves its first-order cubic differential equation
on the generic secant domain. The cubic-to-second-order lemma,
analytic uniqueness, and continuation across the countable exceptional
set now prove the global chord identity. The half-period theorem makes
critical points countable; an auxiliary point reduces tangent and vertical
cases to three generic additions. Lean now proves the normalized and every
indexed torus-to-curve map additive and bijective. It also proves the
existing source-to-target elliptic map additive and surjective with its
classified order-`ell` kernel. `SEAComplexIndexedIsogenyFirstIso.lean`
identifies the source torus modulo that kernel with the target elliptic
curve as additive groups. See `SEAComplexIndexedIsogeny.lean` and its
focused axiom audit. Marked moduli, finite-field transfer, and host
refinement remain.

The marked-kernel bridge now identifies each eta coset with an actual
order-`ell` subgroup of the source complex elliptic curve. The indexed
source-curve map is a surjective additive homomorphism with exactly that
kernel, and the quotient by it is additively equivalent to the indexed
target curve. Kernel equality is equivalent to the `Gamma0(ell)` matrix
transition and implies equality of the corresponding analytic eta value.
The three modules `SEAComplexMarkedKernel`,
`SEAComplexMarkedKernelIndex`, and `SEAComplexMarkedIsogeny` and their
focused audits build at `-M2048` with only standard foundational axioms.
An arbitrary marked-curve moduli theorem, finite-field specialization and
executable source refinement remain open.

The classification is complete at the source complex curve level:
`SEAComplexEllipticKernelComplete` gives a bijection from eta cosets to
*all* order-`ell` elliptic subgroups, and proves there are `ell+1` of them.
Its focused audit passes with only standard foundational axioms.

`SEAComplexEllipticEtaNorm` reindexes the finite SEA generator as the
analytic norm over all of those actual source elliptic kernels. Every
factor is the eta value at the indexed quotient parameter whose
source-curve isogeny has that exact kernel. Its three focused endpoints
pass at `-M2048` with only standard foundational axioms. The analytic
source-curve fiber meaning is therefore closed; finite-field transfer and
executable host refinement remain.

The arithmetic reduction gate has begun. The exact integer Newton
recurrence yields the same polynomial as direct prime-field Newton recovery
when the field characteristic exceeds the degree. The generator's manual
convolution, finite powers, unit inverse and descending `j` extraction also
commute with coefficient reduction. These two new Lean modules and focused
audits pass with only standard foundational axioms. The Python eta tests
pass 65/65, including integer/direct field parity. The proof still needs
the literal host recurrence and a finite-field isogeny interpretation.

The source eta quotient unit and normalized `j` unit now also commute
with integer-to-field reduction, including the Euler substitution and
manual reciprocal. The combined extraction theorem maps an entire
descending relation row when its Newton target stream maps correctly.
The seven new focused endpoints pass at `-M2048`; the subsequent target-row
and weighted-Newton bridges address the arithmetic, while finite-field
isogeny roots remain to be proved.

`SEAEtaTargetRowSpecialization` bridges the actual finite-field host's
weighted ordinary-plus-exceptional row to its integral target-cell
formula, under explicit primitive-root and retained-precision conditions.
It also proves the integer target cell and its descending `j` extraction
reduce coefficientwise to the finite-field versions. All four focused
endpoints pass the standard-axiom audit at `-M2048`. The weighted Newton
loop still needs literal refinement and unconditional integer
divisibility;
finite-field isogeny roots are a separate geometric gate.

The pole-weighted Newton array recurrence now has a cellwise Lean model
in `SEAEtaWeightedNewtonSpecialization`. Exact integer rows reduce to
direct finite-field recovery for `p` above the polynomial degree. A
checked integer quotient is proved to satisfy the recurrence, including
its divisibility check. The composed theorem uses the actual eta target
cells on both sides and covers the extracted `j` relation row. Seven
focused endpoints pass at `-M2048`. The literal Python/C# loop refinement
and proof that every required integer
division succeeds remain open.
The C# Set 8 checks now compare both eta routes at seven levels and
three fields; `--eta-routes-check` passes independently of the full
challenge run.

The source-shaped finite host loops are now connected without a root-of-unity
assumption. `SEAEtaFiniteHostLoop` equates each retained ordinary and
exceptional power-array cell with the integral target formula over any
commutative ring. `SEAEtaFiniteNewtonLoop` equates the finite `j=1..i`
convolution and pole-shift sum with the weighted recurrence, proves that
recovery reads only retained cells, and carries accepted integer divisions
through to the direct finite-field extracted `j` row. The actual
`v+2+verificationTerms` precision suffices through stage `ell+1`. Ten
focused endpoints pass at `-M2048` with standard foundational axioms.
Unconditional integer divisibility, literal Python/C# language semantics
and finite-field isogeny roots are still open.

For the following Elkies kernel construction, the thirty-endpoint
`SEAElkiesKernelSeriesExtraction` audit proves the host-shaped
Weierstrass coefficient and exponential-series recurrences determine
unique retained prefixes. Its descending extraction produces a monic
candidate with zero residual in all retained cells. The source-shaped
residual-subtraction loop picks the same pivot, writes the same low-first
kernel coefficient, and zeros each visited cell.
The accepted exponential-loop divisions force `d<p`. The normalized host
cells are coefficients of a formal power series, and its differential
identity implies the exact finite cell recurrence. Clearing the pole of an
invertible Laurent parameter yields the finite normalized polynomial sum.
The normalized host series equals a bounded-degree polynomial evaluated
at `t⁻¹U(t)` after multiplying by `t^d`. `SEAElkiesLaurentKernel` applies
this equation to the genuine cyclic x-kernel and host `wpUnit` stream.
`SEAElkiesKernelSeriesCorrectness` adds a three-endpoint proof that the first
logarithm cell has the genuine cyclic kernel's subleading sign and that the
loop recovers every coefficient of that kernel when the prescribed
source/target logarithmic-derivative identity holds. The third endpoint
replaces those finite premises with one formal power-series derivative
identity for the actual cyclic kernel. The analytic eta/Vélu
target-series identity and literal host-language refinement remain open.
`SEAElkiesVeluPair` adds twenty-six audited results: for the genuine odd cyclic
subgroup, the actual normalized Vélu `x` pullback equals an explicit finite
rational-function sum over its distinct kernel abscissae. The proof resolves
the identity term, `P,-P` pairing, both actual secant translations, and the
shared-abscissa rational algebra. The map also equals
`(2d+1)X - 2Σuᵢ - ΣLᵢ`; for any derivation satisfying the
short-Weierstrass equations, `Lᵢ` is its genuine second logarithmic
derivative. The canonical `2Y d/dX` derivation on the actual function field
satisfies both differential equations, so the whole-subgroup identity is
unconditional. The reciprocal root sum equals the logarithmic derivative
of the genuine cyclic x-kernel polynomial, so the normalized Vélu pullback
is expressed directly through that polynomial and its derivative. This
matches the kernel polynomial's one root per sign pair.
Identifying the host's `wpUnit` with the actual curve's invariant-parameter
expansion, deriving the source/target differential identity, and identifying
the eta-derived finite-field target curve remain open.

The next Lean bridge uses the even parameter `t=z²`: its weighted second
operator is `Q+2tQ'`, so degree `k` requires division by `2k+1` rather than
an unchecked characteristic-zero integration. `SEAElkiesDerivativePrefix`
proves the exact accepted-denominator condition and host recurrence;
`SEAElkiesWeightedRecovery` composes it with actual cyclic-kernel recovery.
`SEAElkiesCanonicalQuotient` constructs `Q=H'/H` for the genuine monic
kernel, and `SEAElkiesFirstCoefficient` plus
`SEAElkiesCanonicalConstant` derive its first weighted cell as `-Σu_i`.
`SEAElkiesTargetRecovery` now needs only the positive-degree equation that
connects this canonical quotient with the source and normalized target
coefficient streams. These focused Lean 4.35.0-rc3 audits pass at `-M2048`
with standard foundational axioms. The actual finite-field Vélu Laurent
expansion, the invariant-parameter change, and eta-target identification
remain open, so this is not an unconditional SEA closure.
`SEAElkiesPrimeBound` also proves that successful host divisions require
`2d<p`; because the auxiliary prime `2d+1` is distinct from the field
characteristic, an accepted path has `2d+1<p`. Both results pass the
focused `-M2048` standard-axiom audit.
The even-parameter proof now shows that `Q(z²)` is genuine power-series
substitution and that differentiating `2zQ(z²)` produces the weighted
operator. The unit-series chain rule holds without a global formal log
and is specialized to the true cyclic kernel. On the finite-field curve,
`SEAElkiesVeluLogKernel` uses the polynomial chain rule and generic
nonvanishing to express the real Vélu pullback as the second logarithmic
derivative of that kernel. `SEAElkiesPoleLogDerivative` proves the exact
pole-clearing correction. Their focused `-M2048` audits pass; transporting
the function-field identity into the invariant-parameter completion and
identifying the eta target are still required. The raw-coordinate bridge
now starts from TauCeti's actual `s=-x/y` formal solution: its normalized
unit is even, and the algebraic invariant-density candidate
`E=1+s u'/(2u)` has constant one and is even. A bounded integral has
derivative `E` through `2d+1` coefficients when `2d+1<p`; its linear
coefficient is one, it is odd, and it has a two-sided compositional inverse
with an exact chain rule. Nineteen focused endpoints pass `-M2048` with
standard axioms. The host `wpUnit` and eta target still need to be
identified with these formal constructions.
The raw-coordinate algebra proves the short-curve and `D x=2yE` formulas.
Mapping TauCeti's solution into Mathlib's Laurent field then proves the
actual series coordinates satisfy the short Weierstrass equation and verifies
`s=-x/y`, `w=-1/y`. Eight further focused endpoints pass the standard-axiom
audit. The finite-field Vélu target still requires transport to the host's
invariant-parameter series.
The raw density identity itself now holds after embedding in the Laurent
ring, with a focused standard-axiom audit. Laurent differentiation agrees
with the embedded power-series derivative and obeys the monomial-shift
product rule. On TauCeti's actual raw coordinates it gives `dx/ds=2yE`.
The inverse finite parameter then transports `E(s) ds` to `dt` through the
entire accepted `2d+1` prefix. Fourteen additional focused endpoints pass
the Lean 4.35.0-rc3 `-M2048` standard-axiom audit. Identifying the host
`wpUnit`, the normalized Vélu target, and the eta-selected target remains.

`SEAElkiesFiniteParameterParity` and `SEAElkiesInvariantXUnit` prove that the
inverse invariant parameter is odd and the actual pole-cleared x-unit after
substitution is even with constant one. Its Laurent embedding is the
reparameterized coordinate, and `SEAElkiesActualWpUnit` compresses the even
series to the host's `t=z^2` indexing. `SEAElkiesLowOrder` proves this unit
differs from one only from degree four onward, so the compressed series
begins `1, 0`. `SEAElkiesWpHostBridge` proves that the resulting coefficient
layout matches `wpUnit` exactly. The host's computed Weierstrass coefficient
recurrence must still be shown equal to this actual series, followed by the
normalized Velu and eta-target transport.
`SEAElkiesInvariantCurveEquation` proves that the actual normalized x/y
units satisfy the source short-curve equation exactly in power series after
substitution. Its four focused endpoints pass the same 2 GB axiom audit.
The host recurrence still needs coefficient refinement.
`SEAElkiesInvariantDerivative` provides the exact x-unit and inverse-parameter
derivatives, the transported density identity, and the generic algebraic
combination. Four focused endpoints pass the 2 GB foundational-axiom audit.
`SEAElkiesActualInvariantDifferential` completes their composition in power
series and proves the invariant differential and Weierstrass equation on the
accepted `2d+1` prefix, including `ZMod p`. Five endpoints pass the same
audit. Proving the host recurrence computes this genuine stream, then
transporting the normalized Velu and eta-selected targets, remain open.

The analytic root-filter bridge proves absolute convergence of each actual
source twist and interchanges the finite conjugate sum with its infinite
coefficient series. The resulting ordinary analytic power sum selects exactly
the host's divisible Laurent exponents on the cusp disk. Its six Lean
theorems pass a separate `-M2048` serial build and axiom audit.

The next residue-reindex theorem identifies the analytic ordinary power sum
with the *complete* host-selected series in `q`, using the exact
`sourceIndex ell v i n` and the leftover `t^(i*v mod ell)` factor. Its two
Lean theorems pass `-M2048` serial build and axiom audit; global modular
descent and finite-precision sufficiency are closed by the later modules
described above.

The complete local power-sum bridge then cancels the ordinary residue phase,
adds the exceptional Fricke reciprocal, and identifies their analytic sum
with the source's two Laurent series. Its five Lean theorems pass a separate
`-M2048` build and axiom audit. The later finite-generator and analytic-norm
theorems close the required extraction precision; isogeny-fiber meaning
remains the principal SEA proof obligation.

The Python entry point is
[`count_points_sea(a, b, field, ...)`](../Python/Set8/sea.py); the matching
C# entry point is [`SeaPointCount.Count`](../CSharp/Set8/SeaPointCount.cs).
Portable cross-language validation, using a separate C# harness, is:

```text
python scripts/check_sea_count_routes.py --published
python scripts/check_sea_eta_routes.py --full
python scripts/check_sea_elkies_routes.py --full
```

The eta report explicitly records legacy reference errors; a modern pass
does not certify those archived routes. Original archives are preserved.

## Executable coverage

| Challenge | Checked construction |
|---|---|
| 57 | Small-subgroup MAC oracle, exact-order elements, pairwise-coprime CRT, complete DH scalar recovery |
| 58 | Both official Pollard-kangaroo vectors and confinement followed by a 40-bit interval recovery, with deterministic bounded baby-step/giant-step completion if a walk escapes |
| 59 | Affine ECDH, three invalid curves, complete scalar recovery; Python/C# Schoof counters and large-point certificates for all four published 128-bit orders |
| 60 | Montgomery ladder, twist order, all seven small twist factors, actual twist MAC enumeration, sign-combination narrowing, elliptic kangaroo, and unique scalar selection with a second group |
| 61 | Duplicate-domain ECDSA and duplicate-key RSA using local Shanks, Pohlig–Hellman, and generalized CRT |
| 62 | Twenty biased ECDSA nonces and exact 22-dimensional LLL with postcondition checks |
| 63 | Manual GCM, GF(2^128) polynomial arithmetic, full square-free/distinct-degree/equal-degree factorization with irreducibility and reconstruction checks, unique key selection with a third transcript, deterministic one-block key recovery, and a verified forgery |
| 64 | A real 2^17-block message, 2,176 editable bits, packed null-space calculations, iterative 32-bit-tag forgeries, rank 127, and recovered `H` |
| 65 | The affine `T*d=t` length-extension system, seventeen forced rows, verification of NIST's no-success caveat, and the Challenge 64 fallback |
| 66 | Bounded deterministic point-operation fault search, both official traces, and negative-result-only bit inference with final public-key resolution; Lean proves the executable group-operation oracle agrees with its coefficient trace and that a full no-fault observation excludes a faulting next branch after any known prefix; separate Python/C#/Lean models cover the real PARIS256 subtraction fault's exact noncanonical interval |

For Challenge 61, [`ConcreteDuplicateRSA61`](../lean/ConcreteDuplicateRSA61.lean)
now proves the literal copied RSA signature verifies under the replacement
public key and that its private exponent roundtrips the message. The two
replacement primes have complete Lucas certificates in
[`Pratt61`](../lean/Pratt61.lean); their local discrete-log powers are
kernel-checked in separate `-M2048` modules. The ECDSA side has a generic
group-valued change-of-generator proof, while concrete point refinement
remains open. Challenge 62's [lattice witness](../lean/BiasedECDSALatticeWitness.lean)
is derived from its biased signing equation; the official fixture's LLL
exposure is proved by the concrete row-operation replay above. General
exposure and exhaustion remain separate obligations.

`SchoofTorsionRing.lean` proves the quadratic arithmetic used by both Schoof
counters: a value is `u(x)+v(x)y`, multiplication respects `y²=x³+ax+b`, and
evaluation at a curve point preserves products and powers even when the
coefficient quotient has zero divisors. Python and C# check this at a real
three-torsion point over `F_1009`, including the division-polynomial root and
threefold point multiplication. Lean further proves that polynomial remainder
reduction preserves evaluation at such roots and that reduced products and
powers evaluate correctly on the curve.
The tagged `y`-parity product, cube, and accepted difference also refine the
quadratic operations; the even numerator's division by `y²` and two is proved
correct under exact divisibility and invertibility premises.
The hosts' `ψ₃` and `ψ₄` bases match Mathlib's classical definitions, and
Lean checks the concrete `F_1009` curve point and `ψ₃` root.
Lean now connects both parity branches of the host-shaped odd and even
division-polynomial recurrences to Mathlib's classical `preΨ`. The even
numerator divides by the monic curve cubic with zero remainder and the
classical quotient; the inverse-of-two step yields the classical tagged value.
Memoized source recursion and source polynomial division still need direct
refinement.
The guarded recurrence is unique by strong induction: its checked bases and
odd/even steps determine Mathlib's tagged polynomial at every positive index.
This remains conditional on a source-to-model bridge for the actual host code.
Lean also proves the complete descending monic-reduction sweep equals
polynomial remainder, including a host-style loop that leaves high cells
stale until its final low-coefficient slice. The theorem covers empty, short,
and long low-first coefficient lists. A single list-cell replacement or
subtraction is proved to modify exactly the corresponding polynomial monomial.
The complete source-shaped list reducer, including its two loops and final
zero trim, is proved equal to polynomial remainder under explicit modulus-list
premises.
`SchoofIntBridge.lean` connects integer `% p` cell updates, complete rows,
descending sweeps, and low-coefficient slices to `ZMod p`. A valid
leading-coefficient inverse gives a monic polynomial of the declared degree
with the same roots; the integer list reducer then returns the correct
remainder, even after input `% p` normalization and output zero trim. The exact
Python/C# container and inverse operations still need source-to-model
refinement.
Lean also checks low-first integer polynomial addition and a source-shaped
multiplication loop with the hosts' exact nonempty allocation length, nested
cell accumulation, final `% p` normalization, and zero trim. Both denote the
expected polynomials for arbitrary input lists. The Python zero-row skip is
proved list-equal to the complete loop. Source-shaped integer
add/negate/difference and tagged product/cube/odd step/even numerator now map
to the verified recurrence; `[b, a, 0, 1]` denotes the short-curve cubic.
For polynomial division, Lean verifies a source-shaped integer `% p` model
with initial input normalization, zero-filled quotient array, the nonmonic
factor and full coefficient row, dynamic trailing-zero trim, and final
quotient normalization. Every row cancels its leading cell, proving that the
loop terminates. The result reconstructs the dividend with a short remainder;
after scaling the source quotient by the divisor's leading coefficient, its
canonically trimmed outputs equal Mathlib's monic quotient and remainder.
Lean also verifies the extended-Euclidean inverse loop used by the manual
routes and proves it supplies the division inverse for every nonzero
prime-field lead. Python retains built-in `pow` as a reference route; Python
and C# compare manual and reference inverses while checking the reconstruction
and degree contract across varied fields and nonmonic divisors. Literal
runtime/container semantics and division-polynomial memoization still need
refinement.
`SchoofTraceCRT.lean` proves the exact CRT update stays canonical, preserves
the accumulated residue, and matches the new prime residue when the inverse
is valid. It also proves that the signed reduction used by both counters
recovers any bounded trace from its canonical residue once the accumulated
modulus exceeds twice the bound. Induction over the complete update sequence
proves the final centered trace is exact, conditional on correct per-prime
residues, coprimality, valid inverses, and the Hasse bound.
For the published base curve, Lean evaluates the concrete accumulated steps
through prime 53 and proves the remaining two Hasse-range candidates.
Python's point-count loop and its torsion-polynomial normalization now call the
manual inverse already used by its division route; all point-count tests pass.
The Lean module also proves the odd-prime branch's unique-match scan returns
the actual trace residue if the Frobenius equation holds at that residue.
The curve-theoretic equation in the host torsion quotient remains open.
For geometric Frobenius, Lean now proves prime-field points are fixed and
characterizes finite fixed points over any characteristic-`p` field: their
coordinates come from a nonsingular `ZMod p` curve point, and every such
base point lifts back to a fixed point. An explicit equivalence proves the
entire geometric fixed-point set, including infinity, has exactly the same
cardinality as the prime-field curve. The remaining geometric theorem is
its identification with `det(1-Frobenius)` on odd torsion.
The Python and C# trace scans now advance from `[0]Frob(P)` to the next
candidate by one point addition, instead of recomputing each multiple by
binary scalar multiplication. Lean proves that this incremental scan has
exactly the same ordered matches as the original exhaustive scan. The
change preserves component splitting and omits the unused final addition.
Both hosts also reuse successful inverse-certified unit checks within a
single torsion component. Each child created by a split starts with an empty
cache. `SchoofUnitCache.lean` proves the abstract invariant that every cache
hit remains a unit and hence cannot be the zero branch, including in rings
with zero divisors. Binding the host cache entries to this invariant remains
part of the source-refinement work.
Both executable routes have computed the published 128-bit base curve's
Schoof residues at auxiliary primes `2, 3, 5, 7, 11, 13, 17, 19, 23,
29, 31, 37, 41, 43, 47, 53, 59`. Every residue matches the independently
certified trace. The complete coefficient-derived residue set reconstructs
the published base-curve order by CRT.
The normal test/runner path checks primes through `23`; the additional
eight large-prime checks are explicitly available by setting
`CRYPTOPALS_FULL_SCHOOF=1` before running
`python -m pytest tests/test_point_count.py`, or with the C#
`--schoof-residues-full` command. Keeping the extended check opt-in avoids
making every routine challenge-59 run take the full large-field count time.
The C# `--schoof-count-base` command now performs the complete CRT/Hasse
count from the published curve coefficients, prints each computed trace
residue, and checks the final order against the separate point-order
certificate. Python's `count_points_schoof` accepts an optional progress
callback with the same `(auxiliary_prime, residue)` values. The callbacks
observe the actual inputs to CRT; neither supplies a residue or order.
In the full published-base runs, both hosts reconstructed order
`233970423115425145498902418297807005944`, trace
`25417616532355011990`, and CRT modulus `1922760350154212639070`.
Both final reusable-factor implementations also recomputed the decisive
`ell=59` residue as `2` directly.
Both hosts use Newton inversion of the reversed monic torsion polynomial
for large quotient reductions and retain the descending coefficient sweep
as a reference. Every accelerated reduction checks that its quotient
cancels all leading cells; independent tests compare it against the sweep.
`SchoofFastReduction.lean` proves that this high-cell cancellation
certificate uniquely identifies the polynomial remainder for a monic
modulus, including when only the finite stored coefficient span is checked
and the source/product degree bounds are known. Host cross-checks validate
the Newton reciprocal computation. `SchoofNewtonInverse.lean` proves the
source-shaped truncated Newton iteration gains the requested inverse
precision and that its width-doubling loop reaches the target.
`SchoofNewtonListBridge.lean` equates low-first list slicing and convolution
with the model's polynomial operations. Both hosts additionally check the
inverse's low-coefficient identity across several cached widths. Binding
the literal integer-array loops to this polynomial model remains open.
For odd characteristic they compute the Frobenius `y` coordinate as
`y * f(x)^((p-1)/2)` and the second iterate as
`y * f(x)^((p²-1)/2)`, where `y²=f(x)`. These coordinates are compared with
direct pair-valued exponentiation on published torsion rings and a signed
component. `SchoofFrobeniusHalfPower.lean` proves the two exponent identities
and the reusable half-factor formula for every commutative monoid satisfying
the curve equation. Linking the literal host quotient routines and all
larger-prime division polynomials to
geometric torsion remains open.
For large polynomial arrays, Python and C# now use three-product Karatsuba
multiplication, retaining quadratic schoolbook multiplication for short or
strongly unbalanced inputs as an independent reference. Both routes check
fast multiplication against schoolbook on threshold-edge, uneven, and
128-bit-coefficient vectors. `SchoofKaratsuba.lean` proves the commutative-ring
recombination identity, low-first array splits and offset writes, and the
correctness of the entire recursive multiplier, both with explicit fuel and
as a total function matching the source threshold branches. It proves all
three balanced-branch operands strictly shrink, so recursion terminates.
The integer coefficient result is carried through
the hosts' prime-field cast, `% p` normalization, and high-zero trimming.
At that canonical boundary, Lean proves the accelerated recursive list
result is exactly equal to the previously verified source-shaped schoolbook
integer list, both with arbitrary fuel and for the total recursion. This is
equality of arrays, not only of polynomial denotations.
Matching the literal Python tuples and C# arrays to this Lean list model
remains open.
For a single large-field Schoof step, the C# runner accepts
`--schoof-residue field a b ell`; it computes the residue from the four curve
parameters without supplying an order. This avoids rerunning earlier primes
while extending the published-field check. The cumulative challenge-59
self-check remains available.
`SchoofProjective.lean` proves the counters' Jacobian equality test is exactly
affine-coordinate equality over a field, including the point at infinity.
It also proves the finite cross-product comparison survives evaluation by a
ring homomorphism when both evaluated Z coordinates are nonzero. Proving the
required nondegeneracy for the torsion quotient remains part of the
Frobenius bridge.
The host Jacobian doubling formula is now verified against both affine slope
coordinates on its finite branch, and its zero-Z or zero-Y branch is proved
to return infinity. Distinct-point addition is proved finite and correct in
both affine coordinates. `SchoofProjectiveGroup.lean` identifies that host
branch with Mathlib's actual elliptic-curve group addition when both input
points satisfy the curve equation. The equal-X branches are now included:
the host doubles equal points and returns infinity for opposite points,
agreeing with Mathlib in both cases. For all on-curve host representatives,
including infinity, Lean proves `decode (addHost P Q) = decode P + decode Q`
and that a finite host result remains on the curve. The complete scalar loop
is now modeled in `SchoofProjectiveScale.lean`: its exact low-bit,
double-and-shift state update preserves the group invariant, and starting
from infinity decodes to the requested Mathlib scalar multiple. This proof
assumes an on-curve input over a field of characteristic other than two.
Specialization from the zero-divisor torsion quotient and the literal host
array/control-flow refinement remain open.
`SchoofSpecialization.lean` now proves that the algebraic Jacobian doubling,
distinct-addition, and cross-product formulas commute with every commutative-ring
homomorphism. It also proves the complete branch-taking host addition commutes
with specialization when its five tested zero predicates retain their truth
values. A nonzero torsion-quotient element may vanish at one root, so that
branch condition is not automatic; the source now splits at such tests.
The same module gives a concrete sufficient certificate: each tested value
is zero or a unit in the quotient. Such values preserve their zero test under
every homomorphism to a nontrivial ring.
This certificate was not universal for the original unsplit host route. On
`E: y² = x³ + 2x + 2` over `F_59` at `ell = 5`, the nonzero Z coordinate of
`Frobenius²(P) + [59 mod 5]P` has a norm sharing the proper factor
`x² + 8x + 20` with `psi_5`; it is a zero divisor. The final point count is
correct on this curve, but that observation cannot discharge the branch
premise for every torsion component.
More specifically, reducing the host's target `(X,Y,Z)` modulo that factor
gives `(0,0,0)`, which is not a projective point. The accepted `t = 1`
Frobenius candidate has `Z = 1` on the same factor. The quotient-wide
`same_point` call nevertheless returns true because its cross-products
vanish. This was a concrete local soundness defect in the unsplit trace test.
Python and C# now check whether each branch value is zero or a unit. When it
is neither, they split the torsion factor using the gcd of its norm with the
division polynomial, restart the calculation on each component, and require
every component to return the same trace residue. If the norm vanishes on a
whole quadratic factor, they split the two `y` roots when the `y` coefficient
is invertible. The repaired route yields a valid target on the factor above.
It matched independently enumerated orders on 1,290 small curves, and the
existing 31-bit and published-curve certificate checks still pass. Lean has
not yet proved totality of the splitting algorithm or the literal Python/C#
control-flow refinement; full Schoof verification remains open.
`SchoofComponentSplit.lean` proves the two algebraic coverage steps behind
the repair: product roots fall in a polynomial child factor, and zero norm
forces one of the two signed `y` evaluations to vanish. The checked polynomial
Bézout inverse now also proves that the actual reduced `-u/v` child lies on
the curve, both emitted signs cover the parent point, and the two signs are
distinct under the odd-torsion cubic check. The selected child makes the
triggering value zero; the opposite child does not. The hosts' gcd and
extended-Euclidean operations still need a literal refinement proof.
It now also proves the link between the host's norm/gcd test and evaluation
at any torsion root in an extension field: gcd one excludes a zero pair value,
and a zero pair value forces the root into the gcd-selected factor. This
closes the algebraic soundness of those two decisions, conditional on the
literal host gcd result matching the mathematical polynomial gcd.
For a zero-norm factor with invertible `y` coefficient, Lean also proves that
every curve root has `y = -u/v` or `y = u/v`, exactly the two host children.
Both hosts now verify the exact Bézout reconstruction
`norm · inverse = modulus · quotient + 1` before treating a branch value as
nonzero. Before a polynomial split they check that the proposed factor
multiplies back to the modulus and divides the relevant norm or `y`
coefficient; the whole-factor sign split checks that the reduced norm is zero.
Lean proves that the Bézout identity makes the quadratic pair nonzero at
every torsion root. Literal array-arithmetic refinement and proof that all
host Euclid paths terminate with a usable certificate remain open.
The source-shaped inverse division's remainder-`[1]` check now proves the
actual polynomial inverse certificate. Combined with separately modeled
Python and C# reduced norms, it yields a checked quadratic branch value.
The integer-array factor multiplication check and guarded leading cells now
produce a sound, strictly smaller split in the Lean controller model.
For either host-specific reduced-norm path, a zero norm and the source-shaped
inverse success check on the `y` coefficient likewise construct the two
signed children, each with smaller controller rank and root coverage.
The host-specific array reductions for Python's `mul(neg(u), inverse)` and
C#'s `PMul(Neg(u), inverse)` are now proved to denote the exact first-child
root polynomial; the second child denotes its negation.
`SchoofIntBridge.lean` now proves that each source-shaped division returns
the exact ordinary polynomial remainder even for a nonmonic divisor. A
finite trace of those divisions returns the mathematical gcd, and the hosts'
final leading-cell scaling makes the returned polynomial monic. A trace
ending in `[1]` excludes a shared torsion root; a shared root lies in the
factor returned by any completed trace. A separate total Lean integer-array
Euclid loop now normalizes each divisor, obtains its manual leading-cell
inverse, and recurses on a strictly shorter remainder. Its result is the gcd;
its final return is zero or a monic associate. This total route proves the
`[1]` unit decision and shared-root factor containment without a trace
assumption. Literal Python/C# loop equivalence and inverse-certificate
production for every branch value remain open.
The canonical array bridge now proves that zero and one polynomials have the
exact source arrays `[]` and `[1]`. The total monic gcd returns `[1]` exactly
when the mathematical gcd is a unit. Any nonzero returned factor divides both
input polynomials. The divider's remainder is already reduced and trimmed,
so division by that factor returns literal `[]` for the modulus and norm,
exactly the guards tested by the hosts. The remaining source gap is the
correspondence of their full gcd loops and branch control flow.
For a canonical monic modulus, the additional Lean bridge proves the
`common != [1]` and `common != modulus` branch produces a proper factor with
positive degree. Its source quotient is canonical, has positive degree and a
nonzero leading cell, and multiplying the two source arrays reconstructs the
exact parent array. `RuntimeSplit.ofSourceGcdProperDecision` turns these
derived guards into two smaller, root-covering recursive children. This
certifies the modeled proper-factor branch without assuming a successful
quotient-length or reconstruction check; literal host control-flow refinement
and the signed-root construction are separate obligations. If the gcd is the
whole modulus, a canonical norm shorter than that modulus must be literally
`[]`; the Lean branch trichotomy now covers the unit, proper-factor, and
whole-modulus decisions.
The source-shaped skipped-row sweep now preserves reduced coefficients,
so both host reducer models produce canonical norm arrays strictly below
the modulus degree. Under the checked squarefree certificate, the entire
modeled quadratic decision has three outcomes: zero pair, unit norm, or a
terminating, root-covering split. In the zero-norm branch a proper
`y`-coefficient gcd factors the modulus, while a unit gcd supplies a
mathematical Bézout inverse and two signed-root children; a whole-modulus
`y` gcd would force the pair itself to be zero. The Python and C# nested
norm models each instantiate this decision. Proving the literal hosts'
extended-Euclid inverse arrays and exception control flow refine the
model remains necessary for end-to-end source verification.
For a canonical nonempty divisor, Lean now unfolds the total gcd function to
the hosts' exact `(left, right) → (right, remainder)` update and proves the
next remainder is canonical. The empty-divisor branch returns `left`. This
closes the loop-shape and canonical-state invariant in the Lean model; a
mechanical link to the Python/C# function bodies remains open.
These success-path results do not yet establish that host Euclid always
produces a usable certificate or that every literal call site matches the model.
The low-first coefficient bridge now interprets list addition,
multiplication, negation, and quadratic-norm construction as polynomial
operations. It proves a checked coefficient-list Bézout identity protects
`u + vy`, including when the host supplies a norm reduced modulo the torsion
polynomial. The still-open refinement is showing the literal Python/C#
coefficient arrays and their certificate checks denote these Lean lists.
`SchoofIntegerCertificate.lean` goes one representation layer lower: it
uses the existing integer `% p` array models to prove that a checked integer
Bézout equality protects `u + vy` at any torsion root. It also covers the
reduced norm stored by the hosts, provided the stored array is the proved
quotient remainder of the integer norm expression. Separate Python and C#
models now compose the hosts' nested quotient multiplication, coefficient
negation, and final addition. Lean proves each resulting norm array denotes
that exact remainder, then applies the checked inverse certificate to exclude
a zero pair at every torsion root. The remaining bridge is from actual runtime
tuples and arrays to these integer-list models.
`SchoofInverseBridge.lean` models the source-shaped extended-Euclid inverse
loop with the actual quotient, remainder, and coefficient-array updates.
Its total trace preserves the polynomial gcd and a Bézout coefficient
invariant. For a unit gcd and positive-degree monic modulus, Lean proves
the terminal gcd is a literal nonzero singleton, scaling yields a modular
inverse, and the hosts' two checks return literal `[1]` and reconstruct the
literal product array. Both Python and C# zero-norm, unit-`y` split models
consume this checked result. A mechanical proof about the literal host
function bodies remains open.
`SchoofSplitTermination.lean` supplies a well-founded rank
`2 · degree + quadratic-flag` for the recursive split. Lean proves every
proper polynomial-factor child and each quadratic-to-linear sign child has
smaller rank. Python and C# now explicitly reject zero-degree polynomial
children after checking factor reconstruction, matching the rank premise.
The hosts also check the leading coefficient is nonzero. Lean proves that a
trimmed low-first array passing these guards denotes a polynomial of positive
degree, which connects the array guard to the rank theorem.
Lean now combines the checked factor identity with those trimmed-array
guards to construct both child relations and prove that each child has lower
rank. The hosts check the leading coefficient modulo `p`, matching the field
coefficient premise rather than only integer nonzeroness.
Lean also composes each split's root coverage with its rank decrease: every
point traced by a certified factor or sign split has a smaller-rank child.
The runtime component model now stores both the polynomial factor and its
optional chosen `y` root. Lean builds both guarded split types, models the
two-child restart and shared-residue check, and proves that uniform leaf
residues propagate while any accepted residue is correct at compatible
parent points. The literal host exception and Euclid paths still need to
refine this controller model.
The remaining totality question is whether the host's Euclid route always
returns a permitted child or a unit certificate on valid torsion inputs.
Python and C# now check a derivative Bézout inverse for the initial odd
division polynomial. `SchoofIntegerCertificate.lean` proves their low-first
integer derivative formula denotes the formal polynomial derivative, and
`SchoofComponentSplit.lean` proves the checked Bézout identity makes the
modulus squarefree. Exact factor reconstruction carries squarefreeness to
every polynomial child; Lean then excludes a nonzero reduced pair with zero
norm and zero `y` coefficient. The source-call-site refinement and proof
that genuine division polynomials always pass the initial check remain open.
Both hosts additionally verify that the curve cubic is a unit modulo the
odd division polynomial; Lean proves this prevents the two `y`-sign branches
from collapsing, even in a ring with zero divisors. Lean now proves the cubic
is coprime to every classical odd division polynomial, by strong induction on
the recurrence, and transfers that fact to a tagged sequence satisfying the
host recurrence. The exact low-first `psi_3` base array is proved squarefree
and coprime to the cubic for each admitted prime field. General separability
of higher `psi_ell` and literal source-call-site refinement remain open.
`SchoofOddDegree.lean` now imports mathlib's exact classical division-
polynomial degree theorem and transfers it through the tagged recurrence to
the source's normalized integer arrays. For every odd auxiliary index at
least three and coprime to the field characteristic, the array has exactly
`(ell² - 1)/2 + 1` cells and a nonzero leading field coefficient. The theorem
also proves that skipping `ell == field`, as both hosts do, establishes this
coprimality when both numbers are prime. The degree bridge accepts the
recurrence base and step equations as its interface; literal
Python/C# call-site correspondence and higher-polynomial separability are
still open.
`SchoofOddCubicCheck.lean` combines that recurrence representation with the
general cubic-coprimality theorem and the source-shaped extended-Euclid loop.
For a nonsingular curve and a monic normalization of any represented odd
division polynomial, it proves the cubic's literal source gcd is `[1]`, the
modulus has positive degree, and the modeled Python/C# inverse routine passes
both exact remainder and reconstruction checks. The initial derivative
inverse still needs a general separability theorem for higher odd indices.
`SchoofDerivativeCheck.lean` proves the exact converse needed by the modeled
initial check over the prime field: a squarefree monic torsion polynomial has
a derivative whose normalized integer array yields literal gcd `[1]`, and
the source-shaped Euclid routine passes both inverse guards. This reduces
the mathematical initial-check gap to proving general squarefreeness of the
higher odd division polynomials; literal host call-site refinement remains.
`SchoofCheckedDecision.lean` now carries the exact inverse postcondition
through every modeled component branch. A successful derivative inverse
check yields a Bézout identity and squarefreeness. Given that observed
check, both Python and C# quadratic components classify each reduced pair
as zero, checked-invertible at its norm, or a certified factor/sign split.
For linear sign components, a zero norm of a reduced constant is itself
zero by squarefreeness, so those models have the same checked outcomes
without a nilpotent exception. General success of the initial derivative
check and literal runtime-control-flow refinement remain open.
`SchoofPsi3Initial.lean` closes the modeled initial-check path for the exact
host `psi_3` base array. It proves the manual inverse of leading cell `3`
normalizes the five coefficients to a canonical monic array, transfers the
proved `psi_3` squarefreeness across that unit scaling, and passes both
literal derivative and curve-cubic inverse checks for every admitted
nonsingular prime field. This first odd auxiliary-prime case needs no
assumed separability certificate; higher odd indices still do.
`SchoofPsi3Root.lean` connects that exact normalized integer array to
the existing elliptic-curve group theorem over any extension field: a
point above one of its roots has exact order three. A combined theorem
packages the concrete manual normalization, both checked initial inverses,
and this root-to-torsion conclusion for the same array. The prime-field
hypotheses carry the characteristic and discriminant facts into the extension
and construct its elliptic-curve group instance. This
result does not establish the corresponding theorem for higher odd indices.
`SchoofRootCount.lean` establishes the general geometric route through that
gap. For a represented odd division polynomial and its unit-scaled monic
host array, a splitting-field set of distinct roots whose size reaches
`(ell^2-1)/2` proves squarefreeness and the exact derivative inverse check.
Combined with the nonsingular-curve cubic theorem, both initial checks
then succeed. Establishing the root set's torsion interpretation and
cardinality for every higher odd `ell` remains open.
`SchoofOddRootBridge.lean` proves that the general represented odd source
array specializes to the classical `preΨ_ell` over any extension field.
The host's unit-scaled monic modulus has exactly the same geometric roots.
`SchoofRootCount.lean` now accepts a full set of distinct classical roots
in an algebraically closed extension directly and derives both initial
source checks from it. Splitting is automatic there. The remaining
root-count obligation is therefore purely about classical torsion geometry.
`SchoofTorsionFibers.lean` proves that two finite short-curve points with
the same x-coordinate are equal or negatives, and that nonzero odd-torsion
points cannot be fixed by negation. It derives an exact two-to-one count
for any finite negation-closed family of such points.
It also proves that a nonzero polynomial vanishing at every nonzero
`n`-torsion abscissa makes that torsion set finite, for any `n`.
With odd `n` and a nonzero torsion count of `n²-1`, the same theorem
constructs the full `(n²-1)/2` distinct-root family directly from the
polynomial identity. The caller need not supply a finite point list.
`SchoofTorsionCountBridge.lean` composes that count with the classical-root
criterion: `ell²-1` nonzero odd-torsion points vanishing on `preΨ_ell`
imply the host's required distinct-root count and both initial checks.
General torsion cardinality and the `preΨ_ell` torsion identity remain open.
`SchoofPsi3TorsionCount.lean` proves the base case geometrically: over an
algebraic closure, `preΨ_3` has exactly four distinct x-roots, and each
root lifts to two distinct curve points of exact order three. The general
`ell²` torsion theorem is still needed for higher auxiliary primes.
The root-set specialization is explicit: each of those four classical
roots maps to the host `psi_3` polynomial in the algebraic closure, so
the exact-order lifts apply to the same roots counted by the theorem.
The converse root map and two-point fiber theorem now also prove that
the nonzero three-torsion set is finite with exactly eight points; adding
the identity gives nine. This closes the `ell=3` torsion cardinality case.
`SchoofPsi3Frobenius.lean` then proves that the actual coordinate-power
Frobenius is a bijection of those nine geometric three-torsion points.
Its finite-kernel argument applies to any injective curve endomorphism;
the specific instance uses the proved geometric finiteness and Frobenius
injectivity. A permutation alone does not establish Frobenius's trace
characteristic equation or the higher-`ell` division-polynomial identity.
`SchoofOddTorsionGate.lean` extends this path to every odd auxiliary prime
different from the field characteristic. It proves the classical division
polynomial remains nonzero over an algebraic closure. Given the actual
`ell²-1` nonzero torsion count and division-polynomial vanishing, it
constructs the full distinct-root family and proves both modeled host
initialization checks. Vanishing alone makes the torsion kernel finite and
proves that the concrete coordinate-power Frobenius permutes it. The
induced action on each torsion abscissa is exactly `x ↦ x^p`, and the
result remains a division-polynomial root. The higher-`ell` torsion count,
vanishing law, Frobenius characteristic equation,
and literal host-code refinement remain open.
Independently of the torsion characterization, the same file proves
Frobenius permutes the complete root set of every nonzero represented
prime-field polynomial, including classical odd division polynomials.
This uses coefficient fixedness and finite-root injectivity, so the
root-action part of the Schoof scan has no torsion-count premise.
`SchoofFrobeniusMatrix.lean` proves the rank-two Cayley--Hamilton identity
`M² - tr(M)M + det(M)I = 0`, applies it to the exact vector shape of the
host's trace scan, and transports that equation through an abstract
rank-two torsion basis. If the matrix determinant is `p mod ell` and its
trace is the proposed residue, a nonzero point has a unique matching
residue; Frobenius injectivity follows from the nonzero determinant rather
than being assumed. The file now derives a rank-two basis from any finite
`ell`-torsion module of cardinality `ell²`, constructs the Frobenius matrix
in those coordinates, and proves it represents the endomorphism. The
actual curve's `ell²` torsion count and the geometric identification of
Frobenius's determinant and trace with `p` and the curve's integer trace
are not yet proved.
The module also converts the `ell²-1` nonzero-point geometric count into
the canonical Mathlib `ell`-torsion subgroup's exact `ell²` cardinality.
For the actual short curve, count plus classical division-polynomial
vanishing then construct the rank-two coordinates directly; neither
geometric premise is proved for general higher odd `ell` yet.
The concrete coordinate-power curve Frobenius is now restricted to this
canonical torsion subgroup and proved to be a `ZMod ell` linear map whose
underlying point action is exactly the earlier group Frobenius. Its
determinant and point-count trace formulas remain the geometric gate.
For `ell=3`, the already proved eight nonzero torsion points construct the
rank-two coordinates unconditionally. The actual Frobenius has a matrix
on that nine-point kernel, and its determinant is proved nonzero from
Frobenius injectivity. The exact determinant `p mod 3` and integer-trace
identity still need geometric proofs.
The same matrix module now defines the rank-two alternating coordinate
pairing and proves directly that every 2-by-2 matrix scales it by its
determinant. It derives `det(Frobenius) = p mod ell` from an explicit
pairing-scaling premise on the actual torsion endomorphism, and feeds that
result into the trace-scan equation. This isolates the remaining Weil-pairing
geometry: the scaling premise is not yet established for the curve.
The determinant argument has also been reduced to a single ordered basis
pair. For the actual nine-point three-torsion kernel, Lean constructs its
Frobenius matrix from supplied rank-two coordinates and derives
`det = p mod 3` from just the pairing equation on the Frobenius images of
those two basis points. That equation is still an explicit geometric gate;
the theorem does not assert it without proof.
Under that one equation, the actual three-torsion Frobenius also has a
residue `t < 3` for which every torsion point satisfies
`Frob²(P) + pP = t Frob(P)`. Connecting this matrix trace to the integer
point count remains open.
`SchoofTwoTorsion.lean` closes the first auxiliary-prime branch: a
rational root of the curve cubic is equivalent to nonidentity rational
two-torsion; this occurs exactly when the curve order, and hence its
Schoof trace, is even. Over a finite field, the gcd of the cubic with
`X^q-X` has positive degree exactly when that cubic has a rational root.
The gcd is unchanged when the hosts replace `X^p` by its remainder modulo
the cubic, so the same trace-parity theorem applies to their actual
modular-power/gcd sequence once its array representation is supplied.
The source-shaped integer Euclid model now proves its returned array has
length greater than one exactly when that polynomial gcd has positive
degree. A composed theorem identifies the model's literal length test
with even trace, under explicit representations for the cubic and the
post-power subtraction array. Refinement of the concrete Python/C#
statements that create those arrays remains to be completed.
`SchoofTwoPower.lean` now builds the monic-reduction and binary-power
loops directly from the existing low-first integer-array multiplication
and reduction models. Lean proves their modular-power meaning for every
exponent, constructs the `X^p-X` array with the modeled add/negate loops,
and discharges the cubic-array representation for literal `[b,a,0,1]`
and `[b,a,0]`. The resulting unconditional mathematical theorem equates
the source-shaped gcd length test with the true trace parity on every
nonsingular prime-field short curve above characteristic three. The
remaining source refinement must show the concrete Python/C# statements
execute those modeled loops and representation choices.
Python and C# exercise this exact gcd/residue condition across every
nonsingular short curve over several small prime fields.
`SchoofPsi3TraceBridge.lean` carries a root of the exact normalized
five-cell source array through the certified Jacobian double-and-add scan.
Given the genuine Frobenius characteristic equation and a certified image,
the scan has exactly the intended trace residue modulo three. The curve
group instance follows from the prime-field discriminant as proved in
`SchoofPsi3Root.lean`.
The coordinate specialization uses the actual `(x^p,y^p)` and
`(x^(p²),y^(p²))` certified Frobenius points, leaving only the genuine
Frobenius characteristic equation as a premise.
The remaining Schoof formalization must
connect the literal host coefficient arrays, division-polynomial torsion roots,
Frobenius's trace equation, and the link from its per-prime residues to the
CRT premises.
`SchoofTraceCRT.lean` now proves a group-level uniqueness bridge: if the
Frobenius image has exact order `ell` and satisfies the true characteristic
equation, an exhaustive scan from zero through `ell - 1` returns
exactly its true trace residue.
The trace equation is explicitly `pi^2(P) + [p]P = [t]pi(P)`; an earlier
internal Lean interface mistakenly used `[p]pi(P)` on the left and has been
corrected. `SchoofProjectiveScale.lean` now proves that the source-shaped
double-and-add scan, including its `p % ell` reduction and Jacobian equality,
returns exactly one residue from a certified prime-torsion point, an
injective Frobenius map, and the true trace equation. Showing that every
division-polynomial root supplies those point premises remains open.
For `ell=3`, `SchoofProjectiveGroup.lean` now proves the exact host `psi_3`
root gives a point of order three on every admitted nonsingular short curve.
The proof derives the explicit doubling identity from `psi_3(x)=0`, and uses
the established cubic-coprimality theorem to exclude `y=0`. Extending this
root-to-torsion theorem to every odd auxiliary prime remains open.
The converse is proved as well: `3P=0` forces the exact host `psi_3(x)` to
vanish. A vertical point doubles to infinity and therefore cannot be killed
by three; the resulting equivalence covers every finite point on the
admitted curve.
The certified `ell=3` trace scan now consumes this host-polynomial root
directly, derives the Frobenius image's exact order from the proved
injectivity of the coordinate-power map, and returns the unique trace
residue when the trace equation holds. The integer-reduced Frobenius is
transported onto the same short-curve point type used by the Jacobian scan.
Lean now proves that this map raises both finite-point coordinates to `p`,
constructs certified Jacobian points for the first and second powers, and
feeds them directly into the `ell=3` trace scan. This finite-point scan
assumes only the Frobenius characteristic equation after the polynomial-root
and curve premises. The host's quotient-ring array representation still
needs a refinement proof to reach these certified points; the characteristic
equation also remains open.
The host's `u(x)+v(x)y` pair is now identified with Mathlib's commutative
quadratic algebra with `y²=f(x)`. Its addition, negation, multiplication,
and chosen-root evaluation commute with that identification. At every
division-polynomial root, modulus reduction, quotient multiplication, and
the complete binary-power loop specialize to operations in this algebra,
before either `y` sign is chosen. In particular, the host's two coordinate
powers become formal `x^p` and `y^p` there. The pair-valued projective model
in `SchoofPairProjective.lean` now proves that reduced doubling and distinct
addition specialize to the exact Jacobian formulas. Its full branch-ordered
adder and point-equality test specialize when each examined value is zero
exactly when its quadratic-algebra value is zero. A trajectory-specific
certificate now supplies sufficient tests through the complete
bit-by-bit scalar loop and proves the infinity-initialized result correct
in the quadratic algebra. A checked zero pair or the exact norm-inverse
Bézout identity supplies each test; Lean also converts the hosts' reduced
norm and low-first list certificate into that identity. The Python/C#
tuple loops and recursive component splits still need to assemble these
certificates for every branch of the literal run.
The norm identity also makes each nonzero tested value a unit in the
quadratic algebra. Lean transports all five addition tests and both doubling
tests through either valid square-root sign, then proves the entire checked
pair-valued scalar loop agrees with the field Jacobian loop at that point.
The field loop is now proved equal to the raw-point projection of the
certified Mathlib loop; its decoded result is the expected scalar multiple.
For the literal formal base `(X,Y,1)`, this applies at any certified affine
torsion root. The hosts still need to produce the checked transcript on
every recursively split component.
Checked cross-difference certificates likewise make the source projective
equality test equivalent to equality of decoded Mathlib group points. This
connects the actual comparison operation used by the trace scan to its
group-level statement, conditional on the component certificates.
A second, branch-sensitive transcript now follows the hosts' exact
short-circuit order. It proves the whole scalar loop and projective
comparison against field and Mathlib points without demanding certificates
for tests skipped by Python or C#. The recursive controller still needs to
produce those visited certificates on every split component.
The source trace target and candidate filter are now modeled end to end.
Under visited certificates, certified meanings for `P`, `π(P)`, and
`π²(P)`, exact torsion order, and the Frobenius trace equation, Lean proves
the literal scan returns the unique residue. Its comparison uses the exact
reversed cross-difference pairs Python and C# pass to their split routines.
`SchoofProjectiveGroup.lean` now identifies the actual Jacobian equality
predicate with equality of decoded Mathlib points and combines it with the
group scan theorem. A projective scan therefore has exactly one result once
the host target and each scalar multiple are shown to decode to the stated
group expressions. The pair-valued target/scalar refinement is now proved
under the visited branch certificates; constructing those certificates from
the literal runtime and proving the Frobenius characteristic equation remain
open. `SchoofFrobeniusPoint.lean`
constructs the actual Frobenius group homomorphism on an integer-defined
short curve after base change to a prime-characteristic field. It proves
injectivity, exact torsion-order preservation, and that its first and second
applications raise finite-point coordinates to the powers used by the hosts.
`SchoofTorsionRing.lean` now models the host's halving-exponent
square-and-multiply loop and proves its invariant at torsion roots.
`SchoofIntegerCertificate.lean` composes the Python and C# integer-array
reducers with their nested pair addition/multiplication and binary power
loops. Both modeled routes evaluate their symbolic `X` and `Y` powers to
`x^p` and `y^p`, and their second applications to `(x^p)^p` and `(y^p)^p`,
at every admitted torsion root. The integer-list models also cover the hosts'
quadratic-child reduction and
linear-child substitution `u + v*yRoot`. They preserve evaluation at every
compatible torsion root, and the checked reduced equality `yRoot^2 = f`
implies the required curve equation there. Literal tuple/array equivalence,
split/restart control flow, projective scalar decoding, and the characteristic
equation still need proofs. The existing
large-point certificates establish the published curve orders independently;
they do not establish correctness of the Schoof counters on those 128-bit
curves.

The pure-Python counter has a measured scaling limit on this workstation
(2026-10-13, Python 3.14). Calling `_trace_mod_prime(2, 3, 2147483647, ell)`
individually took 2.55 s at `ell=13`, 10.10 s at `ell=17`, 19.05 s at
`ell=19`, and 47.66 s at `ell=23`. The 31-bit full count stops at `ell=17`;
the published 128-bit field needs the prime product through `ell=59` to
exceed twice the Hasse interval. Its final odd division polynomial has degree
1,740, versus 144 at `ell=17` and 264 at `ell=23`. These timings measure
separate 31-bit-field trace steps, not a 128-bit full run; they justify keeping
the published large-point order certificates as the completed 128-bit route
while the independent Schoof counter remains an expensive bonus route.
The normalized integer torsion reducers are now modeled separately for
Python and C# in `SchoofIntegerCertificate.lean`. Each model denotes the
polynomial remainder and stays below the torsion factor's degree. Combined
with the checked derivative inverse, this excludes the nilpotent split error
for the modeled host arrays. The models include the hosts' skipped zero-row
branch, whose field-array equivalence is proved. The remaining representation
step identifies these Lean lists with literal Python tuples and C# arrays.

For Challenge 57, Python and C# first perform an honest Alice–Bob public-key
exchange and authenticate Bob's message. Lean proves both parties derive the
same shared modular power. The hosts then run a manual square-and-multiply
route and compare it with their built-in modular-power route on the published scalar and
boundary scalars. Both expose the twelve moduli and residues for parity checks.
[`Solution8_57.lean`](../lean/Solution8_57.lean) proves the selected elements'
prime orders from concrete modular-power, coprimality, and nonidentity checks;
the only search exception is order three, where candidates 2–4 fail and 5
succeeds. It also proves that an element whose order does not divide the honest
generator's order cannot be an honest public key. Its finite first-match MAC
scan cannot exhaust and returns the true
residue whenever tags distinguish the tested subgroup powers. The pairwise CRT
then recovers every scalar below the official subgroup order because the
factor product is larger. At most 268,057 wrong tags are tested. An ideal
independent uniform 256-bit-tag model gives a union bound below `2^-128`;
this is an explicit cryptographic premise, not a proved property of the
actual HMAC-SHA256 implementation or its OS/runtime environment.

The [official challenge 63 text](https://cryptopals.com/sets/8/challenges/63.txt)
derives the repeated-nonce polynomial and presents square-free,
distinct-degree, and Cantor–Zassenhaus equal-degree factorization. The
one-block path above is a deterministic specialization: equal AAD and length
blocks cancel, leaving `Δtag = Δciphertext · H²`.
The general-message path now follows the full factorization pipeline. It separates
all multiplicities in characteristic two, groups square-free factors by
irreducible degree using Frobenius gcds, and splits equal-degree groups with
Cantor–Zassenhaus cubic residues followed by a complete deterministic
absolute-trace basis. It preserves the leading scalar and checks that the
factors reconstruct the input and are irreducible by Rabin's criterion. The
linear factors are the candidate authentication keys. A third transcript
selects a unique candidate. The trace fallback has no probabilistic
exhaustion: coefficient monomials span the quotient algebra, and the
nondegenerate finite-field trace separates distinct CRT components. Lean
proves the 128-bit field trace's executable squaring loop, and
[`GF128PolynomialTrace.lean`](../lean/GF128PolynomialTrace.lean) proves that
the corresponding modular polynomial trace gives the field trace at every
root. Its 128 coefficient seeds separate any two distinct roots of the input
polynomial. Lean also proves that the resulting polynomial gcd retains one
of those roots and excludes the other. For a nonzero polynomial with two
distinct roots, it proves one seed produces a gcd of degree strictly between
zero and the input degree—the exact success test in both splitters.
[`GF128WordPolynomial.lean`](../lean/GF128WordPolynomial.lean) also proves
that little-endian 128-bit word lists denote the expected Mathlib polynomial
under XOR addition, multiplication and trimming trailing zero coefficients.
It also models the exact nested schoolbook loop shape: allocate `n+m-1` zero
coefficients, XOR each field product into position `i+j`, then trim; Lean
proves every bounded update and the final product.
[`GF128Power.lean`](../lean/GF128Power.lean) models the square-and-multiply
loop used by both languages and proves that the `2^128−2` power computes
the field reciprocal of every nonzero word.
[`GF128WordDivision.lean`](../lean/GF128WordDivision.lean) verifies the
normalized word-list long-division loop: canonical quotient and remainder,
exact dividend reconstruction, a remainder list shorter than the divisor,
and an exact quotient with empty remainder for every known factor.
[`GF128WordGCD.lean`](../lean/GF128WordGCD.lean) proves the complete
word-list Euclidean gcd loop, including its monic normalization and universal
divisibility property.
[`GF128WordSquareFree.lean`](../lean/GF128WordSquareFree.lean) proves the
odd-index derivative and coefficient-wise square root used for inseparable
factors. It also proves the initial gcd-with-derivative quotient and the
executable Yun extraction loop: its measure decreases, its terminal remaining
factor is exactly `[1]` for monic input, and the full product of nontrivial
multiplicity layers and terminal repeated part reconstructs that input.
The checked recursive square-root branch terminates by strict length descent
and always returns a reconstructing certificate of monic, positive-degree,
square-free factors with positive multiplicities. The initial quotient divides
the polynomial radical, and each later layer divides a square-free remaining
factor. Lean proves the
terminal repeated part has zero derivative, so the checked branch cannot fail.
An additional executable factor/derivative gcd check is both sound and
complete over GF(2^128); Lean proves it accepts every nonzero monic input.
Connecting the Python/C#
host arrays and field operations to the Lean models remains open.
[`GF128WordFrobenius.lean`](../lean/GF128WordFrobenius.lean) proves that the
executable word-list square-and-reduce loop yields the required modular
Frobenius power. Its word-list gcd includes exactly those irreducible factors
whose degrees divide the current index; given the loop's minimum-degree
invariant, the bucket has exactly that degree. A verified state transition
preserves square-freeness and advances that minimum degree after exact bucket
removal; any fixed number of modeled rounds reconstructs its input. Certified
square-free layers can enter this DDF state directly. At the host's stopping
inequality, a nonunit tail is proved irreducible. After no more than the input
degree in rounds, the modeled remainder is one, and all bucket factors have
exactly their bucket degree. [`GF128WordTrace.lean`](../lean/GF128WordTrace.lean)
refines the executable modular trace loop to the absolute trace in every
irreducible quotient. For any two distinct equal-degree components, Lean
proves that the host's finite positive-power, one-bit coefficient scan
contains a seed whose traces are opposite bits and whose executable monic
gcd has strictly intermediate degree. The proof covers the exact host seed
shape and the full scan bounds. [`GF128WordEDF.lean`](../lean/GF128WordEDF.lean)
then implements the finite scan with the same list-length success test as the
hosts and proves it finds its first proper split. Both exact-division
children are strictly smaller and preserve monic, square-free, equal-degree
bucket invariants; a degree-bounded executable recursive splitter returns irreducible
leaves reconstructing its input. [`GF128WordFactorization.lean`](../lean/GF128WordFactorization.lean)
executes exhaustive DDF and deterministic EDF over every nonunit bucket;
Lean proves its returned irreducible leaves reconstruct a monic square-free
input. [`GF128WordFullFactorization.lean`](../lean/GF128WordFullFactorization.lean)
executes the checked square-free layers and both factorization phases,
retaining positive multiplicities and the original leading scalar. Lean
proves those irreducible powers reconstruct every nonzero input. Python/C#
control-flow and data-representation refinement remains open. Regression
vectors include
deterministic full-width division and monic-gcd properties, repeated factors
with multiplicities 2, 3, 4, 6 and 7, mixed nonlinear factors, two irreducible cubic
components, and polynomial operands with trailing zero coefficients. The
one-block path has no factorization search.

[`GCM63Forgery.lean`](../lean/GCM63Forgery.lean) carries the factorization and
chosen-pair certificate through the attacker's tag computation. For authentic
same-nonce transcripts and a nonzero difference polynomial, it proves the
modeled output authentic, and distinct from the captured packet when the
GHASH input blocks change. Both hosts now retain the source packet and check
that the accepted forgery is a new ciphertext. The model still needs literal
byte-to-word and exactly-one-matching-root guard refinement to the hosts.

Python and C# Challenge 58 complete an escaped multiplicative kangaroo with a
deterministic baby-step/giant-step search. The official `2^40` interval needs
at most 1,048,577 baby entries; the published post-confinement quotient needs
at most 864,759. Lean proves both widths fit the signed 32-bit host indices,
that the nested search covers every bounded logarithm, and that an early baby
repeat covers the entire generated subgroup. It also proves that dividing the
target by the lower-bound power converts the original interval to the exact
zero-based interval searched by both hosts. Lean proves residue-plus-quotient
reconstruction and that every in-range secret's quotient fits this interval.
The full Python and C# runs recover the official indices and final secret.
Both hosts now use manual square-and-multiply for the full attack and check the
built-in modular-power route on the same vectors, seven confinement residues,
CRT residue, quotient, and recovered scalar. The wild walk is capped at four
times the tame step count before deterministic fallback. For jump counts 7 and
23, Lean certifies tame/wild caps of 72/288 and 1,458,888/5,835,552 steps;
the largest deterministic table has 1,048,577 entries.
[`ExecutableBoundedLog.lean`](../lean/ExecutableBoundedLog.lean) goes beyond
the interval certificate: its finite first-match baby lookup and giant scan
return a verified logarithm whenever one exists in the interval. It proves
the incremental baby and giant walk equations and the host's early-repeat
return, then transfers the result to additive groups for Challenge 60.
Two small search results are checked by Lean's kernel.
[`IncrementalBabyTable.lean`](../lean/IncrementalBabyTable.lean) now models
a directly recursive first-insert walk, proves its table and stopping index
match the first-repeat specification, proves every returned answer valid,
and proves exact recovery in both the early-repeat and full-scan branches
when the interval is shorter than the base order. The result also transfers to additive groups for Challenge 60.
Refinement of Python/C# hash-table representations, BigInteger and point
arithmetic, loop control, and a byte-level resource bound remain open.
[`Pratt58.lean`](../lean/Pratt58.lean) gives a recursive Lucas certificate for
the published 128-bit subgroup order. [`Solution8_58.lean`](../lean/Solution8_58.lean)
checks both published generator-to-target modular powers, proves the generator
has that exact order as a unit modulo the challenge modulus, and derives the
unique bounded logarithm of each literal target using the proved direct
insertion-loop search. The post-confinement reduced
base also has the full subgroup order. For every secret below it, Lean proves
that the direct insertion-loop search recovers the exact quotient when
supplied its correct confinement residue; the published secret yields residue
`182240914950839603829239011` and quotient `646834165235`. The MAC-oracle
enumeration and host hash-table implementation still need refinement proofs.
`Confinement58.lean` now composes the seven exact-order scans, pairwise CRT,
the checked kangaroo candidate or complete fallback, and scalar
reconstruction for every secret below `q`. Lean proves a wrong result or
search exhaustion implies at least one false subgroup tag match. The bounded
walk and table iteration counts close the algorithmic exhaustion route; byte
representation, dictionary memory allocation, and HMAC pseudorandomness remain
explicit host/cryptographic boundaries.
[`Confinement58.lean`](../lean/Confinement58.lean) checks the actual host-derived
element for each of the seven small factors and proves its exact prime order
without assuming the 512-bit modulus is prime.
[`Confinement58Selection.lean`](../lean/Confinement58Selection.lean) also proves
that the order-two search rejects candidates 2–4 and first succeeds at 5.
The concrete subgroup certificates alone do not rule out a false tag match.
Lean now proves a finite first-match scan returns `secret mod order` whenever
tags distinguish the subgroup points it tests. Seven scans make at most
174,191 wrong comparisons; under an explicit uniform 256-bit tag model their
union bound is below `2^-128`. This is a conditional cryptographic model, not a
proof that the actual HMAC-SHA256 implementation has that distribution.

Python and C# Challenge 60 now run the actual subgroup enumeration and elliptic
kangaroo by default. If every bounded kangaroo walk escapes, both use a
deterministic baby-step/giant-step search over the remaining interval. They
check the recovered scalar against an independent twist transcript. Python
also handles an identity completion target. The normal full run takes several
minutes on the reference machine.
[`QuadraticTwistCount.lean`](../lean/QuadraticTwistCount.lean) proves over every
odd finite field that each affine fiber of a curve and its nonsquare twist
contains two points in total. It constructs the coordinate scaling to the
usual short-Weierstrass twist, adds each curve's point at infinity, and proves
the two elliptic group cardinalities sum to `2q + 2`.
[`ConcreteChallenge60TwistCount.lean`](../lean/ConcreteChallenge60TwistCount.lean)
specializes this to the published 128-bit prime, proves that the host's twist
multiplier `2` is a nonsquare and its scaled curve is nonsingular, and obtains
the exact group-order sum.
[`ConcreteChallenge60OrderElementary.lean`](../lean/ConcreteChallenge60OrderElementary.lean)
certifies an explicit twist point of exact order 107 directly in Mathlib and
combines its order divisor with the previously certified large-prime base
point order. The paired-curve count leaves only one possible base/twist order
pair, so both published orders are now unconditional Lean theorems without
an imported Hasse or Stepanov estimate. The twist-count module also proves that every coordinate
rejected by the base-curve square test lifts on the concrete scaled twist at the x-coordinate computed
by the hosts. The coordinate bijection here establishes the count; a separate
[`QuadraticTwistLadder.lean`](../lean/QuadraticTwistLadder.lean) proves the
regular twist-group doubling and differential-addition steps against Mathlib's
elliptic group, including that the host's difference input is the decoded
group difference. It also proves vertical finite-point doubling reaches
infinity in both models, and that opposite points with the same u-coordinate
produce projective infinity in differential addition (with a nonzero
projective numerator outside the unit roots).
[`QuadraticTwistProjective.lean`](../lean/QuadraticTwistProjective.lean)
lifts those identities to arbitrarily scaled finite projective inputs. Its
fixed differential coordinate comes from the actual twist-group difference;
for both scalar bits, the literal swap/update/swap step agrees with Mathlib
addition for distinct finite points, opposite points with equal u-coordinate,
and states with a valid scaled infinity on either side. It also proves
that a nonzero actual difference coordinate excludes a unit-root midpoint,
so the opposite-point update has a nonzero projective numerator even for
arbitrarily scaled inputs. Vertical doubling is covered.

[`QuadraticTwistScalar.lean`](../lean/QuadraticTwistScalar.lean) proves a
nondegenerate invariant for the complete host-shaped loop over every
width-bounded scalar, including group wraparound, opposite-point midpoints,
and infinity. [`ConcreteChallenge60TwistScalar.lean`](../lean/ConcreteChallenge60TwistScalar.lean)
specializes it to the published `A = 534`, shift `178`, and nonsquare
multiplier `2`. Every base-rejected coordinate lifts to a genuine twist
point, and the host decoder equals its Mathlib group scalar coordinate.

[`TwistUnsignedOracle.lean`](../lean/TwistUnsignedOracle.lean) and
[`ConcreteChallenge60TwistOracle.lean`](../lean/ConcreteChallenge60TwistOracle.lean)
prove that the finite first-match half-order scan returns the smaller signed
residue when tags separate the tested subgroup points up to sign. The seven
scans, 128 global-sign checks, and two final checks fit a conditional uniform
256-bit tag-collision bound below `2^-128`. That bound does not establish a
distribution for the actual HMAC-SHA256 tags.
[`TwistSignedCRT.lean`](../lean/TwistSignedCRT.lean) proves that the seven
canonical unsigned residues admit a sign assignment whose mathematical CRT
result is the victim scalar modulo the attack modulus for every natural scalar.
It also constructs the correct seven-bit sign mask, proves it is below 128,
maps each factor to its correct mask bit, and proves the candidate formed by
the same integer-bit indexing as the C# loop equals the true scalar class.
The Python/C# generalized CRT and loop control still need source-level
refinement to this Lean model. Both implementations now accept the singleton
CRT class when the secret is a nonzero multiple of the attack modulus; the
previous two-candidate check rejected that valid case.

[`ConcreteChallenge60Recovery.lean`](../lean/ConcreteChallenge60Recovery.lean)
composes that mask with the certified bounded elliptic-log search: for every
scalar below the published base-point order, it returns the exact quotient,
and the CRT residue plus quotient times attack modulus equals the scalar.
It also proves that trying both y-signs of any public-key lift includes a
branch with that exact quotient. Python and C# now try both lifts during
completion and accept the singleton zero-residue class; a full Python
regression recovers the valid scalar equal to the attack modulus.

[`ConcreteChallenge60TwistWitnesses.lean`](../lean/ConcreteChallenge60TwistWitnesses.lean)
certifies off-base-curve inputs `u = 6` and `u = 1000`, explicit base-curve
lifts for 2–5, and twist points of all seven prime-factor orders. The eight
projection modules, such as [the 11-order certificate](../lean/ConcreteChallenge60TwistProjection11.lean),
use 16-bit Horner checkpoints under the 2 GB Lean limit to show that `u = 6`
projects to each subgroup coordinate and `u = 1000` projects to the combined
coordinate. [`ConcreteChallenge60TwistSearch.lean`](../lean/ConcreteChallenge60TwistSearch.lean)
proves all seven factor probes pass the exact 128-bit host ladder checks. The
seven combined-order certificates, such as [the 11-divisor check](../lean/ConcreteChallenge60TwistCombinedOrder11.lean),
and [`ConcreteChallenge60TwistCombinedExact.lean`](../lean/ConcreteChallenge60TwistCombinedExact.lean)
prove that the `u = 1000` projection has exact attack-modulus order and passes
every prime-divisor x-only host check.

Python and C# now use Jacobian mixed additions and one batched field
inversion per window in both the twist residue scan and deterministic elliptic
completion. An independent affine-group regression checks Python point
arithmetic through subgroup wraparound; cross-window baby/giant fixtures
exercise both implementations.
[`BoundedDiscreteLog.lean`](../lean/BoundedDiscreteLog.lean) proves the host
square-root width covers every exponent in the interval and that each has a
baby/giant group equation within the nested scan. Lean also proves the seven
twist factors' product and that every published completion interval uses at
most 886,434 baby entries, well within C#'s signed 32-bit index range. If a
baby point repeats, Lean proves every point
in the generated subgroup already has a representative in the visited table.
The incremental table proof above also covers the early-repeat branch for
additive groups. [`ConcreteChallenge60Base.lean`](../lean/ConcreteChallenge60Base.lean)
now checks the *actual* attack base point in Mathlib’s elliptic-curve group,
proves its exact prime order using eight kernel-checked 16-bit scalar steps,
and proves the confinement-reduced base retains that order. Given the correct
signed twist residue, the direct bounded search recovers the exact quotient
for every secret in the published range; for the published secret the residue
is `19391896931499632871705108` and the quotient is `577193474957`.
[`ConcreteChallenge60Sign.lean`](../lean/ConcreteChallenge60Sign.lean)
proves the published `x = u + 178` admissible curve change, including a
bijective affine-point map that preserves chord and tangent addition. The
literal host base point at `u = 4` maps to the certified short-curve attack
base point, so its exact prime order holds directly in the Montgomery group.
For every scalar, the point map carries the native Montgomery multiple to the
certified short-curve multiple and transforms its homogeneous x-representation
by `![X, Z] ↦ ![X + 178·Z, Z]`, including infinity.
The same file proves the exact `X·Z^(p−2)` final decoder, including its
zero-denominator behavior. It uses Mathlib’s x-coordinate classification and the exact base-point order to
prove that a matching x-only elliptic point has scalar `secret` or
`baseOrder - secret`. For the published secret, a matching twist residue class
selects `secret` uniquely. Refinement of the Python/C# ladder, dictionary and curve arithmetic, the actual HMAC oracle and host CRT to these Lean models, and a byte-level memory bound remain open.
[`MontgomeryLadder.lean`](../lean/MontgomeryLadder.lean) now proves the exact
projective doubling and differential-addition updates are homogeneous. Over
the curve field, its projective doubling and differential-addition outputs
match Mathlib's elliptic-curve group x-coordinate for finite nonexceptional
points and valid difference coordinates. The anti-chord ratio is now proved
to be the x-coordinate of the actual Mathlib group difference. A reusable
two-branch theorem proves that one host-shaped ladder step tracks the affine
group step for finite, distinct, nonvertical inputs with a nonzero base
coordinate. The equal-x/opposite-point midpoint step and states with a valid
scaled infinity on either side are separately proved for both bit branches,
including a vertical tangent at the base point. A run of leading zero
bits also preserves a valid projective infinity/base pair after every
rescaling, so the first one-bit transition can use the same theorem. For any
positive fixed width and any nonsingular nonzero base point over an odd finite
field, the complete host-shaped ladder now provably returns that base x when
the scalar is one. The vertical doubling case,
opposite-point differential addition, and differential addition with either
input at infinity are proved separately.
[`ConcreteChallenge60ScalarGeometry.lean`](../lean/ConcreteChallenge60ScalarGeometry.lean)
uses the certified prime order of the literal Montgomery base to prove that
nonzero in-range multiples are nonvertical, adjacent multiples have distinct
x-coordinates except at the unique subgroup midpoint, and their difference
has x-coordinate `4`. It discharges the group hypotheses of the regular
ladder step; Lean checks that all 129 prefixes of the published scalar avoid
the midpoint and stay in range. A global invariant now proves by induction that
**every bit of the host-shaped loop**, for every scalar fitting the selected
width, represents the corresponding pair of affine group multiples. This
includes any number of subgroup wraparounds, the equal-x midpoint, and the
maximum 128-bit scalar. Each projective pair is proved nondegenerate, so the
invalid encoding `(0, 0)` never enters the inductive state. The host's final
projective decoder is proved equal to the Mathlib group x-coordinate, with
infinity decoded as zero.
Lean further proves that the midpoint's equal-x addition produces a valid
nonzero projective infinity: its x-coordinate cannot satisfy `x² = 1`, because
doubling it has the certified base x-coordinate `4`. The two boundary group
states `(-B, 0)` and `(0, B)` also refine the host step with rescaled infinity
coordinates. Scalar multiplication is proved periodic at the certified prime
order, and residues zero and `baseOrder - 1` give exactly those two boundary
group states. Distinct finite inputs give a nonzero differential denominator;
the equal-x midpoint gives a nonzero infinity numerator. Together with the
no-two-torsion doubling theorem, these facts close the global induction.
Lean also defines the executable projective-pair state over the same fixed-width
MSB scan as the hosts, proves the zero-scalar loop leaves the first pair at
infinity, and verifies the final field decoder returns zero in that case.
[`ConcreteChallenge60Ladder.lean`](../lean/ConcreteChallenge60Ladder.lean)
kernel-checks all 128 loop iterations for the published scalar in eight
16-bit checkpoints, then proves the final decoded public coordinate is
`33407133942594385279496758289641340882`. This is a separate concrete
certificate for the exact host-shaped ladder.
Independently, [`ConcreteChallenge60PublicPoint.lean`](../lean/ConcreteChallenge60PublicPoint.lean)
certifies the published scalar multiple in Mathlib's group using eight
16-bit Horner steps. [`ConcreteChallenge60PublicBridge.lean`](../lean/ConcreteChallenge60PublicBridge.lean)
uses the proved group isomorphism to show that both routes yield the same
Montgomery public coordinate for the literal challenge secret.
Lean proves the exact swap and
branch schedule tracks the binary prefix in an abstract additive group. Lean
also proves the fixed-width, most-significant-bit loop decodes the scalar
exactly when it fits the chosen width, so the abstract ladder returns its
scalar multiple and successor. The published field and all Challenge 60 scalar
ranges are proved to fit the host ladder’s 128-bit loop.
Python independently compares the ladder with affine arithmetic on both the
base curve and its twist, including base scalars at and beyond subgroup
wraparound. Python and C# now also compare the twist ladder with independent
affine twist arithmetic at its order boundary and at the maximum accepted
128-bit scalar. The full C# Set 8 check passed with these comparisons.
The twist-side oracle-tag interpretation and a source-level proof that the Python and C# loops implement the Lean host-shaped model remain open.
Challenge 64 performs the complete oracle attack and caches its result within a
process for repeated Challenge 64 checks. Challenge 65 runs the recovery again
against its own victim's full-length packet; it cannot reuse a result from a
different oracle or key.

The independent [Python](../Python/Set8/schoof.py) and
[C#](../CSharp/Set8/Schoof.cs) Schoof counters compute a curve order from the
field and coefficients alone. They use the corrected
[division-polynomial recurrence](../Python/Set8/division_polynomials.py),
Frobenius on torsion, CRT, and the Hasse bound. Exhaustive small-field tests
and a 31-bit field pass in both languages. The optimized counters complete
the published 128-bit base-curve count using auxiliary primes through 59.
The remaining published curve orders are independently checked by
[Python](../Python/Set8/order_certificate.py) and
[C#](../CSharp/Set8/OrderCertificate.cs) large-point certificates:
each witness is annihilated by the proposed order and has a guaranteed order
wider than the entire Hasse interval, so no other curve order is possible.
Factoring uses local Pollard rho; 80-round Miller–Rabin for the few 128-bit
prime candidates has a combined false-prime bound below `2^-128`.
Lean proves the generic uniqueness argument, primality of the field and all
selected order components by recursive Lucas certificates, nonsingularity of
all four actual Mathlib curves, and membership of each published witness point.
It also kernel-checks scalar annihilation and selected non-annihilation both
in the standalone Jacobian checker and directly in Mathlib's actual point
group for all four witnesses. Lean now also proves the four published orders
unconditionally in
[`PublishedCurveOrdersCertified.lean`](../lean/PublishedCurveOrdersCertified.lean).
The b=210 certificate combines three large prime components with an exact
odd-cofactor point and a 647-order point on its nonsquare twist. The b=504 and
b=727 certificates combine the published large components with new points of
exact cofactor order; their proposed group orders exceed the field size, so
the paired-twist count excludes a second multiple. Challenge 60's base and
twist orders use the analogous 107-order twist witness. The older
Hasse/Stepanov-conditional theorems remain as statements of the general
point-count route. Lean proves the estimate's conversion into an exact
integer interval and identifies Mathlib's point count with the cubic solution
count, but the analytic estimate itself is not formalized here. The standalone
Jacobian checker's refinement and the Schoof division-polynomial/Frobenius
proofs remain open; see [formalization status](FORMALIZATION_STATUS.md).
The fast torsion-ring reducer's mathematical route is proved in Lean:
`SchoofNewtonInverse.lean` verifies its source-shaped reciprocal loop,
`SchoofNewtonListBridge.lean` connects low-first convolution and truncation,
and `SchoofNewtonQuotient.lean` proves that the reversed quotient returns the
exact remainder, including a composition over the hosts' list-shaped high
slice and convolution. `SchoofNewtonInteger.lean` extends this to integer
Karatsuba coefficients, `ZMod p` casting, padded quotient reversal, and the
source-shaped integer Newton loop; its complete theorem needs no supplied
reciprocal certificate.
`SchoofNewtonCache.lean` further verifies reuse and extension of the cached
reciprocal across arbitrary request sequences, including a shorter request
that returns a prefix while retaining the full cache. Both hosts now check
this nonshrinking cache behavior in their Schoof self-checks.
`SchoofNewtonOutput.lean` proves the final sliced and normalized integer
coefficient array denotes the exact remainder, including when the reciprocal
comes from the persistent cache.
For the published curve's `ell=5` branch, `SchoofPsi5CountBridge.lean`
combines the proved Frobenius matrix with the independent certified curve
order to prove its determinant/count congruence and trace-scan equation.
The analogous general geometric theorem for all auxiliary primes remains open.
The literal Python/C# control-flow refinement and general
higher-prime torsion/count theorems are separate remaining obligations.

The fixed-prime proofs use Mathlib's Lucas criterion recursively: a complete
factorization of `n-1`, one modular generator witness, and a nontrivial power
check for each distinct factor prove `n` prime. The 128-bit field modulus uses
witness `2`; its largest factor is handled by the same method. Lean's kernel
checks the factorizations and modular powers, while the resulting theorems
discharge primality premises in the published-order arguments.

## Resource policy

Lean models algebraic invariants and finite checked examples; it does not
materialize the 2,176-column Challenge 64 matrix or execute probabilistic
searches in the kernel.  `scripts/check_proofs.py` builds each proof library
sequentially and audits every public theorem.  Sequential target builds avoid
Lake scheduling several independent elaborations at once.

For Challenge 64, Lean proves GHASH additivity over equal-length messages,
preservation of a projected tag when the tweak has zero projected effect,
and a concrete linear projection of the low 32 tag bits,
the seventeen editable block positions and their powers of `H`, and uniqueness
of the nonzero key once the observed binary system has rank 127. The concrete
bit-vector model now includes an involutive block/field bit reversal and the
0x87 carry reduction used by Python and C#, with proved XOR-distributivity and
early-exit equivalence, plus a checked inverse vector for the generator `x`.
The [GCM polynomial certificate](GF128_CERTIFICATE.md) proves that the full
128-bit multiplier computes polynomial multiplication modulo the explicit
reduction polynomial. It lifts the 64- and 128-step Frobenius values to
polynomial congruences and proves coprimality of the half-Frobenius difference.
Lean applies Rabin's criterion to prove irreducibility and constructs a field
of exactly `2^128` elements. The executable 128-bit multiplier is proved
isomorphic to that field's multiplication, including associativity and inverses.
The connection between this field model and the abstract GHASH ring, the
matrix rank, oracle transcript, and Python/C# refinement remain
open obligations; the theorem count is not an end-to-end certification of the
attack.

Challenge 64 now selects one Gray-code window per round from tweak directions
whose public effects on the remaining key candidates are linearly independent.
Any nonzero combination in that window adds a new key equation. The
truncated-tag map has at most r output bits on a window of dimension r+1, so
rank-nullity guarantees an accepted nonzero combination within 2^(r+1)-1 ≤
131,071 oracle queries. Lean proves the rank criterion, progress of every
nonzero choice in an independent-effect window, and a conditional one-window
cap of 16,646,018 queries over at most 127 rounds plus one final probe. Both
Python and C# recovered the published key in 74 rounds and 49,108 queries.
A synthetic
test checks that both solvers discard dependent public effects when selecting
a window.

[`GCM64PackedDependency.lean`](../lean/GCM64PackedDependency.lean) now models
both nested matrix-packing loops and proves that every 2,176-bit dependency
equation cell is the manual dot parity of the corresponding source column.
The matrix transpose and 32 visible tag-bit positions are proved in Lean;
focused Python/C# checks compare representative full-width columns and rows.
[`GCM64CandidateEffect.lean`](../lean/GCM64CandidateEffect.lean) then proves
that each packed bit equals the actual GHASH effect for any candidate, and
extends this equality to the full 2,176-bit packed dot for every tweak and
candidate. Literal Python/C# bit scanning, matrix construction, and
nullspace/window controller refinement remain open.
[`GCM64SourceProgress.lean`](../lean/GCM64SourceProgress.lean) now composes
the source-word window and rank-nullity proofs: when the actual key lies in
the current candidate span, a nonzero XOR combination of the 17 edits preserves
the full 32-bit tag and has nonzero public rank effect. Its focused and
integrated axiom audits pass under `-M2048`. The packed host selection,
Gray-code scan, and iterative rank update remain to be refined.
[`GCM64PackedEdit.lean`](../lean/GCM64PackedEdit.lean) further proves that
the source edit has a nonzero, in-range 2,176-bit host integer encoding,
that decoding returns the identical 17-word edit, and that every packed
dependency dot gives its GHASH effect. Thus a successful rank-advancing
tweak exists in the exact oracle integer format. The host's selection and
iteration still need refinement.
It also proves 17 such packed tweaks lie in the forced 16-bit kernel and
have an identity minor of public candidate signatures. This is the rank
condition required by the greedy progress-window selector.
[`GCM64RrefNullspace.lean`](../lean/GCM64RrefNullspace.lean) proves that
the solver's row swaps and pivot XORs preserve the original kernel, and
that a checked RREF pivot/free-column certificate makes the extracted
vectors a basis of that kernel. The literal host elimination trace and
greedy/Gray-code control flow remain to be refined.

At rank 127 the linear constraints admit both zero and one nonzero key.
Both hosts now query one editable bit whose public low-tag effect is nonzero
on that candidate. Acceptance selects zero; rejection selects the candidate.
Lean proves this decision under the linear oracle model and now derives a
discriminating packed first-power row for every nonzero candidate from the
concrete source maps. The focused axiom audit passes at `-M2048`. The full
Python and C# published attacks and forgeries pass with the additional
query. Complete host-to-Lean refinement remains open.

For Challenge 65, [`Solution8_65.lean`](../lean/Solution8_65.lean)
proves that replacing only the final GCM length block after an identical
padded ciphertext prefix changes GHASH by `Δlength·H` in both the abstract
field and executable 128-bit word models. [`GCM65ByteChunks.lean`](../lean/GCM65ByteChunks.lean)
models the sixteen-byte source chunk loop and proves that appending eight
zero bytes to a half-filled last block leaves every padded data block
unchanged. It checks the official length-word delta `0x1ffffc0` and composes
the byte-loop and GHASH theorems. [`GCM65ByteEncoding.lean`](../lean/GCM65ByteEncoding.lean)
models the literal Python and C# reverse-byte loops on lists, proves them
equal for every block, and checks both official 16-byte length encodings.
Python and C# now use their GHASH length
encoder in the attack; both full published routes reject the unique 17-row
affine tweak and take the verified Challenge 64 fallback.
[`GCM65AffineRejection.lean`](../lean/GCM65AffineRejection.lean) kernel-checks
the 15 unforced tag rows in the [recomputed fixture receipt](benchmarks/gcm65-affine-rejection.json):
their actual-key residual is `0x13a00000`, so this recorded tweak cannot
authenticate. The Python verifier also checks receipt/Lean literal parity.
The modules and Set 8 axiom audit pass at `-M2048`. The Boolean word-matrix
rank theorem is now proved below; literal packed-row source refinement and
fallback-control-flow remain open.
[`GCM65MooreBound.lean`](../lean/GCM65MooreBound.lean) begins the analytic
rank proof: it formalizes the 17-term characteristic-two Moore polynomial,
its additivity and degree bound, and the root-count contradiction if it
vanishes on 17 independent binary trace-dual coordinates.
[`GCM65SparseCoeff.lean`](../lean/GCM65SparseCoeff.lean) and
[`GCM65MooreInjective.lean`](../lean/GCM65MooreInjective.lean) show that the
resulting zero polynomial has every source coefficient zero. The later
`GCM65TraceDual` proves the subset-sum injectivity; `GCM65RankObstruction`
and `GCM65AbstractFullRank` avoid a trace-adjoint argument entirely by
bounding the kernel dimension of a collapsed polynomial evaluation map.
`GCM65WordColumns` and `GCM65WordBasis` close the word-bit matrix bridge;
packed integer row assembly remains open.

The runtime checks independence and each observed rank increase. A universal
proof that every reachable dependency space supplies r+1 independent effects,
plus refinement of the Python/C# signature elimination and Gray-code loop to
Lean, remains open. The verified full-size forgery establishes the published
run, not a universal no-exhaustion theorem.

Before adding Mathlib, a clean target-by-target build on the reference Windows
machine with Lean 4.35.0-rc3 measured a maximum **423.7 MiB aggregate working
set** and **779.9 MiB aggregate private allocation** for Set 8 targets. The
new Mathlib, Pratt, and concrete-curve targets were compiled sequentially and
sampled at 100 ms intervals. The primality and general order targets peaked at
**1,811 MiB** or less. Direct kernel evaluation of the four 128-bit point
periods and prime-component checks peaks at **2,138–2,167 MiB** in separate
modules. A single base-period proof measured **2,135 MiB**. All four isolated
curve-check modules also compile with Lean's `-M 2048` limit. That compiler
limit constrains Lean's own memory accounting; it does not guarantee a 2 GiB
Windows private-allocation or aggregate-process limit. The checks certify the
actual Mathlib group operations and remove the former Jacobian-refinement
premise for the four fixed published orders.

Challenge 66 currently uses the challenge-permitted artificial deterministic
fault oracle. The [PARIS256 white paper](https://i.blackhat.com/us-18/Wed-August-8/us-18-Valsorda-Squeezing-A-Key-Through-A-Carry-Bit-wp.pdf)
describes the historical Go P-256 carry bug and a five-bit-at-a-time adaptive
attack. The separate [carry-fault analysis](PARIS256.md) now models and proves
the faulty subtraction's arithmetic boundary, including its exact trigger,
noncanonical output, and congruence modulo the field prime. Assembly and
point-operation refinement and the five-bit attack remain open. A pinned
before/after check of the official Go 1.8.1/1.8.2 binaries now reproduces
both vulnerable off-curve outputs and the patched on-curve outputs from
Wycheproof's CVE-2017-8932 vectors; the generic
no-fault theorem does not establish the real implementation attack.

The [Challenge 66 specification](https://cryptopals.com/sets/8/challenges/66)
lets the solver choose a fixed-length secret and deterministic fault predicate;
`0xD3A5B79D` and the SHA-256 predicate are this repository's reproducible
32-bit fixture, not a challenge-supplied test vector. For this fixture,
`ConcreteFault66HashProbe.lean`
checks all 120 decisive SHA-256 results. Thirty complete full-run certificates
add all 1,500 no-fault oracle operations, including actual curve operands,
variable-width wire bytes, SHA-256 digests, and group-oracle results. Their
4,590 focused axiom endpoints pass at `-M2048`. Thirty canonical-root lifts
prove the published x values yield the actual probe points. The source-shaped
classifier is proved sound, and thirty concrete classifier and accepted-probe
receipts compose those facts into the finite x-coordinate scan.
`ConcreteFault66AcceptedBridge.lean` discharges every premise of the official
recovery theorem and proves the bounded scan, public-key final-bit check, and
exact scalar `0xD3A5B79D` without an extra hypothesis for this fixed fixture.
Its focused audit and the integrated 2,389-endpoint Set 8 audit pass at
`-M2048`. The independent host verifier also checks skipped candidates,
79 queries, and 3,557 screened points. Arbitrary-secret exhaustion of the
fault scan alone remains open; the abstract 32-bit offline bounded-log fallback
eliminates it. Literal Python/C# Tonelli-Shanks, search-loop, and offline-log
refinement, along with the historical PARIS256 carry-fault attack, remain open.

`Fault66FullBudget.lean` separately proves that the challenge base order has
125 bits and gives a conditional full-width scan allocation: at most 123
nonfinal unknown bits, 60,416 uniform-coordinate trials per stage, and
7,431,168 total trials within the hosts' `2^23` cap. Its adaptive-tree union
bound is below `2^-128` if every history has conditional success probability
at least `1/512`. The deterministic SHA-256 predicate and sequential host x
scan have not been shown to satisfy that premise.

`Fault66HostTable.lean` closes a separate mathematical mismatch in offline
completion: the hosts populate the whole first-insert baby table, while the
older Lean model had an early-repeat branch. Below the certified base order,
the repeat cannot occur. The resulting full-table soundness and exact-recovery
theorems compose with the finite scan's known prefix for the actual challenge
curve. Literal dictionary, point-lift, affine-arithmetic, and scanner-loop
refinement remain open.

`Fault66HostWalk.lean` follows the executable loops more closely: it starts
the baby walk at the identity, inserts each point before advancing, uses the
final baby point to derive the giant stride, and scans giant points by repeated
group updates. Lean identifies that loop with the full-table model and
composes it with the sound finite scan for exact suffix recovery. Concrete
dictionary storage, affine formulas, point lifting, and SHA-256 remain outside
this group-level refinement.

`SchoofElementaryBound.lean` provides an unconditional alternative to the
Hasse interval for the final CRT step. An odd-characteristic short curve has
at least the identity and at most two points above each field element, hence
`1 ≤ #E(F_q) ≤ 2q+1` and the trace lies in `[-q,q]`. The Lean theorems
`schoof_crt_recovers_trace_without_hasse` and
`schoof_crt_recovers_order_without_hasse` show that valid per-prime residues
with CRT modulus greater than `2q` uniquely recover the actual trace and
order. This uses more auxiliary primes than the host's Hasse-based stop;
it does not establish validity of the general Schoof residue calculation.
The remaining geometric torsion and Frobenius determinant/count bridges
still gate a fully general verified Schoof counter.
Python's `count_points_schoof_elementary` and C#'s `CountElementary` expose
this longer stopping route. Both retain the original faster Hasse-based route;
the elementary route is checked against direct enumeration on small fields.
`SchoofFixedTorsion.lean` closes the general zero-residue case of the
determinant/count bridge: provided a genuine rank-two representation of
geometric `ell`-torsion, `ell ∣ #E(F_p)` if and only if
`det(1-Frobenius) = 0 mod ell`. It uses Cauchy's theorem, descent of fixed
geometric points to the prime field, and the matrix singularity criterion.
Its canonical-matrix corollary constructs the representation from an
`ell²` geometric torsion count. The nonzero determinant values and the
general `ell²` torsion count remain to be connected to the curve count.
With a separate `det(Frobenius) = p` certificate, the same zero-residue
bridge now derives the exact torsion trace-scan equation when
`ell ∣ #E(F_p)`, without assuming the full determinant/count law. A further
theorem proves every bounded residue accepted by that scan equals the
actual trace modulo `ell` in this branch.
`SchoofOddTorsionUpper.lean` proves the complementary degree upper bound:
if the classical odd division polynomial vanishes on all nonidentity
`ell`-torsion abscissae, then Mathlib's division-polynomial degree and the
two-points-per-x theorem imply `Nat.card E[ell] ≤ ell²`. The current
equality route still requires squarefreeness and root-lifting.
For the next odd auxiliary prime, `SchoofPsi7Initial.lean` proves the
universal identity `Φ₃ ΨSq₄ − Φ₄ ΨSq₃ = preΨ₇` and converts a seven-division
root with nonzero denominators into equality of the rational x-formulas
for `[3]P` and `[4]P`. `SchoofConsecutiveTorsion.lean` proves the reusable
group-law conclusion that equal x-coordinates of consecutive nonzero
multiples imply `[2n+1]P=0` for a nonidentity point. The seven-root
consequence now follows for actual nonexceptional curve points:
`SchoofPsi7DoubleTwice.lean` proves the doubled y-coordinate formula,
and `SchoofPsi7GroupLaw.lean` proves both actual `[3]P` and `[4]P`
x-formulas, nonzero multiples, and the two-way `preΨ₇` root iff `[7]P=0`
law on the nonexceptional branch. `SchoofPsi7Exceptional.lean` then
handles vertical points and shared Ψ₃/Ψ₄ roots and proves the complete
two-way law for nonsingular finite points in odd characteristic.
`SchoofPsi7Count.lean` uses that law to bound seven-torsion by 49 points
when seven is nonzero in the field. The focused `AuditSchoofPsi7.lean`
confirms only standard Lean axioms. In an algebraically closed field,
squarefreeness of the seventh division polynomial suffices for the exact
49-point count and a constructed rank-two `ZMod 7` basis. Universal
squarefreeness for arbitrary curves and the general Frobenius trace bridge
remain open.
The published curve has a generated, kernel-checked degree-24 Bézout
array certificate in `SchoofPsi7PublishedData.lean`. The staged
Ψ₂/Ψ₃/Ψ₄/Ψ₅/Ψ₇ recurrence is checked in
`SchoofPsi7PublishedRecurrenceData.lean`; `SchoofPsi7PublishedBase.lean`
identifies the base arrays with classical polynomials, and
`SchoofPsi7Published.lean` proves the resulting classical Ψ₇ is
squarefree. It then proves the published curve has exactly 49 geometric
seven-torsion points and rank-two `ZMod 7` coordinates. The two generated
arithmetic targets have a 4 GB Lean allowance; transport uses 2 GB.
`SchoofPsi7Frobenius.lean` constructs the actual Frobenius matrix on these
coordinates and proves its characteristic equation on all 49 points.
`SchoofPsi7MatrixIdentity.lean` proves that the scan equation
`π²(P) + P = [4]π(P)` forces trace four and determinant one. The published
Ψ₇ certificate now proves this scan for every geometric seven-torsion point,
so the matrix trace `4` and determinant `1 = p mod 7` are unconditional for
this curve. `SchoofPsi7CountBridge.lean` combines that theorem with the
independently certified published point order to prove the fixed-point
determinant and point-count trace congruences modulo seven.
The source Frobenius inputs are now checked as well. Ninety-one generated
stages establish the `x^p` and cubic half-power remainders modulo Ψ₇,
and their second `p`-th powers;
`SchoofPsi7PowerBridge.lean` transports those arrays to the actual
`(x^p,y^p)` coordinates of every finite seven-torsion point. The
proved source-shaped binary power loop in `SchoofPsi7SecondPower.lean`
transports second `p`-th powers to the actual `(x^(p²),y^(p²))` coordinates.
`SchoofPsi7SquareBridge.lean` connects the exact scan arrays to these
coordinates.
The manual Python counter now emits proposed `π²(P)+P` and `[4]π(P)`
Jacobians through `generate_psi7_scan_certificate.py`, and Lean checks
their projective x/y cross-products in `SchoofPsi7ScanCross.lean`.
`SchoofPsi7JacobianSource.lean` now checks every intermediate and coordinate
of both source doublings and the addition. `SchoofPsi7SourceScan.lean`
combines their outputs with the projective cross-products to establish the
exact source-level trace-scan equality.
`SchoofPsi7JacobianMeaning.lean` now proves the source pair operations and
nonexceptional Jacobian formulas denote the corresponding field operations
at every classical seventh-division root, and transports the scan
cross-products there. It identifies the source inputs with the concrete
Frobenius points and proves the nonexceptional formulas' cross-products
agree at every root. `SchoofPsi7BranchData.lean` kernel-checks four quotient
inverses, and `SchoofPsi7BranchBridge.lean` uses them to show every host
operation takes the claimed finite branch and both host outputs represent
the same projective point at every root. `SchoofProjectiveScanGroup.lean`
decodes finite host outputs to Mathlib curve-group operations.
`SchoofPsi7GeometricScan.lean` applies this bridge at every classical Ψ₇
root, extends the result to every genuine seven-torsion point (including
infinity), and discharges the scan premise used by the Frobenius theorem.
`SchoofPsi7TraceSelection.lean` further proves that both the exhaustive
group predicate and the source-shaped incremental candidate loop return
exactly `[4]` for any nonidentity seven-torsion point. Its certified
Jacobian add/scale scan also returns `[4]` at every finite geometric
seven-torsion point.
This closes the published curve's Ψ₇ step; full generic Schoof verification
still requires the other auxiliary-prime steps and literal Python/C#
control-flow refinement. SEA remains separate work.
The next auxiliary prime, `ell = 11`, now has a reproducible source-array
certificate. `scripts/generate_psi11_bezout.py --check-lean` verifies 52
generated Lean modules. Forty stages of at most three coefficients check all 119
coefficients of a Bézout identity for the degree-60 generated polynomial
and its derivative. `SchoofPsi11Published.lean` assembles those checks,
proves the identity for the modeled source multiplication/addition, and
proves the generated polynomial squarefree. Stages 0–28 use the 2 GB cap;
stages 29–39 require 4 GB for high-degree simplification. The audit uses
only standard Lean axioms. The generated Ψ₆ and Ψ₁₁ recurrence steps are
checked separately; `SchoofPsi11ClassicalFinal.lean` identifies the resulting
array with Mathlib's classical Ψ₁₁, transfers squarefreeness to every
algebraic closure, and proves the resulting root set has 60 elements.
`SchoofPsi11Exceptional.lean` proves on any smooth short curve that a
Ψ₁₁ root is nonvertical and that Ψ₂Sq, Ψ₅, and pre-Ψ₆ are nonzero there;
these are the denominators needed for a 5P versus 6P addition law.
`SchoofPsi11GroupLaw.lean` proves that finite 5P and 6P with the same
x-coordinate imply 11P = 0, including the equal-ordinate exception.
`SchoofPsi11Initial.lean` proves the universal cross-product identity
Φ₅ ΨSq₆ − Φ₆ ΨSq₅ = Ψ₁₁, derives equality of the two division-polynomial
x-fractions at each Ψ₁₁ root, and verifies both fraction denominators.
It also proves the actual fifth multiple is nonidentity there.
The large source products use a 4 GB cap; the smaller steps and final
identification use 2 GB. Python and C# independently calculate trace
residue `3` modulo 11 from the published curve coefficients.

The group-law bridge is now complete in both directions.
`SchoofPsi11Lower.lean` through `SchoofPsi11SixthFinal.lean` identify the
actual 5P and 6P coordinates with the classical Φ/ΨSq fractions at a Ψ₁₁
root, proving 11P = 0. `SchoofPsi11ConverseLower.lean` through
`SchoofPsi11Converse.lean` exclude every lower exceptional denominator
for a nonzero 11-torsion point, prove the same actual coordinates there,
and deduce Ψ₁₁(x) = 0. `SchoofPsi11Iff.lean` records the unconditional
pointwise equivalence in odd characteristic. The published degree-60
squarefree polynomial has exactly 60 geometric x-roots; the two-way law
and the verified two-point x-fiber count give exactly 120 nonzero
eleven-torsion points (`SchoofPsi11Count.lean`), hence 121 including
infinity. The root-law modules build with the 2 GB Lean cap; the dense
scan certificates use the documented 2304 MB limit. Their axiom audits
list only standard Lean axioms. The Frobenius scan and trace residue
are certified below; the other auxiliary primes and general host
refinement remain.
For the modulo-11 Frobenius certificate, Python's manual quotient ring
checks the exact equation π²(P) + [7]P = [3]π(P), since p mod 11 = 7.
`SchoofProjectiveScalarGroup.lean` proves that an arbitrary checked
Jacobian scalar-scan equality implies the corresponding real curve-group
equation, including infinity and exceptional addition branches.
`SchoofPsi11PowerCompute.lean` proves the eleventh-division reducer's
meaning at roots. Both modules pass the standard-axiom audit.
The existing source-array power-ladder generator now accepts `--ell 11`
while its default `ell = 7` output remains byte-for-byte unchanged.
A high-degree Ψ₁₁ product under the naive reducer exceeded both 2 GB
and 4 GB. `SchoofPsi11FastModulus.lean` instead kernel-checks a 60-cell
reciprocal for the monic Ψ₁₁ modulus. `SchoofPsi11FastProof.lean`
proves this fast remainder is exact and gives a multiplication operation
that is correct at every Ψ₁₁ root, with a proved general fallback for
oversized inputs. `AuditSchoofPsi11FastProof.lean` reports only standard
Lean axioms. The generator now emits single-product Ψ₁₁ modules because
larger dense-product modules exceeded 2 GB. Each stage imports only
the fast reducer, and separate ladder modules check boundaries between
stages. All four ψ₁₁ ladders, 710 checked products in total, including
their boundary blocks, now build within the 2304 MB project cap.
`SchoofPsi11RootBridge.lean` identifies the fast modulus with
normalized classical Ψ₁₁ at every root. All 176 y-ratio products and
their blockwise boundary theorem now build under 2 GB;
`SchoofPsi11YRatioBridge.lean` interprets the result as the actual
Frobenius multiplier. The proposed modulo-11 projective scan data is
linked to the four final power arrays, and
`SchoofPsi11ScanCrossFinal.lean` proves its x/y cross-product equality
through separately checked fast quadratic-ring products. Eight isolated
quotient inverses for the two scan Z coordinates, the curve cubic, the
candidate addition branch, and the first-double/3P/4P/7P Z coordinates are
kernel-checked in `SchoofPsi11ScanUnitCertificate.lean`. These dense
checks need a narrowly increased 2304 MB Lean limit; 2048 MB was
insufficient. `SchoofPsi11ScanUnitMeaning.lean` uses them to prove both
projective denominators and y are nonzero at every division root on the
curve. `SchoofPsi11ScanMeaning.lean` therefore proves point equality
without extra finiteness assumptions. `SchoofPsi11FirstPointMeaning.lean`,
`SchoofPsi11SecondPointMeaning.lean`, and
`SchoofPsi11SourcePointBridge.lean` identify both proposed points with
the actual p- and p²-power Frobenius images. Source-shaped quotient-ring
Jacobian addition and doubling have rootwise meaning in
`SchoofPsi11JacobianMeaning.lean`. Fourteen isolated checks each certify
the first-image and origin-two doubling paths. Twenty-three checks each
certify the 3P, 7P, target, and candidate additions. The reusable
`SchoofPsi11SourceAddHost.lean` and `SchoofPsi11SourceDoubleHost.lean`
lemmas, applied in `SchoofPsi11HostPath.lean`, rule out exceptional
branches and identify all seven checked operations with actual host
operations. `SchoofProjectiveTrace37Group.lean` and
`SchoofPsi11GeometricScan.lean` then prove the genuine group equation
`π²(P) + [7]P = [3]π(P)` for every eleven-torsion point. Their audits
list only standard Lean axioms. `SchoofPsi11Frobenius.lean` then
constructs the genuine rank-two torsion matrix and initially narrows it
to trace/determinant `(3, 7)` or scalar matrices `4I` and `10I`.
`SchoofPsi11ScalarTenWitness.lean` excludes `10I` using a nonzero
degree-bounded Frobenius difference across all 60 geometric roots.
`SchoofPsi11RationalRoot.lean` kernel-checks an explicit base-field root,
and `SchoofPsi11ScalarFour.lean` uses its torsion lift to exclude `4I`.
Thus the actual matrix has trace `3` and determinant `7` modulo 11,
independently of the precomputed curve order. The focused audit reports
only standard Lean axioms.

For the next auxiliary prime, `SchoofPsi13ClassicalFinal.lean` checks the
classical recurrence through Ψ₁₃ against independently generated source
coefficients. `SchoofPsi13RootBridge.lean` identifies its normalized
84-degree quotient modulus with the classical division polynomial.
`SchoofPsi13Bezout.lean` checks a staged Bézout identity with the
derivative, so `SchoofPsi13Count.lean` proves there are exactly 84
distinct geometric x-roots. The integer-array quotient reducer and all
four binary-power ladders are checked one product at a time; the scan
certificates show the projective equation π²(P) + π(P) = P at each
classical Ψ₁₃ root. `SchoofPsi13GeometricScan.lean` transports this to
an equality in the actual elliptic-curve group. Its focused audit lists
only standard Lean axioms. `SchoofPsi13MatrixIdentity.lean` proves that a
rank-two Frobenius matrix satisfying this equation must have trace and
determinant 12 modulo 13, without a scalar exception. This is not yet
an unconditional trace certificate: the converse direction of the Ψ₁₃
torsion law and the resulting rank-two count remain to be proved.
`SchoofPsi13Initial.lean` proves the universal Ψ₁₃ identity from the
x-coordinate formulas for 6P and 7P and the group cancellation step
once those formulas and nonzero denominators are supplied.
`SchoofPsi13Exceptional.lean` proves that a Ψ₁₃ root on a smooth curve
cannot be vertical, and that the 6P division denominator is nonzero.
`SchoofPsi13PublishedSevenDenominator.lean` checks a quotient inverse
to prove the 7P denominator nonzero for the published curve. The focused
audits list only standard Lean axioms. `SchoofPsi13TriplePoint.lean` through
`SchoofPsi13SixthFinal.lean` now construct the actual 3P and 6P points
and identify the 6P x-coordinate with Φ₆/Ψ₆² at every Ψ₁₃ root.
`SchoofPsi13RootFractions.lean` proves that this fraction equals
Φ₇/Ψ₇². An independent source-shaped route now settles the published
root-to-torsion direction without that general seventh-coordinate
formula. `SchoofPsi13ScalarData.lean` proposes 2P, 3P, 4P, 6P, and 7P;
isolated Lean checks and 23 staged addition checks verify each Jacobian
operation. Four checked quotient inverses keep 3P, 4P, 6P, and 7P
finite. `SchoofPsi13ScalarCrossFinal.lean` verifies the four products
establishing equal 6P/7P x-coordinates; the host and group bridges yield
13P = 0. `SchoofPsi13PublishedRootLaw.lean` lifts all 84 geometric roots
to actual 13-torsion. `AuditSchoofPsi13RootLaw.lean` reports only standard
axioms. The converse direction and the 169-point torsion count remain.
The converse analysis has already ruled out every lower scalar zero
through 7P and proved nonvanishing of the relevant Ψ₃, Ψ₄, Ψ₅, Ψ₆,
and Ψ₇ factors for a nonidentity 13-torsion point. The remaining
step is the 13-torsion-to-Ψ₁₃ identity itself.
`SchoofPsi13ConverseSixth.lean` also proves the actual 6P x-coordinate
equals Φ₆/Ψ₆² for every such point. `SchoofPsi13ConverseGate.lean`
reduces the converse precisely to the actual 7P x-coordinate formula;
the denominator and group-cancellation steps are already proved.
The remaining
auxiliary primes, CRT composition, and general host refinement are also
open.
The current SEA Elkies host has two independently implemented source and
target Weierstrass coefficient routes in Python and C#. The manual route
uses the finite-field ODE for the genuine invariant coordinate; the host
checks it against the efficient recurrence before kernel extraction. Lean's
`SEAElkiesEvenOde` establishes the ODE over the accepted prefix, and
`SEAElkiesOdeLow` proves its first two host coefficients are `-a/5` and
`-b/7`. Both focused audits pass under Lean 4.35.0-rc3 with the 2 GB cap.
The later quotient proofs identify the normalized Vélu target; literal
Python/C# array refinement and eta-selected target identification remain open.
The audited `SEAElkiesOdeUniqueness` theorem establishes that an ODE stream
matching the host's initial cell is the actual source stream through the
accepted precision. The mathematical update proof below supplies its ODE
premise; literal Python/C# array refinement remains.
`SEAElkiesOdeHostSums` proves that the manual host's nested coefficient sums
are the ODE coefficients. `SEAElkiesOdeStep` proves the one-cell update and
`SEAElkiesOdeManualSeries` proves the whole accepted mathematical stream
equals the source curve. Literal Python/C# array refinement remains.
`SEAElkiesOdeArrayModel` proves the functional-array recurrence with the
literal host update bounds equals the actual `wpUnit` cells used by kernel
extraction. `SEAElkiesActualVeluTargetCurve` identifies the genuine quotient
curve with the complete cyclic-kernel root-sum target, and
`SEAElkiesActualTargetFullCells` proves all retained actual-quotient cells
match the mathematical host stream. Literal host-language array semantics
remain tested rather than formally verified.
`SEAElkiesActualKernelUnit` feeds this source stream into the genuine
cyclic-kernel Laurent identity. Identifying the eta-selected extension-field
target with that actual quotient remains the principal open geometry.
`SEAElkiesActualKernelNonzero` proves the genuine kernel's Laurent
evaluation is nonzero, enabling the next logarithmic-derivative step.

## Primary references

The Challenge 64 fallback's 17-bit Gray scan has a kernel-checked
lowest-set-bit transition, accepted-progress theorem, and exhaustive
131,071-step Python/C# cross-check. A separate trace theorem bounds
varying per-round costs by 16,646,018 total queries under the proved
rank-growth and one-round scan premises.
The packed mathematical model now proves the full 32-bit accepted-progress
round for every independent candidate space containing the actual key;
literal host solver and controller refinement is still open.
[`GCM64OracleDeltaCache.lean`](../lean/GCM64OracleDeltaCache.lean) proves that
the victim's incremental XOR-delta effect equals a fresh packed evaluation,
and therefore preserves the same truncated-tag decision. Its two endpoints
pass the focused `-M2048` axiom audit with only standard foundational axioms.
[`GCM64SelectedEffect.lean`](../lean/GCM64SelectedEffect.lean) proves that the
finite XOR fold of all precomputed effects selected by a 2,176-bit tweak is
exactly the packed-row effect. It also proves for arbitrary widths that the
host's `mask & -mask` picks the single bit at the trailing-zero index, and
that XORing this mask clears exactly that bit while preserving all others.
It also proves the exact lowbit-loop recurrence and a terminating bit-vector
model of Python's repeated lowest-bit selection. That complete model equals
the finite XOR fold and the packed GCM effect for any 2,176-bit selector.
Lean also proves that the Python `bit_length() - 1` index of the isolated
lowbit equals the trailing-zero index. All seven endpoints pass the focused
`-M2048` audit. Literal Python integer and list semantics remain outside
the mathematical model.
[`GCM64ShiftScan.lean`](../lean/GCM64ShiftScan.lean) proves the C# loop's
shifted selector state, its per-index low-bit observation, exhaustion by
index 2,176, and the full shifted-effect fold's equality to the packed GCM
map. Its five endpoints pass the focused `-M2048` audit. The literal C#
`BigInteger` loop and array-index semantics remain to be refined to this
bounded model.
[`GCM64RowAssembly.lean`](../lean/GCM64RowAssembly.lean) now models the
128-row XOR accumulator of `MapForTweak`. It proves each accumulated row is
the selected-effect fold, that Python's lowbit enumeration and C#'s shifted
bit scan assemble identical row arrays for every bounded selector and every
cached basis map. Its four endpoints pass the focused `-M2048` axiom audit.
The host integer bounds, array lengths, and cached basis-map construction
still need direct source refinement.
[`GCM64FullMapRows.lean`](../lean/GCM64FullMapRows.lean) now represents the
entire 128-by-128 cached map for each of the 2,176 editable ciphertext bits.
It proves the outer loop's repeated squaring equals the field-word power
used in the mathematical model, that OR-packed rows fit exactly in 128 bits,
and that every cell in the first 32 rows is the corresponding cell of the
certified dependency matrix. The full source basis is then assembled by both
verified row-loop models for any bounded tweak. For each visible output row,
Lean further proves **128-bit word equality** between the assembled host map
and the packed dependency matrix acting on the tweak. All 12 public endpoints
pass the `-M2048` axiom audit. The literal host collection/indexing and solver
controller remain to be refined.
When the final homogeneous matrix has full rank, both hosts return `H = 0`
without the final probe; Lean proves that consequence of full rank.
The Challenge 65 packed matrix now has a Lean proof that every affine target
has exactly one bounded integer tweak, composed with the source-shaped
row/dot model. Literal host-loop
refinement and Challenge 64's global query cap remain open.

- Current challenge index and texts: <https://cryptopals.com/sets/8>
- NIST SP 800-38D, GCM and truncated-tag requirements:
  <https://csrc.nist.gov/pubs/sp/800/38/d/final>
- Niels Ferguson, *Authentication weaknesses in GCM*:
  <https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/cwc-gcm/ferguson2.pdf>
- Explicit-Formulas Database, Montgomery coordinates:
  <https://www.hyperelliptic.org/EFD/g1p/auto-montgom.html>
- Sean Devlin and Filippo Valsorda, *Squeezing a Key Through a Carry Bit* (PARIS256):
  <https://i.blackhat.com/us-18/Wed-August-8/us-18-Valsorda-Squeezing-A-Key-Through-A-Carry-Bit-wp.pdf>

Challenge-text corrections are maintained in
[`CRYPTOPALS_ERRATA.md`](CRYPTOPALS_ERRATA.md).
