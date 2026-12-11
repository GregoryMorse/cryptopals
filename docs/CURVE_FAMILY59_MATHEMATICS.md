# Challenge 59: complete mathematical disposition

> **Current status (2026-12-11):** Challenge 59's scoped Schoof/SEA results are accepted. [Paired original-entry cost](benchmarks/curve-counter-paired-original-complexity-proofs.json) and [same-source finite failure/work](benchmarks/curve-entry-paired-complexity-family-proofs.json) pass under explicit premises. F23 still requires A6e.2 paper/domain and edge-input attribution, physical source/native counter reconciliation and the deduplicated full-build forecast. The old 47-48 deferral below is historical; no challenge is deferred. [Live status](CURRENT_STATUS.md#read-this-first-exact-remaining-work) and [machine ledger](LIVE_CLOSURE_LEDGER.json).

**Live closure index (2026-12-11):** [Canonical verdict and 17-unit exit table](CURRENT_STATUS.md#read-this-first-exact-remaining-work) | [machine ledger](LIVE_CLOSURE_LEDGER.json). **63 scoped Lean results accepted; 47, 48 and 66 open; 11 gates remain.** F22/F23/F27 still require substantive paper, curve and native-source work; F24-F26/F28 are inventory, premise, build and final checks. Challenge 56 assumes unproved `H_RC4`; empirical support does not remove it. Dated next/current/deferred statements below are historical checkpoints, and uncommitted drafts are not accepted evidence.

The mathematical client and both curve-ordering bonuses are checked. Thirteen
fresh source/query checks cover 326 literal theorem names: 312 new declarations
(including the segmented numerical certificates) and fourteen general original
counter-completion endpoints queried again. Every query has only the permitted
standard axioms. Challenges 47?48 remain user-deferred and unaccepted.

Acceptance is recorded by `docs/benchmarks/curve-family59-math-proofs.json`
and `docs/benchmarks/challenge-finish-f14.json`. These receipts concern the
manual mathematics under the displayed observation laws. Native execution,
reference parity and the final combined build remain separate release gates.
The active goal and the other remaining mathematical rounds are not complete.

## Mathematical input and observation domain

The specifications are [challenge 59](https://cryptopals.com/sets/8/challenges/59.txt)
and its referenced [challenge 57](https://cryptopals.com/sets/8/challenges/57.txt).
The readout uses their published field, common coefficient -95051, public
alternate coefficients 210/504/727, and scalar interval
0 <= secret < 29246302889428143187362802287225875743.

The shared value preserves both canonical coordinates and a distinct infinity
tag. The text does not prescribe a byte-level point-to-key serialization.
`CurveObservation59` proves the full representation injective and derives the
actual common-a manual scalar result on the submitted point's curve. The
x-coordinate alone identifies both signs; this is the separate challenge-60
model. A native adapter must preserve the chosen full-point representation,
including finite x=0, and the displayed derive/MAC semantics.

`CurveFamilyService59.response` receives the submitted encoded point and runs
the manual scalar program before derivation and MAC. It receives no expected
curve cardinality, factor list, successful point or residue. Its observation
normal form uses reference counts only in the proof. `computed_response`
proves that the actual computed source points produce that normal form, with
no scalar-program error or supplied honesty premise for this service.

## Both original counting algorithms

The fourteen `CurveCountReadout59` / `CurveCountFailure59` endpoints retain
the general original-input domain: certified prime p >= 5, nonsingular signed
short-Weierstrass coefficients, and the explicit supported representation and
height bounds. This includes the point at infinity in the actual cardinality.

Execute the configured original Schoof or SEA report. Keep a successful
count; after an absent result execute the generated exact classical Schoof
counter. All original work, aborted sampler work, fallback work and retained
data are charged. Both wrong and absent count events are empty for every
finite preliminary sampler transcript. No uniform-byte assumption is needed
for correctness. Width premises remain explicit in the work bounds.

`CurveCounterFamily59` executes the selected completed counter on each public
alternate curve. Published cardinality certificates establish what these
executions return in the proof; expected counts and geometric callbacks are
absent from the program inputs. The accepted P27?P30a source/name receipts
retain the general torsion, exceptional-fiber, Frobenius, eta, Elkies/Atkin,
centered-CRT, Hasse and termination mathematics. A known-order fixture is not
credited as the implementation of either general counting algorithm.

## Computed plan and complete point admission

The manual trial division and gcd compute the plan. `CurveTrialBlocks59`
proves a symbolic continuation law for the unchanged trial program;
`CurveTrialCertificates59` kernel-checks 192 closed blocks of 512 steps and
composes them into the three full factor computations. No native decision
axiom or trusted numerical-generator output is used.

The computed prefix has 17 orders, 128541 total comparisons, 128524 wrong
comparisons and LCM 36176197638476548995697030087481175842505. The LCM covers
the scalar interval. Selected primes divide their actual counts and are
coprime to their cofactors.

Cardinality does not imply cyclicity. `CurvePointAdmission59` uses Cauchy's
theorem: a valuation-one prime admits an exact-order point whose cofactor
projection survives. The source program independently scans coordinates,
runs the manual canonical root program, projects and screens actual orders.
Both root signs preserve projection order, so canonical root choice cannot
lose Cauchy's witness. The selector terminates from every cursor within a
full field scan, without receiving a successful point.

The public square/projection certificates sharpen this to coordinate 0 for
b=210, coordinate 3 for b=504, and coordinate 0 for b=727, across all selected
orders. All 17 nonzero projections and canonical root signs are kernel-checked.
One full traversal uses at most 32 coordinate tests. Without memoization, the
client's admission check and later base readout can conservatively use two
traversals, at most 64 tests. The independent Python arithmetic generator
produces untrusted certificate data; Lean verifies the relevant conclusions.

Qualification for the F22 errata review: divisibility r | N alone does not
justify successful projection by N/r for an arbitrary finite group. An
exponent-r group of size r^2 would project every point to zero. Our valuation-one
condition is sufficient, not necessary; other group structures can admit
successful projections with higher multiplicity. The already documented
doubling-denominator correction remains in `CRYPTOPALS_ERRATA.md`.

## Actual readout and whole failure bound

`CurveFamilyReadout59` handles different curve groups in one indexed family.
Incremental observed scans feed the manual generalized CRT, canonical scalar
interval and final public-value check. Scan work is at most 128541 comparisons;
CRT work is at most seventeen updates, including failed updates. Every returned
scalar passes the displayed interval/public check. The more general uniqueness
statement also records the required public generator-order bound.

`CurveChallenge59` executes counts, computes the plan, checks point admission
and performs that readout. Its complete failure event is `result != some secret`.
It includes wrong output and every no-result branch, rather than conditioning
on successful outer admission or selection.

For every fixed admitted secret, use a finite nonempty uniform sample law.
The two explicit premises bound collisions of unequal **canonical** encoded
inputs in the KDF, and MAC collisions after unequal derived keys, by 2^-256
each. Canonical coordinates keep the quantified input domain finite. The
manual service response and encoding injectivity derive the actual comparison
law. No independence between comparisons is required.

The union contains 128524 wrong comparisons. Its numerator is at most 257048
over 2^256, hence at most 2^-129. Counter and point-selection failure are zero
on the displayed domain, so the complete client satisfies the required
whole wrong-or-absent bound <=2^-128. These are explicit population-law
hypotheses, not unconditional theorems about concrete SHA-256/HMAC or physical
entropy. Native/runtime failure probability is not claimed.

Supported bit-complexity reconciliation remains F23. Primitive work units,
root/scalar bounds and original/fallback counter prices are retained in the
named sources and receipts; operation counts are not wall-clock predictions.

## Verification and retained development evidence

All checks used Lean 4.35.0-rc3 and one owned compiler, with stable exact source
and import hashes. No protected protocol source was inspected, imported,
changed or executed. The final axiom query checked all 326 literal names.
The receipt contains every final source/query record, memory measurement,
source snapshot, dependency pin and all retained failed-development evidence.

The standalone readout/encoding/point/plan/probability sources used the 2048 MiB
internal limit. The large accepted counter imports required the justified
3072 MiB internal / 8192 MiB OS limits; the largest final job peak was
6345.840 MiB for public point certificates. The 2 GiB preference remains soft.

The original monolithic factor certificate exceeded a 3 GiB OS attempt and
then the 2 GiB internal interpreter limit after 1414.970 seconds. The first
segmented composition exceeded its recursion allowance; a subsequent owned
attempt was deliberately stopped after 379.064 seconds to repair concrete
conversion. A further check isolated memory failures to three concrete
initial identities. The generic symbolic identity removed those conversions:
all blocks and their final composition then passed in 42.321 seconds, with
zero diagnostics and a measured 2563.371 MiB job peak. The checked factor plan
passed in 14.824 seconds. All failed sources, diagnostics, cap attempts and
the deliberate interruption are retained with their actual outcomes.

The receipt also retains declaration/cast repairs, linter-only repairs and the
prior source-check helper bytes. Historical compiler logs remain verbatim,
including their whitespace. Current source hygiene is checked separately.
This component does not refresh the published combined baseline of 8691 names;
the fresh combined release remains F26.
