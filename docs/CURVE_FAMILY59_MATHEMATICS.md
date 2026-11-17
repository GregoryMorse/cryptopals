# Challenge 59: curve-family mathematical joins

This work is mathematics only. Challenges 47–48 remain deferred and unaccepted.
Challenge 59 remains pending until its complete round receipt is accepted.
A prepared source file or a running compiler is not a checked proof.

Checkpoint status: `CurveFamilyReadout59` passed with zero diagnostics in
184.288 compiler seconds; `CurveObservation59` passed with zero diagnostics
in 19.861 seconds; `CurvePointAdmission59` passed with zero diagnostics in
22.701 seconds. `CurveTrialBlocks59` passed in 14.349 seconds. All four used
the 2048 MiB internal limit. The factor-plan
certificate is being restructured. All other new joins and public-point
certificates described below are prepared sources, not accepted proofs.
No full component receipt or challenge-59 acceptance has been issued.

## Scope and observation model

The official specifications are
[challenge 59](https://cryptopals.com/sets/8/challenges/59.txt) and its referenced
[challenge 57](https://cryptopals.com/sets/8/challenges/57.txt).
The former uses full affine points; the latter specifies a MAC of the shared
group value. The text does not prescribe a byte-level point-to-key encoding.
Our mathematical manual route preserves both canonical coordinates and tags
infinity separately. It does not substitute the x-only ladder from challenge 60.

`CurveObservation59` proves injectivity of that full encoding, the exact
common-a manual scalar result on the submitted point's curve, and the derived
tag equation. Negation preserves the x-coordinate but does not in general
preserve the full shared value. A byte serialization/KDF/MAC adapter must
preserve this distinction. Native protocol sources are outside this pass.

## Closing point-admission premises

`CurvePointAdmission59` uses Cauchy's theorem and a valuation-one prime factor:
if r divides N and is coprime to N/r, a finite group of cardinality N contains
a point whose cofactor projection has exact order r. The group need not be
cyclic. Cardinality divisibility alone is not used to assert that every
projection is nonzero.

The source selector scans canonical coordinates, runs the manual canonical
root program, projects the resulting point, and screens its actual order.
The canonical root is one of the two possible signs of Cauchy's witness;
negation preserves the projected order. Thus a complete field scan succeeds
from every cursor, without a supplied successful point. Work includes rejected
coordinates and has a finite field-size bound.

For the published curves, separate public square/projection certificates are
prepared for much shorter bounds: coordinate 0 for b=210, coordinate 3 for
b=504 and coordinate 0 for b=727. The 17 selected orders therefore require at
most 32 coordinate tests in total. The Python generator is pure independent
finite-field arithmetic. Its JSON is numerical evidence until the corresponding
Lean certificates pass. Public witnesses are proof certificates; the program
still executes its own root/coordinate/order scan.

## Executed counts and readout

`CurveCounterFamily59` runs the completed original Schoof or SEA counter on
each of the three public labels. Neither expected cardinalities nor geometric
callbacks are runtime inputs. Previously certified published cardinalities
identify the returned values in the proof. The counter work bound charges
the original attempt, all admission aborts, the fallback and retained data.

`CurveFamilyPlan59` computes its factor list from those counts through the
manual trial-division and gcd programs. It filters out primes with unsuitable
cofactors, removes duplicate orders, and stops when the product covers the
scalar interval. Its proposed exact result has 17 orders, 128541 total scan
comparisons, 128524 wrong comparisons and LCM
36176197638476548995697030087481175842505. These are checked conclusions,
not a caller-provided factor plan. This numerical certificate remains pending
at the checkpoint described above.

`CurveFamilyReadout59` supports a genuinely indexed family of groups. It
counts incremental scans and CRT updates. On collision-free observations it
recovers the scalar through the manual generalized CRT. Every returned scalar
also passes the public interval and group-value check; uniqueness follows
when the public generator's order covers that interval.

`CurveFamilyAdmission59` and `CurveChallenge59` are the intended joins from
executed counts through point selection to the actual readout. The latter's
failure event is `result != some secret`: wrong values and every no-result
branch are included. It does not assume that the outer admission succeeded
or that a suitable point was supplied.

## Probability premise and remaining boundary

`CurveFamilyProbability59` uses an explicit finite-sample law: each comparison
of a wrong residue with the true derived observation has probability at most
2*2^-256. The two terms allow a KDF collision and a MAC collision. No
independence between residue comparisons is required for the union bound.
The 128524 wrong comparisons give a numerator of 257048 and a bound at most
2^-129, sufficient for the whole-challenge 2^-128 parameter once point and
counter admission are joined. Neither SHA-256 nor a concrete fixed MAC is
declared to have an unconditional random-function distribution.

The complete receipt must expose that law, the observation equation, certified
prime/nonsingular domain, original-input counter work and actual point-source
work. Literal-name axiom queries must cover every new theorem. Remaining
service-model/adapter or work joins must be recorded explicitly; this helper
document cannot accept F14 or advance the ledger by itself.

## Evidence discipline

Fresh Lean checks use 4.35.0-rc3, one owned compiler, stable exact source/import
hashes and measured Windows job limits. Failed sources, diagnostics and memory
attempts are retained in the component development directory. The factor-plan
check exceeded its first 3 GiB OS cap and was retried with 6 GiB; that failure
is retained. The 2 GiB internal compiler limit remains separate from the OS
limit. Only final successful source records and standard-axiom reports qualify
for `docs/benchmarks/curve-family59-math-proofs.json`.

The original monolithic factor-plan certificate terminated after 1414.970
compiler seconds with an internal interpreter memory exception. Its measured
job peak was 3457.328 MiB under the 6144 MiB OS cap. No process was killed:
the attempt had already terminated when the ownership query was attempted.
`CurveTrialBlocks59` instead proves a symbolic continuation law for the
unchanged trial-division program; `CurveTrialCertificates59` prepares 192
closed 512-step certificates joined by that law. No unverified Python result
or native decision axiom replaces kernel checking. This restructuring needs
its own successful source checks before the factor plan can be accepted.
The first segmented check passed all 192 blocks but its three final
compositions exceeded the 8192 recursion-depth allowance. The next owned
attempt was deliberately stopped after 379.064 seconds to replace implicit
`change` conversion with separately oriented initial equalities and opaque
continuation theorems. That interruption is recorded as an interruption,
not as mathematical rejection or successful verification.
