# Challenge 58 mathematical acceptance

The complete mathematical client receives the public group value, observed
derived tags, a jump schedule, finite walk budgets and a table hash. Its
inputs contain no secret exponent, successful residue, collision or quotient.
`KangarooReadout58.client_complete` composes the actual incremental scans,
manual generalized CRT, transformed public target, tame/wild walk, complete
manual BSGS fallback, reconstruction and final public-power/range guards.
The secret appears only in correctness statements.

## Public admissions and reconstruction

`ConfinementPlan58.factorPlan` computes the seven orders by the manual
trial-divisor scan of the public cofactor, with a 32,768-candidate budget.
The computed LCM is the published confinement modulus. The ascending seed
search returns 5 for order two and 2 for the other orders; the theorem checks
the program's result, rather than using those constants as its input.
`computed_seed_base_value` connects each computed seed's manual modular power
to its certified group element. The existing seven exact-order certificates
are freshly compiled and included in the exact-name audit.

The observed scans return `secret mod r` whenever no wrong guess shares the
actual tag. The manual CRT returns `secret mod M` for the computed LCM M.
The client then constructs `public / g^residue`, uses reduced base `g^M`,
searches the inclusive interval `[0, (q-1-residue)/M]`, and reconstructs
`residue + quotient*M`. The theorem derives both final guards. It does not
assume the residue or quotient was supplied correctly.

## Actual walk, complete fallback and endpoints

The fast route executes `FiniteIntervalWalk.walk` and `chase`. Their cached
power, distance, collision-subtraction, range and verification theorems remain
part of the audit. The joined theorem admits every deterministic jump
schedule and every finite walk budget, including zero budgets and schedules
that never collide. A failed or exhausted walk executes shifted BSGS.

Both table layouts refine the manual integer-square-root, doubling-capacity,
first-insert and bounded-probe implementations in `ConfiguredGroupSearch`.
`fallback_count_result` connects the counted representation to that manual
program. `manual_variants_agree` proves equal returned results for arbitrary
table hashes, including adversarial collisions. Duplicated baby points retain
their first representative through the accepted table proofs. No library
square root or unproved average-case hash performance is required by the
manual result route.

`inclusive_endpoints` includes both ends and single-element intervals.
`published_intervals_complete` covers every exponent in the published
20-bit and 40-bit inclusive intervals, rather than only their example logs.
The confinement quotient uses the same complete algorithm and the certified
reduced-base order. Walk success probability is unnecessary for completion.

## Finite work and operation units

The source seed search uses at most **28 tests**. Seven observed scans use
at most **174,198 comparisons**; the manual CRT uses at most **seven updates**,
including ambiguous observations and a rejected CRT update.
The small interval charges at most **360 walk updates** and fewer than
**8,405,000 table-slot probes**. The large interval charges at most
**7,294,440 updates** and fewer than **8,796,109,799,432 probes**. The confinement
interval has the same walk cap and fewer than **5,982,465,024,648 probes**.
These deliberately conservative probe bounds include worst-case linear
probing, duplicates, terminal slots, and the full fallback after a failed walk.
They are not expected-time estimates or claims of measured native runtime.

The accepted finite-search work theorems separately bound baby/giant loop
iterations by twice the BSGS width: 1,025, 1,048,577 and at most 864,759 for
the three intervals. Table-slot probes and group updates have different
units. Euclid, inversion, modular exponentiation, manual square root, capacity
construction and trial-divisor/strip loops retain their terminating manual
algorithms and separate bounds; no count here claims elementary bit-operation
complexity or includes allocation/physical resource failure.

## Whole failure probability

`wholeFailure` is the actual client's result differing from `some secret`.
It includes wrong output, no output, rejected final checks, scan/CRT failure,
walk exhaustion and unsuccessful fallback. On honest observations and the
no-wrong-tag-match domain, `whole_failure_empty` proves this event empty.

For the finite uniform whole-input model, there are exactly **174,191**
wrong-versus-true comparisons. Each complete derived-tag pair has the explicit
collision-mass premise `<= 2*2^-256`. The audited
`SubgroupReadoutProbability57.derived_service_pair_bound` derives that premise
from separate `2^-256` KDF-collision and unequal-key final-MAC-collision
allocations; distinct shared values do not silently imply distinct derived
keys. The comparison events may be dependent.

`whole_failure_covered` contains the full client failure event in that union.
Its mass is at most `348382*2^-256`, hence `<= 2^-128`; both integer-count and
exact rational probability theorems are checked. This is conditional on the
displayed complete-service pair law. It is not a proof of a physical entropy
law or of concrete SHA-256/HMAC collision resistance. There is no additional
random-walk failure, calibration-rejection or hidden successful-fallback
premise on the admitted mathematical domain.

## Evidence and handoff

Seven source/query roots are freshly checked with Lean 4.35.0-rc3, reusing
unchanged, exact-hash accepted mathematical dependencies. The legacy witness
module exceeded 2, 3 and 4 GiB Windows job caps during import/loading; failures
are retained. Its successful measured envelope is 6 GiB. The new factor/seed
module also exhausted Lean's 2 GiB internal interpreter limit; the retained
exact-source failure justifies a 3 GiB internal limit. Final source records
retain each module's actual internal/OS cap and measured peak.

The receipts retain exact theorem names, standard-axiom queries, source/import
hashes, stable-source snapshots and unsuccessful development checks. They
do not accept a final combined release. Native Python/C# interpretation,
manual/reference parity and runtime validation remain in the separate handoff.
No native protocol source or protected challenge-57 draft was read, imported,
modified or executed in this mathematical pass; protected files were checked
only by hash. Challenges 47-48 remain deferred and unaccepted.

```text
python -X utf8 scripts/check_kangaroo_readout58.py verify
python -X utf8 scripts/check_kangaroo58_mathematics.py verify
```
