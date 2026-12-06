# Challenge 61: ordered mathematical work

The pinned Python/C# fixed-source result is closed on its stated domain.
The alternative generated-prime search remains a separate extension. The
dated checkpoints below record how the fixed-source result was assembled.

## Pinned local-search bit work (2026-12-06)

`ConcreteRSA61PinnedLocalWork` composes the actual 19-factor profile with
the existing 128-bit manual modular-power and multiply/remainder prices.
It charges 4,129 powers, 8,121 baby/giant updates, 19 inverses, at most
4,070 giant-step remainders, and conservative linear dictionary scans of
at most 432 stored 128-bit keys per visit. `local_cost_le` gives
**534,000,000,000 specified bit positions** for one pair of pinned local
searches; `two_solve_local_cost_le` gives **1,068,000,000,000** across
both `solve` calls. The four-name exact axiom audit passes Lean
4.35.0-rc3 at `-M 2048` with standard axioms only. This bit-position model
prices dictionary comparisons without asserting that Python/C# use a
linear dictionary implementation. Square-root initialization, factor
guards, CRT, global inverse, final checks, and source administration were
separate at that checkpoint. The factor and manual-root terms are now
checked below.

## Pinned factor guards and manual BSGS roots (2026-12-06)

`ConcreteRSA61PrimeGuardWork` proves that the two source factor lists are
the previously certified prime lists. Across one pair of tables there are
exactly 19 factors, at most 4,013 trial-divisor visits and 119 deterministic
Miller–Rabin base rounds; every factor is below 2^18. Its source-shaped
specified bit price includes the small-prime prefilter, manual modular
powers and potential squarings. The checked upper bounds are
**6,000,000,000** for the two Python factor-table passes and
**9,001,000,000** for C#'s three passes plus its separate composite-table
fixture. The fixture's added allowance is conservative; a full source
call-tree correspondence for that guard remains part of the final join.
Eight exact theorem names pass Lean 4.35.0-rc3 with `-M 2048`, warning-as-error
and standard axioms only.

`ConcreteRSA61SqrtWork` uses the shared Newton proof for the actual manual
root in both hosts. It proves each of the 19 manual roots is the floor square
root and charges their full Newton iterations, including the final test,
by **2,324,916 specified bit positions per manual solve**. Five exact theorem
names pass the same Lean and axiom checks. The ordinary host-library root
used by the first solve is outside this manual-work price. Both root results
agree for the certified positive factor inputs.

These are component bounds, not a complete Challenge 61 work theorem.
SHA-1, CRT, global inverses, C# point construction, final checks, ordinary
host-library calls and source administration were separate at this checkpoint.
The CRT and global-inverse terms are now checked below.

## Pinned CRT and global RSA inverse work (2026-12-06)

`ConcreteRSA61CrtWork` instantiates the existing branch-sensitive counted
generalized CRT for the actual factor tables and fixed cross-prime residues.
There are 9 left-local, 10 right-local and 2 cross-prime updates per solve.
Its 7 exact theorem names pass Lean 4.35.0-rc3 with `-M 2048`, warning-as-error
and standard axioms only. The specified bound is **2,789,299,002 bit
positions per solve**, or **5,578,598,004** across the two solves. This
includes each step's handwritten Euclid gcd/inverse core and every reachable
signed-arithmetic branch; the counted cross result equals the uncounted CRT
result. The source residue correspondence uses the existing pinned local-log
certificates rather than literal Python/C# AST verification.

The Python and C# manual `solve` branches now pass `manual` through the final
cross-prime CRT call as well. The normal branch retains its native gcd path.
The complete Python Challenge 61 predicate returned `True` and the focused
C# `8.61` runner produced the expected forged exponent and modulus after
the change.

`ConcreteRSA61GlobalInverseWork` charges the two original-RSA inverse calls
and the two replacement-key inverse calls at **3,243,322,548 specified bit
positions total**. ECDSA, BSGS and CRT inverse calls are in their own
components. Four exact theorem names pass the same Lean and axiom checks.

Adding the separate checked ceilings gives a *covered-component subtotal*
of **2,486,590,245,468** specified bit positions for Python and
**2,689,591,245,468** for C#. These sums include top-level ECDSA arithmetic,
the seven top-level RSA powers, two pinned BSGS searches, factor guards, one
manual set of 19 Newton roots, three CRT folds per solve and four global RSA
inverses. They are not yet a whole-source bound: SHA-1, C# point construction,
the ordinary library-root/reference paths, final comparisons and source
administration still need a joined source account. The pinned mathematical
output and zero-failure event are already checked separately.

## Fixed SHA-1 message link (2026-12-06)

`ConcreteRSA61SHA1` instantiates the existing `Solution4_28` 80-round SHA-1
and Merkle–Damgård padding model on the exact 38-byte challenge message.
It kernel-checks that padding makes one block, the digest is
`607f4ada86647d33db6560ca8102bffc1d05cbe7`, and the big-endian digest
integer is the `550901829308655243018962463833083997855370562535` used in
the fixed ECDSA/RSA theorems. All three exact theorem names pass Lean
4.35.0-rc3 with `-M 2048`, warning-as-error and standard axioms only.
Python and C# both run the manual SHA-1 implementation on the second solve
and one final manual-hash comparison; their platform hash calls are reference
alternatives. The counted manual-hash work is checked below; the final
whole-host join remains open.

`ConcreteRSA61SHA1Work` instruments the existing schedule, compression and
block fold. It proves the counted schedule and compression return exactly the
uncounted SHA-1 values, the counted digest returns the same digest for any
message, and the fixed one-block output is the certified Challenge 61 hash
integer. The source-shaped model charges 16 four-byte word reads, 64 schedule
extensions, 80 rounds, five feed-forward additions and byte framing. A
32-bit word operation costs `(2·32+1)^2` specified bit positions; the
schedule and round allowances cover five and twenty such operations plus
loop administration. The checked ceiling is **10,000,000 per manual digest**,
or **20,000,000** for the two manual calls in the top-level predicate. Ten
exact names pass Lean 4.35.0-rc3 with `-M 2048`, warning-as-error and standard
axioms only. This is a specified source-operation price, not platform hash
runtime. Adding it to the previous covered-component ceilings gives
**2,486,764,210,322** for Python and **2,689,765,210,322** for C#.

Source review found another substantive term outside those ceilings: each
`duplicate_rsa_key`/`DuplicateRsa` call performs two primitive-root
projection powers for each of the 19 factors before BSGS. That is 38 powers
per solve and must be charged separately. The earlier 4,129-power BSGS
profile counts local projections, stride and candidate checks, not these
prechecks.

`ConcreteRSA61PrimitiveGuardWork` now charges both preliminary screens,
including **76 manual modular powers across the two solves**, both quotient
divisions per factor (conservative for C#), comparisons and loop overhead.
Its generic bound composes with the pinned 9/10-factor tables to give
**4,868,700,000 specified bit positions per solve** and **9,737,400,000**
across both. Five exact theorem names pass Lean 4.35.0-rc3 with
`-M 2048`, warning-as-error and standard axioms only. The four fixed
screen values are restated from `ConcreteFactoredGroups61`'s exact-order
certificates.
The covered-component subtotals are therefore **2,496,501,610,322** for
Python and **2,699,502,610,322** for C# before point construction.

`ConcreteRSA61PointConstructionWork.fixed_zero_branch_point` proves the
source's reduced x-coordinate and integer cubic select `(178, 0)` before
either square-root search. `manual_zero_branch_cost_le` charges its manual
modular reductions, cubic arithmetic and fixed branch administration by
**1,000,000 specified bit positions**. Both exact names pass Lean 4.35.0-rc3
with `-M 2048`, warning-as-error and standard axioms only. C#'s covered
subtotal is now **2,699,503,610,322**; Python's is unchanged. The five
extra C# scalar loops were already included in
`ConcreteChallenge61TopECDSAWork.csharp_ecdsa_core_le` and are not charged
again. These were component ceilings before the fixed-control allowance
and numerical cap join below.

## Fixed-source result and work receipt (2026-12-06)

`ConcreteChallenge61ControlWork` charges fixed guards, comparisons and
administration. The source call inventory has 51 C# scalar calls, ten
external affine additions and ten verifications. At most one point-membership
check occurs at each scalar entry, three at each external addition and two
per verification: **101 checks**, within 128 priced slots. Internal scalar
additions disable validation. Each check is charged for 512-bit intermediate
arithmetic and reduction, even though the curve coordinates are 128-bit.
A further 1,000 512-bit scalar-operation slots cover fixed dispatch,
record/fixture comparisons, additions, products and branch tests outside
the already counted loops. These are conservative source-inspection
allowances, not literal Python/C# AST proofs or measured runtime. Three
exact Lean names pass `-M 2048` with standard axioms only; the control
ceiling is **3,000,000,000** specified bit positions for either host.

`ConcreteChallenge61WorkCapJoin` checks the arithmetic sum of the separately
audited component ceilings: **2,499,501,610,322** bit positions for the
Python manual route and **2,702,503,610,322** for C#. An all-import
component theorem exceeded 4 GiB, so the component exact-name audits and
the small, axiom-free cap join are the verification boundary. The join
does not itself establish source-to-component correspondence; the call
inventory above and the component models do that algorithmically.

`ConcreteChallenge61ResultReceipt.fixed_result_failure_and_caps` combines
the checked fixed ECDSA/RSA result, empty bad event and the two cap totals
in one endpoint. Its exact-name audit passes Lean 4.35.0-rc3 at `-M 2048`
with standard axioms only. Both host `challenge61` routes were run and the
normal/manual values agree. Platform-library reference internals are not
part of the mathematical proof route, per the project policy.

## C# order-two point check (2026-12-06)

At `x = 178`, the Weierstrass cubic is exactly zero over the integers.
Consequently, both C# point constructors reach their zero-root branch before
any Tonelli–Shanks search. The top-level C# predicate now compares
`PointFromXManual(178)` with `PointFromX(178)`; its focused `8.61` run passes.
`ConcreteRSA61OrderTwoPoint` constructs the corresponding point on the
certified curve and proves it is nonzero, self-negative and doubles to
infinity. Its four-name exact axiom audit passes Lean 4.35.0-rc3 with
`-M 2048` and standard axioms only. The tiny host construction charge and
the final whole-source work join remain to be accounted.

## Manual final gcd guards (2026-12-06)

Both hosts now route the expected-period and exponent-coprimality checks
through their handwritten Euclidean gcd when `manual=True`. The normal
branch keeps the efficient native gcd/lcm reference. The complete Python
Challenge 61 predicate and focused C# `8.61` runner pass after this edit.

`ConcreteRSA61FinalGcdWork.manual_period_formula` proves for all natural
inputs that the source's quotient-first period formula equals the lcm;
`manual_exponent_coprime` checks the pinned exponent's gcd is one. The pinned
input-width certificate gives 128-bit factor predecessors and a 256-bit
exponent/period. `generic_two_gcd_cost_le` then bounds the two manual Euclid
loops by **153,964,854 specified bit positions**. All four exact names pass
Lean 4.35.0-rc3 with `-M 2048`, warning-as-error and standard axioms only.
The generic work theorem and fixed width certificate are audited separately:
a redundant proof that expanded both huge literal gcd cost recursions exceeded
the 2 GiB cap. Adding the Euclid allowance to the earlier covered ceilings
gives **2,486,744,210,322** for Python and **2,689,745,210,322** for C#.
These are still covered-component subtotals, not a whole-source bound.

## Original and replacement RSA power work (2026-12-06)

`RSA61Power256Work` extends the source-shaped manual square-and-multiply
price to 256-bit moduli. Every admitted power with a 256-bit exponent and
the stated input widths costs at most **538,000,000 specified bit
positions**; its five-name exact axiom audit passes at `-M 2048`.
`ConcreteRSA61TopPowerWork` checks Alice's fixed private exponent, the
literal input widths and all seven RSA power-call triples across two
`solve` runs and the final check. A generic list theorem composes those
calls to **3,766,000,000 bit positions**; its five-name audit passes at
`-M 2048`. Keeping the literal bounds and recursive cost theorem in
separate declarations avoids a redundant direct expansion that exceeded
4 GiB. `ConcreteRSA61OriginalSignature` separately kernel-checks that
Alice's private exponent signs the fixed message to the pinned signature,
that exponent 3 verifies it, and that the handwritten power route returns
the same signature. Its three-name audit passes at `-M 2048`.

These are complete for the seven large RSA powers in the fixed top-level
predicate. The pinned factor guards, local-search projections and BSGS
steps, CRT, inverses, SHA-1, C# exceptional-point checks and ordinary
source administration remain outside this power subtotal.

## Top-level ECDSA arithmetic work (2026-12-06)

`ConcreteChallenge61TopECDSAWork` composes both `solve` calls with the
fixture's two point scales and the final two successful verifications.
The common Python/C# success path has 46 scalar loops, ten affine
additions and fourteen scalar inversions. `shared_top_cost_le` bounds
its specified arithmetic by **1,400,000,000,000 bit positions**. C# also
has two order-two scalar probes and two rejected verifications; their
guards stop before signature inversion and add five scalar loops.
`csharp_ecdsa_core_le` bounds that larger ECDSA arithmetic shape by
**1,600,000,000,000 bit positions**. The three-name exact axiom audit
passes Lean 4.35.0-rc3 at `-M 2048` with standard axioms only. These
theorems do not price C# point construction, factor-table checks, SHA-1,
RSA or dispatch and container overhead; the complete top-level work
gate remains open.

## Pinned baby-step/giant-step source profile (2026-12-06)

`ConcreteRSA61BsgsBudget` copies the two factor tables actually used by
Python/C# `solve`, proves their products equal `EVE_P - 1` and `EVE_Q - 1`,
and checks all 19 exact `ceil(sqrt factor)` widths. They sum to 4,051 baby
entries. Each host giant loop has at most one more iteration than its baby
loop, so `loop_count_le` bounds the combined baby and giant visits by
**8,121**. Two projection powers and one stride power per factor, at most
one check power per giant visit, and two final per-prime powers give at most
**4,129** modular-power calls in `local_power_calls_le`. Its seven-name
axiom audit passes Lean 4.35.0-rc3 at `-M 2048`
with standard axioms only. This is a source-specific loop budget, not yet
a bit-work bound: modular powers, inverses, dictionary operations, CRT,
factor guards, original RSA, hashing and other source calls need prices.

## Joined fixed-input mathematical result (2026-12-06)

`ConcreteRSA61WholeMath.literal_private_roundtrip` strengthens the pinned
replacement RSA key from a message-only check to every residue below its
prime-product modulus. `literal_manual_inverse` proves that the
handwritten extended-Euclid inverse returns the exact private exponent
recorded by the Python/C# fixtures. The fixed ECDSA and RSA messages
are definitionally the same 160-bit hash.

`ConcreteChallenge61WholeMath.fixed_result` joins the fixed ECDSA
conditions with both replacement-prime certificates, the copied
signature's RSA verification, changed public exponent, exact manual
private inverse and all-residue roundtrip. The result also includes the
literal signing formula, both verification coefficients, exact outputs of
the handwritten nonce, signature and coefficient inverses, and a
612,295,182-unit bound for all six ECDSA inverse calls. Its thirteen-name
axiom audit
passes Lean 4.35.0-rc3 with `-M 2048` and standard axioms only. Thus
the fixed-input algebraic result has no mathematical failure event.

This endpoint does not prove that the full Python/C# source call trees
refine the Lean programs or price every call. The generated two-band RSA
selector is a separate valid route. `RSA61GeneratedPinnedDisjoint` proves
neither of its candidate families can contain either pinned host prime;
the routes cannot be joined by key equality. `RSA61AlternativeWholeResult`
instead proves both outputs satisfy the same complete RSA postcondition:
certified distinct primes, copied-signature readout, changed exponent,
exact manual private inverse and all-residue roundtrip. Its generated
witness also carries the private-inverse work bound. Both exact-name
audits pass Lean 4.35.0-rc3 at `-M 2048` with standard axioms only.
`ConcreteChallenge61WholeMath.fixed_bad_empty` and `fixed_failure_zero`
now prove zero mathematical failure for the pinned fixed inputs, with only
standard Lean axioms at `-M 2048`. The Python/C# `solve` entry points use
`EVE_P` and `EVE_Q`, not the separate generated two-band selector. Their
actual work gate is the complete pinned-source call tree: SHA-1, original
ECDSA and RSA construction, factor-table guards, both local-log searches,
CRT, inverse and final checks. Source correspondence and that all-branch
work bound remain open. The generated-prime route is an additional variant,
not a premise for closing the shipped fixed route. Challenge 61 remains open
in the seven-result ledger (5/7).

## Repeated ECDSA arithmetic-core work (2026-12-06)

`ECDSA61WholeCurveWork.full_cost_le` prices the recorded complete point-call
shape: original public and nonce points, two original validations, changed
key construction and changed-key validation. It includes all **18 manual
scalar loops and four affine additions**, with both point-order scalar
checks in each validation. `ConcreteECDSA61WholeWork.concrete_full_cost_le`
adds all six verified manual inverse calls and proves a uniform
**532,525,712,924 bit-position** bound for the fixed 128-bit curve and
scalar values, independent of the particular base point. The generic
source passes Lean 4.35.0-rc3 at `-M 2048`; concrete specialization needs
`-M 4096` after a retained 2 GiB kernel-memory failure. The exact-name
axiom audit passes at `-M 2048` with standard axioms only.

This is the ECDSA arithmetic core under the recorded call count. It does
not price source dispatch, point-membership and input guards, hashing,
original RSA work or the relation between the generated and pinned RSA
factor pairs. Python/C# source correspondence and whole fixed-source work
remain open; the late-result count is **5/7** after challenge 62's closure.

## Manual ECDSA point route and cost (2026-12-06)

`ECDSA61ManualCurveRoute` composes five canonical-coordinate scalar loops
and one affine addition to construct the changed public point, base point
and public key. Its `verify` program uses two more scalar loops and one
addition. Both call the already proved handwritten affine addition and
inverse, with explicit integer coordinate normalization.

`ConcreteECDSA61ManualRoute` instantiates these programs on the certified
challenge curve. Construction returns the documented changed points; the
composed manual verification returns the original nonzero nonce point
with the same signature x-coordinate. This is a fixed-input mathematical
result, not a host-language AST proof.

`ECDSA61ManualCurveWork` prices that seven-scalar, two-addition operation
shape. `ConcreteECDSA61ManualWork.concrete_route_work_le` gives a
**206,906,476,805-unit** specified bit-position cap. The eight endpoint
axiom audit passes Lean 4.35.0-rc3 with `-M 2048`, warnings as errors,
and only `propext`, `Classical.choice`, `Quot.sound`. The concrete composed
kernel check is slow; it passed at the internal 2 GiB limit.

Signing scalar arithmetic and all six inverse outputs now have exact manual
theorems. `ConcreteECDSA61InverseWork.six_inverse_work_le` prices those
inverse calls at 612,295,182 bit-position units. Repeated verification,
order-validation scalars, guards, full Python/C# source mapping and the
whole-result work join remain outside the seven-scalar/two-addition cap.
`ConcreteECDSA61WholeMath.fixed_ecdsa_math` joins the fixed signature
ranges, nonzero coefficient and verification point, exact orders of the old
and changed points, coefficient inverse equation, manual verification
success and unchanged x-coordinate in one theorem. This deterministic
fixed-input result is not a complete host execution or total work bound.
Challenge 61 remains open; the late-result count is 4/7.

## Selected private inverse and four-phase work (2026-12-06)

`RSA61PrivateInverseWork` proves that the common predecessor period of
the two admitted 128-bit primes fits below `2^256`. For every canonical
public exponent, the existing handwritten extended-Euclid inverse has
a **810,830,637-unit** specified bit-position cap. The selected CRT
output is canonical, and the strengthened selected readout carries that
same exponent into the public signature equation. The new
`GeneratedRSA61PrivateInverse.selected_private_inverse_with_work`
therefore joins the exact public signature readout, distinct public
exponent, all-residue RSA roundtrip and private-inverse work bound for
one selected key witness.

`RSA61ManualPrivateCorrect` then proves the stronger implementation
bridge: the handwritten `SubgroupArithmetic57.inverse` returns a canonical
integer, and its own output fixes every residue after the public power.
`selected_manual_private_inverse_with_work` applies that result to the
actual selected key and attaches the same 810,830,637-unit cost. No
abstract private exponent is substituted for the manual output.

`RSA61SearchLocalCrtPrivateWork.four_phase_work_le` joins the search,
manual local logs, full generalized CRT and private inverse charges at
**8,103,411,901,684,137 units** under the stated selected-pair and
canonical-exponent conditions. Its eleven-name exact axiom audit passes
with only `propext`, `Classical.choice` and `Quot.sound`. The stronger
readout required a `-M 4096` Lean compile; the generic inverse bound
alone passed `-M 2048`. This is a declared operation model, not measured
runtime. Manual curve/scalar work, the complete result/failure join and
Python/C# source adoption remain open. The late-result count is 4/7.


## Full generalized-CRT step and three-phase cost (2026-12-06)

`RSA61CrtSignedBounds` bounds the actual signed residue difference and
its compatible quotient. `RSA61CrtSignedWork` identifies the successful
source update with the priced signed arithmetic expression, proves the
handwritten inverse returns a canonical residue, and charges the
initial reduction of `m / gcd` modulo the reduced modulus. The latter
charge is explicit because pricing the already reduced operand alone
would undercount that source division. `RSA61CrtStepWork` follows every
source branch, including zero modulus, conflict, redundant factor,
failed inverse and successful update. Its counted fold returns exactly
`SubgroupCrt57.run`. Every canonical 128-bit step costs at most
132,823,762 specified bit-position units. The charge includes source
integer differences, quotients, products, signed remainder normalization
and a 100-unit fixed step administration allowance; branches may be
conservatively overcharged.

`RSA61SelectedCrtStepWork` applies this result to nine local factors per
selected prime and the final two-record merge, with canonical cross-prime
exponents. All twenty CRT steps cost at most **2,656,475,240** units.
`RSA61SearchLocalCrtWork` joins that bound to the already checked search
and manual local-log costs: **8,103,411,090,853,500** specified units
through these three phases. The sixteen-name CRT axiom audit and the
three-phase endpoint audit pass Lean 4.35.0-rc3 with `-M 2048`, warnings
as errors and only `propext`, `Classical.choice`, `Quot.sound`.

The charge is a declared elementary bit-position model, not elapsed time
or a literal Python/C# operation trace. The later private-inverse section
extends this three-phase cap. Curve operations, complete input/failure join
and host source adoption remain open. Challenge 61 is not closed.

## Generalized-CRT Euclid core cost (2026-12-06)

`RSA61CrtEuclidCoreWork` reuses the established
`EuclidInverseWork.wrapper_cost_bound` for the actual handwritten
extended-Euclid inverse and `EuclideanWorkBound.cost_binary_bound` for
its gcd loop. A counted companion returns exactly the source
`SubgroupCrt57.run` result, including empty and rejected cases. For a
positive period below `2^128`, each canonical fold update whose positive
input modulus divides that period charges at most 119,423,176 specified
bit-position units for these two Euclidean calls. The fold theorem keeps
its accumulated period within the admitted period. A separate two-record
theorem handles the final cross-prime merge without assuming its lcm fits
in 128 bits. `RSA61SelectedCrtEuclidWork` instantiates the result for nine
local records per selected prime and the final two records: all 20
Euclidean call sites cost at most **2,388,463,520** units. Its record list
is definitionally equal to the existing source CRT input list.

This charge includes gcd and inverse quotient, signed coefficient updates
and inverse normalization. It does **not** include the CRT step's own signed
residue differences, products, divisions, reductions or list overhead.
The checked theorem therefore is a CRT *core* bound, not a complete CRT
bit-work bound. The selected import closure exceeded 4 GiB of process
memory despite `-M 2048`; it passed, but the preferred memory limit needs
further import splitting. Challenge 61 remains open.

## Manual modular-power local-log cost (2026-12-03)

`RSA61UnitPowerVal` proves that the handwritten `powMod` result is the
residue of unit-group exponentiation. `RSA61DirectResidueLog` therefore
returns the same first matching local exponent as the abstract group scan.
`RSA61DirectResidueBitWork` caches the projected base and target once per
factor, prices each trial power and equality check, and bounds one scan by
7,686,264,000,000 specified bit-position units for a positive modulus and
period below `2^128` and a factor below 60,001. `RSA61DirectResidueCollect`
proves that the factor-list records and generalized-CRT input match the
faster table route on the admitted exact-order domain. The selected lists
have nine factors per prime, so `RSA61SelectedResidueWork` bounds both
manual local scans by 138,352,752,000,000 units. Joined with the existing
search-phase theorem, the two stages cost at most 8,103,408,434,378,260
units on every selected pair. The thirteen-name
`AuditRSA61DirectResidueWork` passes Lean 4.35.0-rc3 with `-M 2048`,
warnings as errors and only `propext`, `Classical.choice`, `Quot.sound`.

This is a bound for the declared counted companion, including a fixed
10,000-unit allowance per factor for local administration. It does not
price the generalized CRT, private inverse or curve operations, establish
Python/C# source adoption, or close challenge 61.

## Independent manual projected-log route (2026-12-03)

`RSA61DirectLocalLog` uses a finite first-match power scan for each
small factor. The projected-order proof shows that it returns exactly
the canonical local residue, including factor-divisibility and order
premises. `RSA61DirectCollect` assembles every factor's residue record
and proves those records and the subsequent generalized-CRT input state
are identical to the existing faster baby/giant table route on its
admitted domain. `RSA61DirectSelectedWork` bounds the entire two-prime
direct route by 1,080,000 power-equality checks on every selected pair.
The eight-name `AuditRSA61DirectLocalLog` passes Lean 4.35.0-rc3 with
`-M 2048`, warnings as errors and only standard axioms.

This is an independent manual alternative, not a replacement for the
faster table variant. The earlier check count alone did not include group
exponentiation, comparison or CRT. The manual modular-power theorem above
prices the first two under its stated cost model. CRT, Python/C# source
adoption and the whole challenge result remain open.

## Joined deterministic search-phase cost (2026-12-03)

`RSA61AdmissionAdminBitWork` adds explicit charges for all three families
of lower-factor quotients and the final message reduction. Its
744,000-bit-position envelope also reserves fixed capacity for comparisons,
Boolean guards, pair membership and short list work on a nine-factor base.
`RSA61PairBuildBitWork` builds the same `pairScan` result while charging
all unfiltered pairs, including rejected orderings. `RSA61FullSearchBitWork`
joins these with both factor products, all modular powers, divisor trials,
four sieve passes and bounded list administration. The resulting
`fullSearch` returns exactly `firstP` and `firstQ` and, on all outcomes,
its two scans plus sieve work cost at most 7,965,055,682,378,260
specified bit positions. The 11-name `AuditRSA61FullSearchBitWork` passes
Lean 4.35.0-rc3 with `-M 2048`, warnings as errors and only standard axioms.

The fixed pair and Boolean/list charges are **declared cost conventions**;
the theorem bounds the corresponding counted companion, not elapsed time
or a literal Python/C# operation trace. The local logarithm bit work is
accounted for in the theorem above. The complete challenge still needs
generalized CRT, private inverse and curve work, plus source adoption.
The late whole-result count remains 4/7.

## Candidate-product scan charge (2026-12-03)

`RSA61CandidateProductBitWork` prices all nine multiplications in the
source-shaped factor product for every pair in either scan. Positivity of
all factors and the already-checked candidate width bound keep every
intermediate product under `2^128`; the price is at most 147,465 bit
positions per pair. `RSA61ScanProductBitWork` charges both the candidate
construction product and the Lucas factor-product comparison for every
pair in both full scans, including pairs after an earlier success. Joined
with the previous bit-priced power/trial result, this gives
7,963,564,504,276,260 bit positions. The six-name
`AuditRSA61ScanProductBitWork` passes Lean 4.35.0-rc3 with `-M 2048`,
warnings as errors and only standard axioms.

This remains a partial scan bound. It excludes pair-list construction,
Boolean administration and post-selection work. Challenge 61 remains open.

## Source-equivalent scan bit-price checkpoint (2026-12-03)

`RSA61PowerBitWork.bit_counted_matches_source` proves that the
bit-priced binary power returns the same residue as the source routine.
Its explicit recurrence charges schoolbook multiplication, quadratic
remainder work, each base reduction and loop administration. The base may
have 256 bits (the fixed signature exceeds 128 bits), while the candidate
modulus and exponent have at most 128 bits. `RSA61TrialBitWork` prices every
possible small-prime divisor position, including short-circuited tests.
`RSA61AdmissionBitWork` reproduces the complete admission Boolean and
bounds its modular powers and factor trial divisions by 3,973,535,400
bit positions per candidate. `RSA61FindBitWork` proves that both bit-priced
first-match scans return `firstP` and `firstQ` and that those operations,
plus the four small-prime sieve passes, cost at most
7,962,973,463,966,400 bit positions across all generated pairs. The
12-name `AuditRSA61FindBitWork` passes Lean 4.35.0-rc3 with `-M 2048`,
warnings as errors and only standard axioms.

This is deliberately a **partial bit-work theorem**. It does not charge
pair-list construction, candidate products, Boolean administration,
local-search group arithmetic, CRT, private inverse or curve operations.
It does not establish Python/C# adoption or close challenge 61.

## Selected scan and local-search stage cap (2026-12-03)

`RSA61FindWork` proves that its counted first-match scans return exactly the
source `firstP` and `firstQ` results. Every generated pair, including rejected
ones, has a candidate below `2^128`; its seven power-test families and factor trial positions cost at
most 10,150 counted modular multiplications and divisor positions per pair.
Together with all four trial-division sieves, both scans cost at most
20,341,143,296 of these mixed units. `RSA61LocalSearchCap` additionally
bounds each selected nine-factor projected-log collection by 4,428 abstract
table/search steps and proves the *actual* counted collections plus the
scan/sieve charges fit 20,341,152,152 mixed units. The five-name
`AuditRSA61LocalSearchCap` passes Lean 4.35.0-rc3 with `-M 2048`, warnings
as errors and only standard axioms.

This is a stage bound, not a complete bit-work or whole-challenge result.
Pair-list construction, candidate products, modular primitive bit costs,
group exponentiation inside the local searches, CRT, private inverse, curve
scalar operations, and Python/C# source adoption remain outside this bound.
The seven-result checkpoint remains 4/7.

## Concrete ECDSA selector join (2026-12-03)

`Concrete61ScalarCoefficients.fixed_coefficients` proves the original
signature's two verifier coefficients in the prime-order scalar field.
`Concrete61OriginalCriterion.original_criterion` joins those coefficients
with the actual curve verification point and x-coordinate to establish
the variable-input coordinate criterion for the fixed challenge data.
`Concrete61SelectedECDSA.fixed_four_choice_manual` then instantiates
the already-checked four-choice selector: it returns a choice below four,
uses the checked manual Euclid inverse, changes both curve keys, keeps
both at the certified prime order, and preserves the verifier's exact
coordinate criterion. Separately,
`GeneratedKeySelection61ECDSAResult.concrete_ecdsa_result` collects the
published signing equation, accepted original domain, changed key points,
and duplicate verification coordinate for the existing fixed variant.
All four exact names pass `AuditConcrete61SelectedECDSA` with Lean
4.35.0-rc3, `-M 2048`, warnings as errors, and standard axioms only.

This completes the **fixed-input ECDSA mathematical join** and the
conditional four-choice theorem on its admitted domain. It does not
establish Python/C# source equivalence, complete rejected-input work,
or a whole-challenge result.

## Selected private inverse checkpoint (2026-12-03)

The executable candidate admission now checks that the original public
exponent 3 does not reproduce the target message modulo either selected
prime. Both certified existence witnesses pass the stronger check, and
the entire selected search, order, local-log, factor-cover, CRT and readout
chain was rebuilt sequentially under Lean 4.35.0-rc3. The new
`admitted_excludes_old_exponent` theorem lets the selected readout prove
its computed public exponent differs from 3.

`CRTPrimitiveInverse61.combined_coprime` transports the primitive local
exponent coprimality through the actual CRT congruences to the common
LCM period. The exact signature theorem carries this coprimality for
the **same** selected public exponent. Applying the existing
`TwoPrimePowerRoundtrip.canonical_inverse_iff`,
`GeneratedRSA61PrivateInverse.selected_private_inverse` proves that a
canonical private exponent exists and round-trips every residue of the
selected product modulus, including nonunits. The five-name
`AuditGeneratedRSA61PrivateInverse` reports only standard axioms.
The composed readout retains the documented `-M 3072` exception; its
other rebuilt modules passed at `-M 2048`.

This closes selected RSA key arithmetic. Challenge 61 still needs a
complete bit-work account and Python/C# source adoption. The fixed-input
ECDSA mathematical join is checked below. The whole-result count remains unchanged.

## Selected signature readout checkpoint (2026-12-03)

`RSAUnitPowerReadout61.local_power_readout` lifts each local exponent
congruence to the modular power of the actual signature. The selected
prime-separation theorem proves the two generated candidates are distinct.
`GeneratedRSA61SelectedReadout.selected_signature_mod_product` then uses
the two prime readouts and coprimality to prove the public modular power
matches the message modulo their product.
`GeneratedRSA61ExactReadout.selected_message_inside` bounds the fixed
message below every generated 128-bit prime product, so
`selected_signature_exact` proves the exact public signature equation.
The four-name axiom audit reports only standard axioms.

The composed product-readout module exceeded Lean's `-M 2048` kernel cap
and passed at `-M 3072`; the prime-separation and unit-readout components
and the exact-readout consumer pass at `-M 2048`. This is a documented
memory exception, not a change to the mathematical statement. Challenge 61 remains open on full generator/search work, the ECDSA
target join, and adopting the selected route in Python and C#.

## Selected cross-prime CRT checkpoint (2026-12-03)

`OddCrtCompatibility61` combines the checked odd local exponents with
the exactly-two predecessor gcd. `TwoRecordCrt61.run_succeeds` proves that
the source generalized-CRT constructor returns a canonical residue for
any two compatible records. `GeneratedRSA61CrtReady` then ties those
records to the **actual counted local solver outputs** for the selected
prime pair. `GeneratedRSA61CrossCrt.selected_cross_crt_returns` proves
that the manual source CRT returns a common exponent with both required
congruences; both local solver work bounds remain in its conclusion.
The four-name audit `AuditGeneratedRSA61CrossCrt` passes with Lean
4.35.0-rc3, `-M 2048`, warnings as errors, and only the standard axioms.

This completes the selected local-log and cross-prime CRT mathematical
join. Challenge 61 remains open on the resulting public-key/signature
readout, complete bit-work accounting, ECDSA join and source adoption.
The whole-result count remains unchanged.

## Selected-factor reconstruction checkpoint (2026-12-03)

`SquarefreeFactorCover61` proves that a duplicate-free list of prime
factors has LCM equal to its product. `GeneratedRSA61FactorCover` proves
that every pair returned by either generated first-match scan yields such
a list, with LCM equal to its candidate predecessor. These proofs do not
assume that first-match returns the numerical existence witnesses.
`GeneratedRSA61UnitPower` lifts the earlier unique local logarithm into
the unit group, with exact base order. Applying the existing counted
projected-search and generalized-CRT theorem,
`GeneratedRSA61SelectedReconstruction.selectedP_reconstructs` and
`selectedQ_reconstructs` prove that the local solver returns the canonical
exponent for both selected primes and meets its factor-list work bound.
The six-name audit `AuditGeneratedRSA61SelectedReconstruction` compiles
with Lean 4.35.0-rc3, `-M 2048`, warnings as errors, and only the standard
`propext`, `Classical.choice`, and `Quot.sound` axioms.

The follow-up `PrimitiveExponentCompatibility61.exponent_coprime` is a
general finite-group result: full order of both base and target forces
the local exponent to be coprime to the period. Its odd-exponent corollary
is instantiated for every admitted generated prime by
`GeneratedRSA61OddLogs.admitted_unit_power_odd`. Its three-name audit also
passes under the pinned Lean toolchain and `-M 2048`, with standard axioms
only. `GeneratedRSA61SelectedGcd.selected_predecessor_gcd_two` now proves the
two actual first-match predecessors have gcd exactly 2, using the
disjoint bands, prime-factor admission and a general coprime-product
lemma. Its three-name standard-axiom audit passes with the pinned Lean
version and `-M 2048`. The remaining cross-prime CRT gate must compose
this gcd result with the now-proved odd local exponents and the counted
local reconstruction outputs.

This is the CRT **within each prime's factor list**. The cross-prime CRT
of the two local exponents, selected-pair signature/public-key equation,
complete bit-work accounting, and ECDSA result join remain open. The
whole challenge 61 result count does not advance.

## Smooth-predecessor search checkpoint (2026-12-03)

A deterministic mathematical candidate search now has a concrete, practical
witness route. Generate small primes in the disjoint bands 57500..58500 and
59000..60000. Take the first six in each band as a base and scan
ordered pairs of the remaining band primes.
`GeneratedRSA61Search` implements this constant-free finite search in
Lean; the large values are proof witnesses, not generator inputs. The
exploratory scan that omitted the six base factors found usable witnesses
after 1,179 and 329 tested pairs. These exact first-match positions are not
Lean claims for the implemented pair order.

`PrattGenerated61P.prime` and `PrattGenerated61Q.prime` give independent
Lucas certificates for two reached 128-bit primes using fully factored
predecessors and small witnesses 5 and 2. `GeneratedRSA61Inputs` checks
both widths, their distinctness, and predecessor gcd exactly 2.
`GeneratedRSA61Key.fixed_key_sound` proves that a new public exponent
satisfies the existing signature equation and that its private inverse
roundtrips **every** residue, including zero divisors. The arithmetic
witnesses were first checked with the manual Python number-theory route.
All four source modules compile with Lean 4.35.0-rc3, `-M 2048` and
`-DwarningAsError=true`; `AuditGeneratedRSA61Key` reports only
`propext`, `Classical.choice` and `Quot.sound`.

`GeneratedRSA61SearchAdmission.both_searches_total` now proves that
both executable first-match scans return an accepted pair. The predicate
checks 128-bit width, fresh distinct small factors, a full Lucas primality
certificate, and both full-period and lower-factor primitive-residue tests.
`admitted_prime` proves that every accepted candidate is prime.
`GeneratedRSA61Search.both_scan_length_le` bounds all outcomes by
2,004,002 candidate admission tests across the two scans. The exact pool
sizes 95 and 94 were independently computed, but their monolithic Lean
count hit the 2 GiB memory limit; the unverified draft was removed.
The selector and its nine-name standard-axiom audit compile with Lean
4.35.0-rc3 at `-M 2048`.

`LucasPrimitiveOrder61.valid_lucas_exact_order` proves that any accepted
Lucas table has exact multiplicative order `n-1`.
`GeneratedRSA61SelectedOrders.admitted_orders` applies that theorem to
both the existing signature and message for **every** accepted candidate,
not just the fixed witnesses. Both exact-name audits use only standard Lean
axioms at `-M 2048`.

`LucasPowerUnique61.canonical_power_unique` proves that powers of any
exact-order generator enumerate each nonzero residue exactly once.
`GeneratedRSA61LocalLog.both_selected_logs_exist` uses that bijection
to obtain a unique canonical logarithm of the message for each actual
first-match candidate. It assumes no literal prime choice. Both source
checks and their four-name axiom audit pass with Lean 4.35.0-rc3 at
`-M 2048`, using only standard axioms.

The next quantified obligations are to connect those local exponents to
the already checked manual projected search, prove their compatibility
and computed generalized CRT result for every selected pair, account for
full source bit work (including sieve and modular arithmetic), and join
the ECDSA branch.
The fixed key arithmetic certificate does not claim that the first-match
selector returns that same key; soundness must hold for every admitted
output. Python/C# have not adopted this search yet. Challenge 61 and the
seven-result count remain open at 4/7.


This work inspects mathematical sources only. Existing P32 verification
identities, exact-order certificates, RSA prime/local-log certificates and
all-residue private-key proofs remain reusable. A checked successful literal
is not a general parameter-search completion theorem.

## Supplied-certificate checkpoint (historical, 2026-12-03)

`PracticalLucasAdmission61.valid_lucas_prime` checks a complete supplied
factor table for `p - 1`, including the full Lucas power equation and every
lower-factor exclusion, and proves primality. `CertifiedRsaInput61.check` is
an executable Boolean admission test for two supplied 128-bit factors,
signature/message, public/private exponents and factor tables.
`checked_key_sound` proves both factors prime, their distinctness and
coprimality, the signature equation and the private roundtrip for every
canonical residue. Lean 4.35.0-rc3 accepts both modules with
`-M 2048 -DwarningAsError=true`; the exact-name audit of `checked_key_sound`
reports only `propext`, `Classical.choice` and `Quot.sound`.

This is a sound checker for **supplied** candidates. It gives no practical
candidate generator, accepted-candidate density or whole-input exhaustion
bound. The finite exhaustive selector already has an astronomical bound.
F16-T3 and challenge 61 therefore remain open; the next whole-result
investigation is challenge 60.

## Execution order

1. **Generator-selection geometry.** `KeySelectionGeometry61.lean` has a
   zero-diagnostic source check for the scalar-action injection, unique
   zero-denominator exclusion, generator injection, fractional public-point
   injection, verification identity and nonidentity result. It also proves
   the zero-message-coefficient degeneracy and the effect of negating the
   verification point. This is source evidence; final endpoint/axiom and
   challenge acceptance remain pending.
2. **Deterministic finite choice.** Prove that four distinct nonzero choices
   suffice when the message coefficient is nonzero. At most one denominator,
   one unchanged generator and one unchanged public point are excluded. Join
   this count to the actual four-entry first-match program over the prime
   scalar field; do not provide a successful choice as an input.
3. **Zero coefficient and full ECDSA entry.** Retaining the original
   verification point forces the old public point when its message
   coefficient is zero. Use the negated verification point, whose x-coordinate
   is unchanged, and discharge the odd-prime/nonidentity conditions. Compose
   manual inverse/scalar arithmetic, exact order and actual acceptance checks.
   Bound all rejected candidates and the complete wrong-or-absent event.
4. **RSA entry and selection domain.** Compose manual local logarithms,
   complete factorizations, generalized CRT, exponent invertibility, primality
   admission and the all-residue private roundtrip. Audit the claimed generated
   parameter domain separately from the literal certified primes. Record any
   unavoidable selection hypothesis or impossibility rather than treating
   one successful certificate as a general search guarantee.
5. **F16 audit.** Query the exact final signatures and allowed axiom closures;
   accept both variants only with their displayed domains, finite work and
   complete failure allocations. Keep the published combined baseline and
   native execution/release gates separate.

The geometry and first-match choice sources now have exact-name, standard-axiom
checks. `KeySelectionZeroChoice61` proves a separate two-choice argument for
the zero message coefficient. `KeySelectionCases61.choose_complete_both_cases`
joins both coefficient cases to the actual four-entry selector and the exact
group equation. The explicit premises include prime-field size, nonzero
verification point and coefficient, the original point equation, and a public
point distinct from its negative. The checked abstract group model still needs
the concrete point/coordinate entry and manual modular-arithmetic refinement.
The exact [case proof receipt](benchmarks/key-selection61-case-math-proofs.json)
records all fifteen audited declarations and their measured build limits.
The [concrete coordinate receipt](benchmarks/key-selection61-concrete-coordinate-proofs.json)
checks the residue-to-curve map for the certified prime-order base point. The
map is additive, respects scalar action, and is injective. Its actual affine
x-coordinate is unchanged by negation. Under explicit nonzero verification
point, public scalar, signature coefficients and field-size conditions, the
four-entry selector yields distinct new curve points with the same verification
x-coordinate. The host/manual implementation and complete input/failure law
remain open. The concrete import closure peaked near 4 GiB despite the Lean
process setting of 2 GiB; this exceeds the preferred convenience target.
Neither mathematical checkpoint accepts the full ECDSA or RSA variant.

The checked [concrete exact-period receipt](benchmarks/concrete-key-selection-period61-proofs.json) strengthens the four-choice coordinate bridge. Any nonzero scalar produces a point of the certified full prime order; the chosen base and public point have that exact order and differ from their originals on the actual curve, and the actual x-coordinate is preserved in both coefficient cases. The theorem assumes nonzero signature coordinates, public scalar and original verification point. It does not establish manual host arithmetic or a full input/failure law.

The checked [coordinate-criterion receipt](benchmarks/concrete-key-selection-criterion61-proofs.json) gives the variable-input acceptance transfer: nonzero `r` and `s`, an actual affine x-coordinate with residue `r`, and a nonzero original public scalar suffice for the four-choice selector to preserve that same criterion while changing both exact-order curve points. A defined affine coordinate proves the original verification point is nonzero, so that is no longer an independent premise. The theorem remains a mathematical statement; manual arithmetic and a whole-input failure law are pending.

The checked [manual Euclid bridge](benchmarks/key-selection-euclid61-proofs.json) replaces the abstract coefficient inverse with `SubgroupArithmetic57.inverseLoop` through `AffineManualInverse.inverse`. For every valid coefficient it returns the same selected base and public point; coefficient zero returns no base. The four-choice theorem composes this route with the exact group equation in both message-coefficient branches. The remaining manual scalar/curve operations and host-code equivalence are separate obligations.

The checked [concrete Euclid/coordinate join](benchmarks/concrete-key-selection-euclid-join61-proofs.json) composes the variable coordinate criterion, actual four-choice selector, manual coefficient inverse, exact verification group equation, and full-order distinct curve points in one Lean statement. Its premises are an accepted original coordinate criterion and a nonzero public scalar. The result does not yet identify the Python/C# scalar and curve operations with the Lean definitions or establish the whole-input failure law.

The prime-order field condition is `q > 4`. Step 3 has a separate obligation
for the zero message coefficient. Its behavior is algebraic and applies
regardless of the parameter sampling law.

## RSA arithmetic criterion

For distinct primes `p` and `q` and positive exponents `e` and `d`, the
roundtrip of manual modular exponentiation fixes every residue below `p*q`
exactly when `e*d ≡ 1 mod lcm(p−1, q−1)`. The converse reduces to the two
prime fields and checks every unit through its canonical representative.
Sufficiency handles zero separately in each field and therefore covers
zero divisors of the product. The general power-map theorem accounts
for exponent zero as well. When the factors coincide, the residue `p` is
a counterexample to every power exponent greater than one modulo `p²`.

The common period also gives an exact existence criterion. A public
exponent coprime to that period has one private exponent in the least-residue
range that works for every residue. A public exponent that fails this
coprimality test has no such private exponent.

The arithmetic theorem is independent of parameter discovery and signature
inputs. Challenge 61's generated-parameter completion and failure bound
remain open.

`FiniteCandidateSelection61` proves the exact mathematical exhaustion count
for independent uniform draws from any finite candidate pool: if `v` of `N`
candidates are admitted, `t` draws have `(N-v)^t` failing source streams out
of `N^t`. An explicit arithmetic inequality certifies a `2^-128` exhaustion
allocation, while an admission-free nonempty pool fails with certainty. The
checked [finite-selection receipt](benchmarks/finite-candidate-selection61-proofs.json)
does not establish an admitted-count or density bound for the concrete
generated parameters, and it does not join the remaining result events.

`FiniteOneWitnessBudget61` proves a witness-only alternative: for a finite
pool of size `N` with at least one admitted candidate, `128 * N` independent
uniform draws have exhaustion probability at most `2^-128`. The proof derives
the block inequality `2 * (N - 1)^N ≤ N^N` from the first two binomial terms.
It does not establish that the concrete generated-parameter pool contains an
admitted candidate; F16-T3 remains open on that premise and on the full join.

`ConcreteFiniteSelection61` now defines the full ordered pair domain of
unsigned 128-bit values and proves that the existing certified pair satisfies
an admission predicate with prime, coprime, inverse and verification clauses.
`ConcreteFiniteBudget61` proves that every admitted pair supports the private
roundtrip for all residues and composes the witness with the uniform-source
theorem. The resulting `128 * 2^256` draw budget meets `2^-128` mathematically
but is not a practical generator. The current Python/C# variants use fixed
certified factors; a constant-free practical route and arbitrary-input
admission remain open. The [finite-domain receipt](benchmarks/concrete-finite-selection61-proofs.json)
records the exact Lean checks and premises.

The statements and proofs are in `lean/TwoPrimePowerRoundtrip.lean`.
The seven endpoint names, the Lean version and the measured memory are recorded
in [the arithmetic receipt](benchmarks/key-selection61-rsa-roundtrip.json).
