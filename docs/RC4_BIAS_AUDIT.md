# Challenge 56: bias and estimator audit

> **Current status (2026-12-11):** Challenge 56 has a Lean whole-event bound under explicit unproved `H_RC4` and fresh-key premises. Its finite empirical test does not prove the true RC4 population law or bound calibration rejection unconditionally. An unconditional upgrade is optional under the adopted scope; requiring unconditional physical-source guarantees across all 66 would require a wider reaudit. [Live status](CURRENT_STATUS.md#read-this-first-exact-remaining-work) and [machine ledger](LIVE_CLOSURE_LEDGER.json).

**Live closure index (2026-12-11):** [Canonical verdict and 17-unit exit table](CURRENT_STATUS.md#read-this-first-exact-remaining-work) | [machine ledger](LIVE_CLOSURE_LEDGER.json). **63 scoped Lean results accepted; 47, 48 and 66 open; 11 gates remain.** F22/F23/F27 still require substantive paper, curve and native-source work; F24-F26/F28 are inventory, premise, build and final checks. Challenge 56 assumes unproved `H_RC4`; empirical support does not remove it. Dated next/current/deferred statements below are historical checkpoints, and uncommitted drafts are not accepted evidence.

**Precise limitation:** The conditional theorem accounts for calibration rejection, wrong recovery and no result within `3·2^-130 < 2^-128`. The cached sampling study bounds false certification **if its validation passes**; it cannot establish the exact uniform-key `z16/z32` population moments or unconditionally bound calibration rejection. Exhaustive enumeration is finite in principle but no `2^128`-key certificate exists here. No impossibility theorem or comparison with P versus NP follows from this gap.

**Live status index, 2026-12-10:** [Exact closure ledger](CURRENT_STATUS.md) · [machine ledger](LIVE_CLOSURE_LEDGER.json). Challenge 56 is accepted on the stated sampling model under unproved `H_RC4`. Its complete conditional recovery event includes calibration rejection, wrong recovery and no result. The separate empirical false-certification bound concerns validation **passing** and does not prove `H_RC4` or bound validation rejection. An unconditional population theorem is optional under the adopted scope. [Exact event split](RC4_REMEDIATION.md).

Current mathematical scope acceptance, 2026-11-15: the
[four-paper map](RC4_PAPER_SCOPE_WORK.md) and
`benchmarks/paper-scope-p21-p24.json` pass 20 bundles and a fresh
265-name standard-axiom query. The full operational bound is conditional
on explicit H_RC4 and includes calibration rejection and wrong/no release.
Seven new Lean lemmas correct the visually confirmed SAC 2011 Theorem 9
mixture error P22-E1. Cached arithmetic is independently rechecked with
zero new queries. Earlier run-in-progress/open-stage notices below are
historical; actual population hypotheses and R11 release validation remain
explicit and unproved by a passing histogram.


## Current conditional gate (2026-10-17)

The user reopened RC4 before further SEA work. The full requirement remains
`Pr[wrong answer OR no answer within budget] <= 2^-128`; calibration rejection
must not disappear from that event.
The 2026-10-17 decision permits the actual RC4 output-law bound as an
explicit hypothesis, while keeping calibration rejection in the release
gate. A finite sample can support that hypothesis and can give a rigorous
false-qualification probability; it cannot turn the hypothesis into an
unconditional theorem about all uniform 128-bit keys.
`RC4EmpiricalInterior.lean` now bounds false certification of the named
population `Interior` by `2^-130` for a **separate** predeclared IID
`2^39`-key sample whose score weights were fixed beforehand. The published
table passes its integer thresholds but helped choose those weights, so it
cannot serve as that separate sample. The earlier `53.7`-billion-key total
calibration was below the `2^39` evidence budget; the separate `2^39`-key
validation has now completed and is cached. See the exact thresholds in
[RC4_SCORE_MOMENTS.md](RC4_SCORE_MOMENTS.md).

A [direct score-moment route](RC4_SCORE_MOMENTS.md) replaces the historical
table-accuracy premise with 510 targeted first- and second-moment checks.
Python/C# use matching exact signed integer weights and guards. Four Lean
modules establish the selective accepted-event bound:

```text
Pr[all fresh guards pass AND attack is wrong or lacks a margin]
    <= 2^-130 + 2^-129 < 2^-128.
```

The fresh calibration budget is `100*2^27 = 13,421,772,800` keys; both output
positions may share those keys. This selective route does not need the old
`2^45` samples per calibration row or an assumed table/population error bound.
It does **not** bound calibration rejection or conditional failure after
observing acceptance. The saved fixture passes all 510 guards as a post-hoc
diagnostic and cannot be reused as fresh validation.

Two further Lean modules prove a **total** bound under explicit actual-law
interior inequalities. Their looser observed guards use
`100*2^29 = 53,687,091,200` fresh keys. If all 510 true first and second
moments lie inside the stated margins, the chance that calibration rejects
is at most `2^-130`; combined with the attack's `2^-129` wrong-or-no-margin
bound, total failure is below `2^-128`. This counts rejection. The actual
RC4 interior inequalities have **not** been proved. The saved fixture
passes the new observed guards but misses the larger sample budget and is
post-hoc evidence only.

Python and C# now have resumable **fresh** total-profile calibration runners
that collect both known-keystream rows in one key draw per sample and apply
those exact guards on completion. A Lean bridge proves the zero-prefix host
extraction and histogram identity; another proves the complete host-shaped
guard is the rejected-or-accepted event in the Lean total-failure theorem.
The predeclared 53.7-billion-key run is in progress at
`outputs/7.56/total-calibration-53687091200.json`. A read-only snapshot at
15,386,000,000 samples had both rows' 255 empirical first and second moments
inside the `Interior` limits, but did not meet the sample budget. A passing
completed run would support the actual-law hypothesis empirically, not prove
it deductively. The separate Lean total theorem already bounds rejection
plus attack failure under that hypothesis.

For full deductive closure without calibration, the exact remaining contract
is just 510 integer inequalities, one for each position and nonzero shift:
`sum_key F_r,d(RC4_r(key)) <= -2^170`. The Lean implication from those bounds
to the modeled whole-cookie attack's wrong-or-missing-margin probability at
most `2^-129` is proved. The keyspace inequalities themselves remain unproved.
The total-calibration route instead requires 1,020 first- and second-moment
keyspace inequalities. A Lean bridge proves that these exact integer sums
imply the population interior and the total failure theorem. Its exact-law
premise remains open. Thus the conditional total-recovery theorem is proved,
while its actual-law hypothesis and the fresh operational run remain open;
the older conditional routes below are retained for comparison.

The newer squared-distance bridge gives a compact alternative: for each of
z16 and z32, the exact key counts `K(x)` and published counts `Q(x)` would
have to satisfy `sum_x (K(x)-2^83 Q(x))^2 <= 2^214`. Lean proves that these
two inequalities imply all 1,020 interior margins and then the full total
theorem, including calibration rejection. It does **not** prove those two
keyspace inequalities. The `2^45`-sample table is not an exact population
census, and a table hash cannot supply the missing bound. See
[RC4 score moments](RC4_SCORE_MOMENTS.md).

`RC4KeyScheduleSupport.lean` rules out a tempting generic transfer from a
uniform-random-permutation RC4 state: 16-byte KSA keys produce at most
`2^128` permutations, out of `256!`; Lean proves a uniform permutation
falls in the KSA image with probability at most `2^-1500`, while a uniform
key lands there with probability one. Lean proves the same event gap after
every fixed PRGA step. This is a whole-state separation, not
an output-byte bound. A rigorous z16/z32 analysis must address the relevant
marginals rather than assert that the KSA state is globally close to a
uniform permutation.

## Paper evidence and earlier proof routes

The expanded audit also checked Dey–Sarkar's
[*Settling the mystery of Zr = r in RC4*](https://eprint.iacr.org/2017/1072.pdf).
Theorem 2's proof explicitly assumes event independence and a uniform
complementary path. Its formula therefore does not discharge our exact-law
contract; see [the research register](RESEARCH_PAPERS.md) for scope.

The [official challenge](https://cryptopals.com/sets/7/challenges/56) uses a
fresh 128-bit RC4 key per request and asks for the entire cookie using z16
and z32. In the [AlFardan et al. full paper](https://www.isg.rhul.ac.uk/tls/RC4biases.pdf),
Section 3.1 reports several peaks at each position: z16 at `00`, `f0`, and
`10`; z32 at `00`, `e0`, and `20`. Section 4.1's Algorithm 4 scores **all 256
bins** of each candidate's XOR-shifted ciphertext histogram. The current
Python/C# solver's original route selects one empirical mode and calibrates
that mode with separate fresh-key samples. Its conditional Hoeffding theorem is valid
when the target mode has the stated strict gap, but no such gap has been proved
for the actual uniform 128-bit-key RC4 distribution. The paper's plotted
`2^44`-key frequency estimates and its recovery simulations are evidence,
not an exact gap certificate. Section 5.1 reports at least 96% per-byte
recovery at `2^32` sessions for its full-distribution estimator, which is far
short of a `2^-128` whole-cookie failure bound.

Research proof-scope note: [Sarkar et al., *Proving TLS-attack related open
biases of RC4*](https://eprint.iacr.org/2013/502.pdf), Section 4, analyzes
the key-length-dependent `Z₁₆ = 0xf0` and `Z₃₂ = 0xe0` family. Its
Theorem 11 gives an **approximate** probability, and the derivation assumes
random association for part of the event (see the proof of Theorem 10/11).
The paper's useful explanation of these peaks therefore cannot be
substituted for an exact uniform-128-bit-key separation or all-bin
closeness theorem in our `2^-128` proof route. This is a scope limit of
the published approximation, not an assertion that its empirical bias is
false.

The earlier [Sen Gupta–Maitra–Paul–Sarkar SAC 2011 paper](https://souravsengupta.com/publications/2011_sac.pdf)
is another important source to audit. Its Theorem 9 is the key-length-dependent
`Pr(z_l = -l)` result relevant to z16 with a 16-byte key; the displayed
relation is `≈`, and its proof sketch explicitly assumes that the
complementary key event emits `-l` uniformly. Theorem 5 of that paper instead
concerns two internal-state correlations, and its proof sketch treats PRGA
indices as uniform pseudorandom variables, explicitly calling this a crude
approximation. Thus the TLS paper's summary of a greater-than-`2^-16` bias
should be read as cryptanalytic evidence/modeling, not as a rigorous numerical
lower bound for the exact 128-bit-key law. Theorem 9 also addresses the byte at
the *key length*; the z32 extension is treated in the later Sarkar et al.
paper with approximate equations. To close Round 3, an exact inequality for
both positions under the actual KSA/PRGA key distribution, or a clearly
declared statistical assumption on the published table, is still required.

A separate model-scope caveat appears in
[Dey and Sarkar's later transition-matrix analysis](https://eprint.iacr.org/2017/1072.pdf).
Its KSA recurrence treats the current key byte as fresh randomness when
making the swap index uniform. With the challenge's 16-byte key, round 17
reuses the first key byte. The first round's swap index reveals it, so the
fresh-byte conditional argument cannot simply be iterated through 256 KSA
rounds. `RC4KSARepeatedKey.lean` proves the repetition, the revealed first
byte, and zero count for any impossible first/seventeenth unequal byte pair.
This does not refute the measured RC4 bias or establish its exact numerical
size; it identifies another premise that a 128-bit-key population proof
must handle.

The related [FSE 2011 broadcast-RC4 paper](https://souravsengupta.com/publications/2011_fse.pdf)
has a wording trap for this proof obligation. Its Corollary 1 presents
numeric upper and lower bounds for `Pr(z_r = 0)` at positions 3 through
255, which would include z16 and z32. But its derivation substitutes an
approximation from Lemma 1 into the exact expression in Equation 8, and
the authors explicitly say the theoretical curve differs from 16-byte-key
measurements because the ideal-randomness assumptions do not hold in
practice. Those corollary values therefore cannot serve as rigorous
bounds on the exact uniform-128-bit-key RC4 law. Even a rigorous bound on
the zero bin alone would not establish the all-bin mode, XOR-distance,
and upper-bin conditions used by our current fixed-reference theorem.

The paper's maximum-likelihood route offers a useful exact target theorem.
Let `p_r(k)` be the true RC4 keystream-byte probability at position `r`
under a uniform 128-bit key. For a wrong plaintext displacement `d != 0`,
define the Hellinger affinity

```text
A_r(d) = sum over k=0..255 of sqrt(p_r(k) * p_r(k xor d)).
```

For `n` independent ciphertexts, the chance that the wrong plaintext has
at least the true plaintext's likelihood is at most `A_r(d)^n`: apply Markov
to the square root of the wrong/true likelihood ratio. The affinity is at
most one by the arithmetic–geometric mean inequality, and is strictly below one exactly when the
distribution differs from its XOR shift by `d`. A union bound over 255 wrong
bytes and all 30 cookie positions then gives an explicit sample count once
**upper bounds on all 255 affinities at both positions** have been certified.
`RC4ReferenceIdentifiability.lean` now checks a sharp countermodel for any
attempt to obtain that bound from normalization and independent sampling
alone: with a flat byte law, every XOR shift has affinity one, the
ciphertext sample law is identical for every plaintext byte, and for any
fixed-sample decision rule at least one of two distinct plaintext bytes has
success probability at most one half. This is not a claim that RC4 is flat.
It identifies the indispensable Round 3 lemma: a quantitative separation
for the *actual* 128-bit-key RC4 laws at z16 and z32, or a rigorously
accounted external calibration assumption. The authors' data and the
conditional concentration theorem cannot fill that logical gap by
normalization alone.
This uses every bin and does not require `f0` and `e0` to be unique modes.
`RC4Affinity.lean` now proves the finite-sample inequality directly, without
dividing by possibly zero probabilities: it sums the true sequence weights
over every sample on which the shifted likelihood ties or beats the true one,
then bounds that sum by `A_r(d)^n`. It proves that the weights of all
length-`n` sample sequences sum to one under a normalized byte distribution.
It also proves `A_r(d) ≤ 1` for every
normalized nonnegative byte distribution and proves `A_r(d) < 1` if and only
if some byte changes probability under the shift. The remaining 128-bit-key RC4 claim is a bound on
the *actual* values of those affinities, not the probability argument itself.
The same module sums the 30 × 255 rival masses and proves the aggregate is
at most `7650 × a^n` whenever every relevant affinity is at most `a`.
Consequently, the exact condition `7650 × a^n ≤ 2^-128` suffices for the
ideal known-distribution whole-cookie wrong-answer allowance.

The reference-table audit now computes a second, exact-rational **conditional**
route from the observed modes to full-distribution separation. If every one
of the 512 reported bins is within `r = 49,627,675` counts of its true mean,
then for either position and every nonzero XOR displacement `d`, the mode's
true probability exceeds that of its displaced bin by at least the reported
lower margin `g`. Both probabilities are at most `M`, the observed mode
count plus `r`, divided by `2^45`. The two paired terms in
`1 - A(d) = (1/2) sum_k (sqrt(p(k)) - sqrt(p(k xor d)))^2` therefore give
`1 - A(d) >= g^2/(4M)`. The exact lower bounds are about `8.55e-7` for
z16 and `3.43e-7` for z32. In an **ideal selector given the true distribution**,
the conservative dyadic union bound `7650 A^n <= 2^-128` is satisfied at
164,913,023 and 410,623,867 samples, respectively. These are diagnostic
ceilings for that ideal conditional model, not budgets for the current
calibrated Python/C# solver: estimating the full distribution, bounding
calibration error and finite-precision scoring, and proving the true RC4
separation are still open.
Reserving a bit for a hypothetical predeclared independent reference
experiment raises the ideal bottleneck count to 413,536,093, with an
attack allowance of `2^-129`; combined with the reference event's
`2^-130` allowance this is below `2^-128` over the *joint sampling
experiment*. The already published fixed table does not by itself
establish that sampling experiment's premise.
`RC4AffinityGap.lean` kernel-checks both the one-witness inequality
`(p(v)-p(v xor d))² <= 8M(1-A(d))` and the sharper two-paired-bin
inequality with `4M` in place of `8M` when `d` moves `v`.
`RC4ReferenceAffinity.lean` now supplies the missing Lean bridge from
all-bin accuracy to the exact rational z16/z32 bounds above. It checks
the two rational values, proves both apply to the exact uniform-key RC4
byte laws *on the accuracy event*, and proves the 410,623,867 and
413,536,093 counts
satisfies the 30-by-255 ideal likelihood union bound. Its final theorem
gives whole-cookie wrong-answer probability at most `2^-128` for an ideal
selector with true-law scores and product sample marginals. None of these
theorems removes the published table's sampling premise or certifies the
host's finite calibration, numerical likelihood scores, or exhaustion.

A fixed-reference variant may avoid the attack's extra calibration run:
score each candidate against the authors' published 256-bin counts at
z16/z32. Under the same per-bin accuracy event, a direct square-root
likelihood-moment bound remains positive even when the true RC4 law
differs from this fixed reference. The SHA-256-checked audit calculates
the maximum XOR `L1` count distances as 52,922,596,252 (z16) and
44,877,119,684 (z32), yielding conservative exact-rational moment gaps
about `6.25e-7` and `1.40e-7`. A dyadic 129-bit diagnostic count is
1,016,985,400 ciphertexts per alignment. `RC4FixedReference.lean`
proves the generic square-root ratio Lipschitz bound and the resulting
finite-bin moment perturbation inequality. `RC4ReferenceL1.lean` composes
32 small, kernel-checked table certificates into the all-shift `L1`
bounds; `RC4ReferenceL1Real.lean` normalizes them, and
`RC4ReferenceRobustMomentComplete.lean` proves both fixed-reference moment
gaps under the explicit true-RC4/table accuracy premise.
`RC4FixedReferenceTail.lean` proves the independent-product sample tail,
and the complete module specializes it to both positions and checks the
1,016,985,400-sample aggregate `2^-129` wrong-rival budget.
`RC4FixedReferenceJoint.lean` relates the ratio event to the ideal
fixed-reference likelihood winner and proves the 30-byte wrong-answer
bound with product marginals per position, allowing correlations between
positions. This is conditional on the true-RC4/table accuracy premise.
Python and C# now expose an optional fixed-reference full-bin scorer that
loads the same SHA-256-pinned table and omits the calibration run. Its
production ranking uses integer dot products with 96-bit floor-scaled
weights from eight exact rational terms; the centered floating-point
route remains available for comparison. `RC4LogApprox.lean` and
`RC4ReferenceLogError.lean` prove a `2^-83` truncation bound for every
published bin, and `RC4ReferenceFixedWeight.lean` adds at most `2^-96`
floor error. `RC4ReferenceScoreCertified.lean` proves that a checked
margin preserves the ideal log-score winner for the mathematical weight
model. `RC4ReferenceIntegerModel.lean` proves the host formula's
common-denominator identity, floor-division equivalence, and exact
integer histogram-score equivalence to that mathematical model. The
new Lean implication uses a margin above `2 * n * 8193` score units,
exactly the scaled `2 * n * (2^-83 + 2^-96)` error. Both hosts now compute
the exact winner-to-runner-up margin and expose the per-byte margins in
their reference-mode result. This is a deterministic ideal-score check,
not a statistical recovery certificate. Both
hosts report the conditional 1,016,985,400-sample cost and return only
an uncertified candidate. Lean has **not** yet proved the true-RC4/table
premise or the Python/C# loop-to-formula and fresh-key sampling refinements.
The conditional too-small-margin bound follows below.
`RC4FixedReferenceTail.lean` now also bounds a near-winner event with a
shifted likelihood-ratio threshold by `exp(threshold)` times the same
moment power. `RC4ReferenceRobustMomentComplete.lean` checks that the
existing 1,016,985,400 samples absorb the `2 * n * (2^-83 + 2^-96)`
threshold and retain a conditional `2^-129` aggregate *numeric* budget.
`RC4ReferenceNearTail.lean`, `RC4ReferenceNearPointwise.lean`, and
`RC4ReferenceNearAggregate.lean` now lift the shifted tail across all
30 positions and 255 rivals. `RC4ReferenceEventPushforward.lean` and
`RC4ReferenceNearJoint.lean` prove the joint event bound at `2^-129`
using only each position's product marginal; positions may be correlated.
`RC4ReferenceSampleScore.lean` equates histogram log scores with
sample-product log likelihoods. `RC4ReferenceNormalizedWeight.lean`
proves the common `log(256)` offset, and
`RC4ReferenceHostMarginBridge.lean` cancels it between candidates.
`RC4ReferenceNearHostJoint.lean` bounds any true-byte integer margin
failure. `RC4ReferenceHostDecision.lean` proves that a wrong selected
byte or failed runner-up certificate forces such a true-byte failure;
`RC4ReferenceHostDecisionJoint.lean` therefore proves the conditional
whole-cookie event at `2^-129`. The true uniform-key RC4/table accuracy
event remains open. `RC4ReferenceAlignment.lean` models the sixteen
fresh-key alignment runs without a calibration run and proves the
ciphertext histogram's XOR shift. `RC4ReferenceHostSelector.lean` proves
the exact integer first-maximum scan, and
`RC4ReferenceHostRecovery.lean` composes these into a conditional bound
for a wrong byte **or** missing margin certificate in the modeled
16-run attack. `RC4ReferencePowerLoop.lean` additionally proves the
source-shaped exponentiation-by-squaring and eight-term fold equal the
certified integer weight for every natural count, and the 256-bin score fold
equals the modeled integer score. Direct Python/C#
`RC4ReferenceHistogramLoop.lean` also proves that the hosts' 256-bin
increment loop gives the exact ciphertext histogram used by the alignment
model. Each bin is at most the sample count; the sixteen-run query-count
guard keeps the signed counter below `2^63 - 1`. Direct Python/C# runtime refinement, a proved connection
from their secure RNG calls to independent uniform keys, and a genuine
full-cookie execution remain open. Hosts still correctly return only an
uncertified reference-mode candidate.
Both host checks now compare all sixteen fixed-key z16/z32 histogram
alignments with independently computed ciphertext positions.
`RC4ArrayRefinement.lean` proves that the source-shaped byte-table KSA
and PRGA agree at every position with the permutation-state RC4 model.
The source's `& 255` arithmetic is modeled literally and proved equal
to modulo-256 byte addition for arbitrary intermediate sums; the sums
themselves are bounded by 765 in KSA and 510 in PRGA, ruling out signed
32-bit addition overflow in these host loops.
`RC4ArrayUniformLaw.lean` gives the same exact uniform-key output law.
`RC4ArrayAttack.lean` composes this with histogram increments, integer
scores, and first-maximum selection. The resulting modeled attack has
the conditional `2^-129` wrong-or-no-certificate bound. This does not
prove that the fixed published table is close to the true RC4 law, that
host RNG calls are independent uniform keys, or that Python/.NET runtimes
refine the modeled byte-table operations.
Python and C# now also pass two independent 128-bit-key vectors from
[RFC 6229](https://www.rfc-editor.org/info/rfc6229/), including the
noninitial stream blocks at offsets 240 and 256.
`RC4ReferenceSampler.lean` now proves the per-position product marginal
from independent uniform 128-bit key draws within each alignment run,
then lifts the array-shaped 16-run `2^-129` wrong-or-no-certificate
bound to a finite probability measure. Alignment runs may be correlated;
the theorem requires fresh independent keys only within each run. It
still assumes the pinned table is close to the exact uniform-key RC4
law and does not establish the OS generator's ideal-key premise.
`RC4ReferenceCanonicalExperiment.lean` constructs a separate explicit
product probability space for all sixteen runs and proves the uniform,
independent key conditions from that construction. Its final theorem has
the fixed-table closeness condition as its sole mathematical premise.
It is an ideal experiment theorem, not a certification of an OS RNG.
This is a candidate executable route, not a certified recovery budget.
The host benchmark commands are `python scripts/benchmark_rc4_56.py 200000`
and `dotnet run --configuration Release --project CSharp --no-restore --
--benchmark-rc4-56 5000000`. Both include the actual cookie oracle and fresh
secure key generation, using the longest 15-byte alignment prefix. On this
machine (2026-10-11), the measured rates were about 37,357 calls/s in Python
and 1,057,652 calls/s in C#. Applying those rates to the conditional
`16 × 1,016,985,400 = 16,271,766,400` attack queries projects about five
days and 4.27 hours, respectively. These are short-run throughput estimates:
they exclude histogram aggregation, reference scoring, checkpoint I/O, thermal
throttling, and any repeated attempts. They do not establish the fixed-table
premise or a successful full-cookie experiment.
The C# command `dotnet run --configuration Release --project CSharp
--no-restore -- --run-rc4-56 1016985400` now collects that conditional
budget with an atomic JSON checkpoint every million oracle calls. Reissuing
the same command resumes from validated per-alignment z16/z32 histograms;
an optional second numeric argument limits new queries in one invocation.
Completion writes a SHA-256-linked result beside the checkpoint with the
candidate, all 30 exact integer score margins, and a comparison against the
known challenge cookie. It explicitly records that fixed-table accuracy has
not been proved. A 1,000-sample interrupted/resumed smoke run reached all
16 alignments and was then removed; its deliberately undersampled candidate
was wrong, as expected. A complete 1,000,000-sample-per-alignment run
processed 16,000,000 fresh-key requests and scored all 30 positions in
15.70 seconds; its candidate was also wrong and uncertified, and its test
artifacts were removed. That measured full-path throughput projects roughly
4.4 hours at the conditional budget if it remains stable. No full-budget
experiment has completed yet.
The matching Python command is `python -m Python.Set7.reference_run_56
1016985400`. It reads and writes the same Pascal-case JSON checkpoint,
validates row totals and metadata, and independently computes the same
integer winner and margins. Cross-language interruption tests passed in
both directions: C# began a 1,000-sample run that Python completed, and
Python began a 1,001-sample run that C# completed. Both implementations
agreed on the candidate, all 30 margins, and checkpoint SHA-256 after
reading the same completed file. The temporary test artifacts were removed.
`tests/test_rc4_reference_run.py` also exercises a Python checkpoint restart,
all row totals, final artifact shape, and rejection of a corrupted histogram.
`RC4ReferenceHistogramLoop.tally_resume` proves that resuming from an *exact*
saved histogram yields the same counts as uninterrupted collection. The
host validators check row totals and metadata but cannot establish that a
local checkpoint contains the unrecorded historical oracle observations;
the checkpoint file remains a trusted local-data boundary. Its result hash
detects changes relative to the reported final file, not independent
provenance of all generated keys or ciphertexts.
On 2026-10-11 the full conditional-budget C# experiment was started at
below-normal process priority. Its active PID, checkpoint, and log paths are
recorded in `outputs/7.56/full-reference.process.json`; this file is runtime
state, not evidence of completion. Verify the process is still live and the
checkpoint is advancing before interpreting the run as ongoing. The result
must be checked after completion, and a correct empirical candidate would
still not establish the fixed-table accuracy premise.

`RC4ReferenceJointBudget.lean` proves a separate finite-probability
composition theorem: if a *fresh random* reference experiment has
calibration-failure mass at most `ε_ref`, and every good reference table gives
the independent attack a wrong-or-exhausted mass at most `ε_attack`, then the
joint failure mass is at most `ε_ref + ε_attack`. It allows the attack
failure event to include both wrong answers and missing certificates. The
new theorem has only Lean foundational axioms and builds under `-M 2048`.
To instantiate it for RC4, the complete host decision and likelihood-tail
argument must hold uniformly over every good random table; the current
complete attack proof uses the pinned authors' counts. The already published
table cannot simply be inserted as a fresh random variable after observation.
`RC4ReferenceGenericMoment.lean` now supplies the table-uniform analytical
step. For any normalized positive reference distribution `q`, it uses an
observable mode gap `g`, per-bin bounds `m ≤ q ≤ M`, and an XOR-distance cap
`L` to prove, whenever the true law `p` is within `ε` per bin,

```text
scoreMoment(p,q,d) ≤ 1 - [g²/(4M) - εL/(2m)]       for every d ≠ 0.
```

It also proves strict moment loss when the bracket is positive and the
resulting independent-sample wrong-rival tail. All four theorems in the
module pass the
foundational-axiom audit under `-M 2048`. This makes the
likelihood-tail argument reusable for a fresh sampled table, but the total
failure bound still needs a proof that its observable guards pass with high
probability under the exact uniform-key RC4 law. That is precisely the
population-separation obligation; the published data alone do not settle it.
The same module now sums that generic per-rival tail over all `30 × 255`
wrong cookie-byte candidates under one conservative table certificate,
yielding `7650 × (1 - loss)^n`. The theorem is uniform in the reference
table and does not require independence between cookie positions. It does
not yet include the finite integer margin certificate or prove that a
fresh table passes the guards often enough, so it is not a total-failure
theorem for the executable attack.
The numerical host bridge is now table-uniform over a concrete bin interval.
`RC4ReferenceLogError.bounded_eight_term_error` proves the eight-term
centered-log truncation error for any count between `137000000000` and
`143000000000`; `RC4ReferenceFixedWeight.bounded_weight_error` includes
integer floor scaling, and `RC4ReferenceNormalizedWeight` handles the
common `log 256` normalization. `RC4ReferenceHostMarginBridge` then proves
that a small source-shaped integer-score margin implies the corresponding
ideal log-score near event for any table within that interval. The pinned
z16/z32 results now use these generic bounds. All touched public theorems
pass the axiom audit and a full Lean build under `-M 2048`.
The numerical bridge alone did not yet give a table-uniform near-event
probability. Proving that fresh calibration counts stay in this bin interval
and meet the mode/XOR-distance guards with the needed probability still
requires the unresolved true-RC4 distribution bound.
The near-event probability is now table-uniform too:
`RC4ReferenceGenericMoment.lean` bounds the thirty-position near-rival sum,
`RC4ReferenceGenericJoint.lean` pushes that sum through a finite experiment
with correlated cookie positions, and `RC4ReferenceGenericHost.lean` covers
each source-shaped integer margin failure by the appropriate near event.
For any table satisfying the explicit normalization, bin, mode, XOR-distance,
and true-law closeness guards, their combined theorem bounds the event of a
missing true-byte margin by

```text
7650 × exp(2nη) × (1 - [g²/(4M) - εL/(2m)])^n,
η = 2^-83 + 2^-96.
```

`RC4ReferenceGenericRecovery.lean` now transports the source-shaped
first-maximum selector and host certificate to any table satisfying those
guards. Its conditional whole-cookie theorem bounds wrong output **or** no
certificate by `2^-129` when the displayed numerical budget holds. These
modules pass focused axiom and coverage audits under `-M 2048`. The
probability that a fresh table fails the guards still needs an exact-RC4
separation argument. The running fixed published-table experiment cannot
establish that probability.
`RC4ReferenceSampler.uniform_key_guarded_wrong_or_no_certificate_129`
derives the required per-position product sample law from independent,
uniform 128-bit-key draws in the sixteen alignment runs. It allows the two
positions sharing a run to remain correlated. Its table-guard and numerical
budget premises are unchanged; fresh calibration acceptance is still open.
`RC4ArrayAttack.ciphertext_counts_eq_generic` and
`variable_selected_eq_generic` identify the byte-array encryption histogram
and first-maximum selector with that variable-table model. This is a
source-shaped algorithm bridge; it does not verify the .NET runtime or RNG.
The original numerical interval coincided with the published table's exact
minimum and maximum, leaving no room for fresh calibration noise. The widened
interval keeps the same eight-term error bound. `RC4ReferenceFreshGuard.lean`
proves that it contains any fresh table when both the published and fresh
tables are within `49,627,675` counts per bin of the true law. Fresh-table
accuracy has a concentration bound; published-table accuracy is still the
unproved empirical premise. Mode, XOR-distance, closeness, and the final
numerical budget guards also remain to be established for fresh tables.
During the conditional fixed-table experiment, the long-running C# collector
hit a stack overflow after 2,200,970,800 saved queries. The checkpoint was
validated and resumed. The collector now returns from a non-inlined hot loop
at each million-query checkpoint; a two-million-query resume succeeded, and
the full run is active again. No full-cookie empirical result is claimed yet.
The direct two-stage Hoeffding-radius transfer is too loose for the generic
moment proof: with the weakest z32 mode gap and largest z16 XOR-distance
bound, its certified loss is nonpositive. Lean checks this exact rational
calculation in `RC4ReferenceFreshGuard.naive_common_loss_nonpositive`.
The same module proves that mode gaps and XOR distances are stable under a
specified per-bin error. A proposed fresh-table radius of 5,500,000 counts
would leave a positive common loss; Lean verifies that this candidate loss
fits the current `1,016,985,400`-sample attack budget. A variance-aware
concentration proof giving that particular radius was not established.
`RC4BernoulliMGF.lean` now proves a quadratic MGF bound for actual bin
indicators, and `RC4BernoulliCalibration.lean` uses it to prove a
two-position, 512-bin **8,000,000-count** fresh-reference tail of at most
`2^-130`, conditional on a population-bin cap. The bin cap follows in Lean
from the same explicit published-table accuracy premise. The larger radius
still fits the `1,016,985,400`-sample attack budget by the exact arithmetic
theorem in `RC4BernoulliTailBudget.lean`. `RC4ReferenceFreshCertificate.lean`
now transfers the concrete count, mode-gap, and XOR-distance guards and
instantiates the source-shaped whole-cookie wrong-or-no-certificate theorem
at `2^-129`, conditional on the fresh accuracy event and the historical
table's stated accuracy. The `2^-130` fresh-calibration event and `2^-129`
conditional attack allowance fit within `2^-128` when joined over the
independent reference and attack source spaces. `RC4ReferenceFreshSource.lean`
now proves the calibration event's `2^-130` bound for independent uniform
128-bit-key RC4 draws. `RC4ReferenceFreshJoint.lean` composes the two
source spaces and proves the conditional `2^-128` total bound, including
missing certificates. It requires two fresh `2^45`-sample calibration
rows and does not certify the host's published-reference run. The
published-table accuracy premise remains open. This result makes the
fresh calibration probability rigorous without treating the historical
table as an IID draw.
`RC4ReferenceHostMargin.lean` additionally proves that the finite
runner-up score gap exceeds `2n·8193` exactly when the strict
all-rivals certificate in the wrong-or-exhaustion event holds. Both
resumable hosts now report that guard separately from the mere presence
of a candidate and from the still-unproved published-table premise.
They report `no-margin-certificate` when it fails, retaining the candidate
only as a diagnostic artifact.
`RC4AffinityJoint.lean` closes the event bridge for an **ideal
known-distribution selector**. It models an arbitrary finite joint experiment,
requires each byte position's sample sequence to have the product marginal,
and allows positions to be correlated. It proves a wrong maximum-likelihood
output is covered by a rival event, then bounds the actual ideal whole-cookie
wrong-output event by `2^-128` under the affinity and sample-budget premises.
The remaining gap is from that ideal score to the hosts' finite calibration,
floating-point implementation, and capped run; the actual RC4 affinity cap
also remains unproved.

An additional exact two-sample route now scores each candidate by the integer
cross-correlation of its XOR-shifted ciphertext histogram with a separately
sampled calibration histogram. Python and C# perform this with arbitrary-precision
integer arithmetic, so score comparison has no logarithm or floating-point
rounding. `RC4Correlation.lean` proves the correct/displaced XOR score identities,
the first-maximum selector's correctness under strict empirical separation,
and recovery after the plaintext XOR shift,
and the population identity

```text
score(0) - score(d) = (1/2) sum over k of (p(k) - p(k xor d))^2.
```

Thus every non-invariant displacement has a strictly lower *population*
score. The host route remains incomplete as a guaranteed recovery procedure:
its finite histograms can misrank a byte, and the actual quantitative RC4
separation is still unknown. The likelihood route from
the paper remains available and is the basis of the ideal affinity theorem.

A conservative finite-sample target is now explicit. Let `g` be the minimum
of the above population gaps over both positions and all 255 nonzero shifts.
If every ciphertext and calibration bin frequency is within `e = g/8` of its
true probability, each normalized cross-correlation score differs from its
population score by at most `2e`: split the product difference once, then use
the fact that both empirical histograms sum to one. The true-minus-wrong
empirical gap is therefore at least `g - 4e = g/2`.
`RC4CorrelationSampling.lean` kernel-checks these deterministic score and
gap implications, the exact normalization of the integer histogram product,
and the plaintext-shifted winner under the stated bin-accuracy premise.
For 30 ciphertext histograms and two calibration histograms, a two-sided Hoeffding bound and a
union bound over `32 × 256` bins give at most
`2^14 exp(-2n(g/8)^2)` failure when each histogram has `n` independent
fresh-key samples. Thus `n ≥ 32 × 142 ln(2) / g²` suffices for a `2^-128`
whole-cookie wrong-output bound in this conservative model.
`RC4CorrelationJoint.lean` proves the joint event bridge and exact 8,192-bin
union factor: a wrong output implies some bin exceeds the accuracy threshold,
and a common one-bin tail `t` implies whole-cookie wrong-output mass at most
`8192t`, including the `2^-128` consequence when the budget premise holds.
`RC4BinConcentration.lean` now proves the sharp two-sided one-bin tail
`2 exp(-2nε²)` for each independent fresh-byte sample sequence with its
stated byte law. `RC4CorrelationMeasure.lean` connects that exact count tail
to the 8,192-bin measure union and proves a conditional whole-cookie
`2^-128` wrong-output bound. Samples within each histogram must be
independent; z16/z32 and different cookie positions may remain correlated.
The actual quantitative uniform-key RC4 gap and the host key-source law
remain open. Later modules below bound finite-run exhaustion conditionally
on that gap. The probability module compiles
with `-M 2048`; its Mathlib import allocated more than 2 GB of private
memory on the first cold local load, so the physical-memory target remains
a convenience goal rather than a verified peak bound.

`RC4UniformBias.lean` makes the population law concrete: it counts the
128-bit keys producing each byte at positions 15 and 31 and divides by the
proved keyspace size `2^128`. It proves normalization, nonnegativity, and
the exact ciphertext XOR shift, as well as equivalence between a difference
in two key counts and a difference in their probabilities. A verified
count asymmetry therefore gives a positive correlation gap. It now also
proves the explicit generic bound `gap >= 2^-257` for any displacement with
one unequal key-count pair: integer counts differ by at least one, and the
population correlation gap is half the squared distribution distance. This
bound establishes theoretical finite-sample completeness **conditional on
the count asymmetry**, but is far too small to be an operational RC4 budget.
No such
all-shift asymmetry certificate or useful quantitative lower bound has yet
been established for the actual two RC4 positions; enumerating `2^128`
keys is not an executable way to obtain one.

The authors [publish their raw single-byte count table](https://www.isg.rhul.ac.uk/tls/RC4_keystream_dist_2_45.txt)
for `2^45` randomly chosen 128-bit keys. We downloaded the exact file with
SHA-256 `017d5d4f68bb65bdeaf39e8a27b08aaf70d539bab76f2c2051ec5089e98defbd`.
The [authors' accompanying page](https://isg.rhul.ac.uk/tls/) likewise
identifies the file as raw data from `2^45` random 128-bit keys, but says
their source code is not generally available. The file header describes
the data layout, not the key generator, seed, or an independently
replayable collection procedure. Thus the hash proves data integrity
relative to this pinned download; it does not establish that the fixed
table obeys the IID uniform-key model used by the concentration theorem.
`scripts/inspect_rc4_reference.py` verifies its hash, all 65,536 unique
position/value rows, and both selected row totals, then extracts the 512
counts into `data/rc4_reference_z16_z32.tsv`. The observed mode and largest
rival counts are:

| Output byte | Mode | Rival | Count difference |
| --- | --- | --- | ---: |
| z16 | `f0` | `00` | 4,238,462,747 |
| z32 | `e0` | `00` | 2,707,603,553 |

For 512 bins, a two-sided Hoeffding union is at most `2^-130` under
independent uniform-key draws if every count differs from its population
expectation by at most `r = ceil(sqrt(70·2^45)) = 49,627,675`. On that event
the common mode gap is at least
`(2,707,603,553 - 2r)/2^45 = 2,608,348,203/2^45`.
The existing 129-bit *conditional* mode budget then computes
218,348,306,783 samples per run and 3,711,921,215,311 sampling calls over
17 runs, plus one length-probe call in both hosts. The raw-count totals and both observed mode margins are checked by
`RC4ReferenceCounts.lean` without axioms; `RC4ReferenceCalibration.lean`
proves the generic bin-accuracy-to-population-gap step, applies it to both
concrete 256-bin arrays, checks the integer radius guard, and proves a
measure-theoretic 512-bin union bound of `2^-130` for a fresh calibration
experiment with independent draws within each position. It also proves
that a fresh experiment producing *exactly the published 512 counts* while
the claimed population separation is false has probability at most
`2^-130`, instantiated with the exact uniform 128-bit-key RC4 model and
one shared key sequence for z16 and z32. A certificate connecting the
published external counts to an actual predeclared sample run is still
needed. More fundamentally, a confidence statement over a hypothetical fresh
calibration experiment is not a deterministic theorem about the RC4 keyspace
after observing this one external dataset. It cannot alone discharge the
unconditional finite-run exhaustion obligation.

The same Lean module proves that the conditional lower margin transfers
through XOR with every cookie byte at the 30 modeled positions, against
all 255 incorrect ciphertext values. It kernel-checks the actual mode
budget arithmetic: exponent 150 gives 218,348,306,783 samples in each
of 17 runs. The earlier 219,803,961,802 figure inadvertently used
exponent 151. Both hosts also make one length-probe call, for a total
of 3,711,921,215,312 calls under this conditional plan.

`RC4ModeHost.lean` carries that same *conditional* gap through all 30
ciphertext and two calibration slots of the actual 17-run layout. It
proves the finite histogram loops equal the sampled count ranges, derives
the per-slot byte laws from independent uniform 128-bit keys, and proves
that its modeled `Option` output is either the correct full cookie or
belongs to a failure event of probability at most `2^-128`. Both a wrong
cookie and no certificate are included. The Python/C# certificate flow
has not yet been refined to this exact Lean `Option` model, and the true
uniform-key gap is still an explicit premise.

`RC4ModeCertificate.lean` now models the hosts' first-maximum winner,
maximum rival (runner-up), `129 + ceil(log₂(32·256·255)) = 150` exponent,
squared observed-margin guard, and planned-margin guard. For the exact
sample budget and modeled histogram totals, it proves that acceptance is
equivalent to the fixed-margin certificate. Its recovery uses the *observed*
calibration winners, matching the Python/C# XOR route, and retains the
conditional `2^-128` wrong-or-none cookie bound. Source-language loop
semantics and OS entropy remain the stated trust/refinement boundaries.

The [original TLS paper](https://www.isg.rhul.ac.uk/tls/RC4biases.pdf)
identifies the z16/z32 distributions experimentally. The later
[Maitra–Paul–Sen Gupta analysis](https://scispace.com/pdf/attack-on-broadcast-rc4-revisited-1e6meooef6.pdf)
states its short-term zero-bias formula with an approximate equality and
uses independence/randomness assumptions in its derivation. The
[Sarkar et al. follow-up](https://souravsengupta.com/publications/2015_dcc.pdf)
also gives an approximate z16/z32 key-length bias formula; its final step
assumes uniformity of a complementary event. These are valuable research
models, but none of those displayed formulas is an exact quantitative bound
for the uniform 16-byte-key RC4 implementation modeled here. This is a
proof-status caveat, not a claim that the observed biases are false.

`RC4SampleHist.lean` models the host's 16 aligned cookie runs and one shared
z16/z32 calibration run. It proves every integer histogram sums to its
sample count, ciphertext histograms are exact plaintext-XOR shifts of the
keystream histograms, and the prefix length places each cookie byte at the
chosen RC4 output position. `RC4UniformJoint.lean` then instantiates the
joint `2^-128` wrong-output theorem with that 17-run layout and the exact
uniform-key byte law. The newer measure theorem proves the generic one-bin
tail from independent fresh samples. `RC4CountRangeBridge.lean` proves that
the 17-run finite arrays exactly equal the count-range histograms in the
probability theorem. `RC4UniformKeyMeasure.lean` derives the actual byte law
from a uniform 128-bit key draw. `RC4SampledRecovery.lean` combines these:
independent uniform keys within each run imply the whole-cookie `2^-128`
wrong-output bound under a quantitative z16/z32 gap. The companion
`RC4CorrelationBudget.lean` proves a conservative integer budget for a
rational gap `g = a/d`: `n = floor(4544 d²/a²) + 1` samples per run suffice
for this **wrong-output** bound. Python and C# expose the same exact budget
as a planning function; neither treats it as certification of actual RC4.
The OS cryptographic RNG is a trusted library boundary, as permitted for
library code. The actual gap and practical cost remain open; the `17n`
encryptions must be assessed after a usable gap is established. C# now
rejects a run whose query count would overflow its signed 64-bit counter.

Python and C# now also expose a fixed-sample, data-dependent certificate for
the integer correlation winner. Given an exact rational bin-error radius
`e = a/d`, they require `n a² ≥ 71 d²` and a winner-to-runner-up integer
score margin strictly greater than `4 e n²` for **every** recovered byte.
The first inequality makes the 8,192-bin Hoeffding union failure at most
`2^-128`; the second prevents a wrong byte on the all-bins-accurate event,
even though the winner is selected from the same data. Lean proves this
deterministic margin implication, the whole-cookie false-certificate event
bound, and the exact rational threshold bridge without a population gap.
`RC4HostCertificate.lean` now connects this exact integer guard and the
first-maximum histogram winner to the actual 17-run model.
`RC4SampledRecovery.lean` instantiates the whole-cookie false-certificate
bound with independent uniform 128-bit keys and the exact rational guard.
For a *supplied and true* minimum population correlation gap `g = a/d`,
choosing radius `g/16` and
`n = floor(18176 d²/a²) + 1` samples in **each** of the 17 runs makes the
probability of **either** wrong output **or no certificate** at most
`2^-128`. Lean proves the margin forced by `g > 8e`, the common bad-bin event,
the rational budget, and the combined finite-run theorem. Python and C#
calculate the same conditional count. This is a mathematical total-failure
bound with an explicit actual-key gap premise, not yet a proof that the real
RC4 distribution satisfies it. A small empirical run cannot establish that
premise, and the final OS-RNG/source-loop boundary remains to be audited.

Two obligations must remain separate:

1. Establish the actual `p_16` and `p_32` separation for uniform 128-bit
   keys, or state a precise cryptographic/statistical premise that implies
   it. A finite calibration sample alone cannot prove a microscopic exact
   gap with zero risk; its uncertainty must enter the total failure budget.
2. Audit the remaining Python/C# histogram collection, winner scan, and
   certificate loops against the completed 17-run Lean model; quantify the
   real `17n` cost and perform a full-cookie run only if feasible. Python and
   C# also implement Algorithm 4's
   XOR-shifted 256-bin log score as an **exploratory** alternate estimator,
   using one pseudocount per calibration bin to avoid undefined logarithms.
   It remains deliberately uncertified. A controlled fixture makes the mode
   estimator choose the wrong bin while both full-distribution implementations
   choose the right byte. `RC4Likelihood.lean` proves the true and displaced
   score equations, that the finite first-maximum scan selects the true
   plaintext under strict score separation, and that a shift-invariant
   distribution makes two plaintexts indistinguishable at that position.
   The manual `likelihood_byte_exact`/`LikelihoodByteExact` routes also rank
   the same smoothed likelihood using arbitrary-precision integer products
   and handwritten exponentiation by squaring. `RC4LikelihoodExact.lean`
   proves the product's true/displaced XOR identities, finite winner
   correctness under strict separation, and equality between the logarithm
   of that product and the ideal real log score. Both host routes agree on a
   controlled misleading-mode fixture; uniform calibration selects the first
   candidate in both. Exact products grow linearly in bit length with the
   sample count, so this is a reference route for manageable histograms, not
   the full attack-scale implementation. Finite-calibration and floating-point
   ranking guarantees remain open for that *separate* likelihood route.

The current illustrative mode budget of 626,938,866,939 samples per alignment
would require 16 alignment runs plus one shared calibration run for a 30-byte
cookie: **10,657,960,737,963 fresh-key encryptions**. Even a hypothetical
million encryptions per second would take over 123 days, so that conditional
budget cannot be used as a practical experiment plan. It also assumes the
unproved mode gap `7/160000`. The integer all-bin route now has a conditional
total-failure formula, but its sample count cannot be set responsibly until
the actual z16/z32 RC4 gap is established. A visual estimate from the paper's
graph is not an exact gap certificate.

`RC4ReferenceSelectiveCalibration.lean` proves a distribution-free
selective soundness result for a newly sampled pair of `2^45` reference
rows. If an observed bin count is at most 143,000,000,000, the chance
that it is also at least 8,000,000 counts from its true population
expectation is at most `3 exp(-106)`. The proof splits at true expected
count 150,000,000,000: below it uses the variance-aware two-sided tail;
above it the observed cap implies a 7,000,000,000-count lower-tail event.
Across both 256-bin rows the false-acceptance probability is at most
`2^-130`, with no historical-table accuracy assumption. This bounds a
misleading accepted fresh table, not rejection or retry exhaustion. It
does not certify the live host run, which uses the published table.
`RC4ReferenceSelectiveSource.lean` instantiates that result with independent
uniform 128-bit RC4 keys and the actual z16/z32 byte extraction. In
particular, the event that *all* freshly sampled bins pass the upper-count
guard while some bin hides the specified population error is bounded by
`2^-130`. Its axiom audit uses only Lean's standard foundations. This is
still a soundness statement for an accepted fresh sample, not a bound on
acceptance probability or on the fixed historical rows.
`RC4ReferenceSelectiveJoint.lean` defines a fresh-table `ObservedGuard`
using only count range, mode gap, and XOR-distance checks, then joins the
exact uniform-key calibration event to the 30-byte integer host selector
and margin certificate. For two independent fresh `2^45` calibration
rows and the modeled 16 attack runs, the joint event "guard accepted,
but the cookie is wrong or the margin certificate is missing" is at most
`2^-130 + 2^-129 = 3·2^-130`, leaving `2^-130` of the requested
`2^-128` total budget for guard rejection. It has no historical-table
accuracy premise. This bound is
selective: it does not bound guard rejection or finite retry exhaustion.
The executable host still uses the published fixed rows.
Python and C# now implement the same observable histogram guard and expose
`referenceObservedGuardPresent` in the resumable-run result. The pinned
historical rows pass it; flattening the z32 mode makes both implementations
reject. The independent Python artifact audit checks the C# field in a
32-query smoke run. Passing this guard is only a numerical observation;
it does not establish the historical rows' sampling provenance.
`RC4ReferenceObservableGuard.lean` defines a computable Boolean over the
same integer count bounds, winner gap, and XOR-distance sum. Lean proves
it equivalent to the real-valued `ObservedGuard` when applied to the
fresh RC4 sampler's histogram, and proves the accepted-event probability
mass is unchanged by using the Boolean. This bridges the arithmetic
decision rather than trusting a hand-translated real inequality; the
Python/C# source-level comparison and OS key source remain separate
trust boundaries.
The Lean host-shaped Boolean also checks each row total and selects the
first maximum count before applying those inequalities. Lean proves the
selected count is maximal, row totals hold for the fresh sampler, and
the full Boolean accepted event has the same mass as the theorem's
`ObservedGuard` event. Python `max(range(256), key=...)` and C# `MaxBy`
traverse those fixed ranges in ascending order.
`RC4ReferencePopulationInterior.lean` states the exact missing
population condition directly: every true bin lies in
`[137217261181, 142383746746]/2^45`, the true selected-mode gap is
at least `2608348203/2^45`, and every true XOR distance is at most
`78331965852/2^45`. Under those inequalities, an 8-million-count
fresh-sample error still passes the host guard. The variance-aware
512-bin tail then bounds *guard rejection*, including the host-shaped
Boolean, by `2^-130` for independent uniform 128-bit keys. These are
explicit premises about the exact RC4 law, not claims proved from the
published empirical rows. They leave enough budget to combine with the
selective `3·2^-130` accepted-error result into `2^-128` total failure.
`RC4ReferenceTotalInterior.lean` now proves that exact rejected-or-failed
event partition and its `2^-128` bound for the 30-byte model. The sole
mathematical premise still missing from this conditional route is that
the actual uniform-128-bit-key RC4 z16/z32 laws satisfy the stated
interior inequalities. Operational fresh-table sampling and the OS key
source also remain outside this theorem; the live experiment uses the
published fixed table.
Lean also proves that the earlier `49,627,675/2^45` closeness premise
for the historical table implies every exact-law interior inequality.
This checks that the new direct condition uses exactly the published
bin extrema, mode margin, and XOR-distance budget with the stated
slack; it does not prove the historical closeness premise itself.
The resumable C# full-cookie experiment survived a checkpoint replacement
failure: its complete temporary checkpoint was independently validated
and promoted, preserving an extra million samples. The atomic-save path
now retries transient Windows sharing failures before giving up. This is
an operational durability fix, not evidence for the RC4 population premise.
On restart, both runners now validate a leftover `.tmp` checkpoint and
promote it only if every alignment count and histogram bin is
nondecreasing, and its total is strictly newer than the main checkpoint.
They ignore incomplete or nonmonotone temporary data and retain the main
checkpoint; a corrupt main file without a usable temporary still fails
validation. This automates the recovery previously performed by hand after
the Windows sharing failure.
Both Python and C# runners now use the known official cookie length rather
than making an unreported oracle call to discover it. Each checks that the
oracle's query counter equals the number of newly checkpointed samples,
including across a resumed invocation; `sampleQueries` is therefore an
exact count of the run's sampled encryptions.
Earlier builds made an additional discarded length-probe encryption on
startup, so the completed historical run may have made a few more oracle
calls than its exact count of checkpointed samples. The current runners
have removed that probe.
The independent checkpoint audit also de-XORs its collected ciphertext
histograms with the *known test-fixture cookie* and pools the z16/z32 byte
counts. It reports the largest observed rate difference from the pinned
paper rows. This is a post-run diagnostic for the local oracle and data,
never an input to recovery or a certificate of exact-law accuracy.
The result status now reports `reference-guard-failed` if the observable
table check fails; it only reports a candidate with a margin certificate
when both numerical guards pass. This still does not certify the fixed
historical table's accuracy.

The full fixed-reference fixture experiment has now completed. The C#
sampler saved **16,271,766,400** ciphertexts across 16 alignments, each
with 1,016,985,400 fresh-key encryptions. Its checkpoint SHA-256 is
`d6d7642085bbe9652d31d2982949819c7e9b101b435c570f23e857b8c40df735`.
The first process log creation and final retry log completion are about
3 hours 28 minutes apart on this laptop, including the checkpoint failure,
restart, and concurrent proof audit; the observed end-to-end rate was about
1.30 million sampled encryptions per second.
The local review artifacts are the
[checkpoint](../outputs/7.56/reference-1016985400.json),
[C# result](../outputs/7.56/reference-1016985400-result.json), and
[independent audit](../outputs/7.56/reference-1016985400-audit.json).
The independent Python auditor recomputed all 30 integer winners and
margins from the checkpoint and agreed with the C# result: all 30 bytes
match `BE SURE TO DRINK YOUR OVALTINE`, every margin exceeds the host's
16,664,322,764,400-unit threshold, and the pinned reference passes the
observable guard. Its separate *known-fixture* diagnostic pooled
16,271,766,400 z16 and 14,237,795,600 z32 observations; the modes were
`f0` and `e0`, and the largest observed rate differences from the published
rows were about `1.36e-6` and `1.60e-6`. These measurements support the
implementation audit but do **not** prove the exact RC4 population
inequalities or the historical table's IID key provenance. The result's
`fixedTableAccuracyProved` field remains `false`, and Round 3 is open.
The result also sets `unconditionalFailureBoundCertified` to `false` even
though its conditional sample budget and observed margins pass, so the
artifact cannot be mistaken for an unconditional `2^-128` guarantee.

The acceptance rule for closing this challenge counts **all** outcomes:
incorrect recovery, too-small score margin, calibration rejection and
sampling exhaustion. A certificate that bounds only the error after a
calibration pass is insufficient. The compact exact-law target is the pair
of squared-distance inequalities in [RC4_SCORE_MOMENTS.md](RC4_SCORE_MOMENTS.md),
one each for z16 and z32. A verified derivation from RC4's actual
16-byte-key KSA/PRGA, or a complete independently checked keyspace count,
would discharge them. The latter is a mathematical option, not a feasible
claim about enumerating `2^128` keys on this laptop. Larger fresh samples
alone cannot turn an uncertain calibration acceptance rate into a deductive
bound on rejection.
Operational note (2026-10-18): no exhaustive census was launched in this
work. Moving an exhaustive `2^128`-key run to a CPU-rich remote host would
not make it tractable: even a hypothetical `10^15` complete RC4 keys per
second would take about `1.08 × 10^16` years. The verified cached `2^39`-
key sample is suitable for repeatable empirical checks and avoids a costly
CI rerun; it is not an exact population-law certificate. Remote parallel
work would be useful for stronger independent sampling or a newly derived
finite mathematical certificate, not for the entire key-space enumeration.
The known-fixture pooled histograms also pass a **plug-in** check of all
four `RC4ReferencePopulationInterior.Interior` inequalities at both
positions (minimum/maximum bin, published-mode gap, and maximum XOR
distance). The smallest observed slack is only about `7.39e-7` in the
z16 lower-bin condition. For comparison, a distribution-free Hoeffding
union bound over 512 bins at `2^-130` would need a per-bin radius about
`5.46e-5` for the pooled z16 count and `5.84e-5` for z32. Thus these
post-hoc 16/14-billion-sample plug-in checks are useful consistency
evidence, but cannot establish `Interior` at the required confidence by
that bound. They also use the known fixture cookie after recovery, so
they are not a substitute for an adversary-accessible calibration route.

The later [score-moment proof](RC4_SCORE_MOMENTS.md) now verifies every
rounded-score interior margin of the **pinned empirical** z16/z32 rows in
Lean, using exact squared XOR distances for all 255 nonzero shifts per row.
That closes arithmetic uncertainty about the reference table itself. The
modeled total `2^-128` bound still requires the corresponding first and
second moments for the actual uniform-key RC4 law; the empirical proof
does not supply those, so the unconditional certification flag remains
`false`.
