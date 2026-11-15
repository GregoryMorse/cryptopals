# RC4 direct score moments: proof and remaining gate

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


**Host-release update, 2026-10-24.** The complete operational calibration
and attack histograms are now committed in
[the qualified-recovery cache](../data/rc4_qualified_56/README.md), alongside
the separate empirical cache. Current Python/C# checkpoint runners replay
the completed recovery and a missing-margin control with zero new queries.
The manual score/first-winner/runner-up folds, fixed table guard and complete
thirty-byte release are connected to the conditional total theorem in
[the host proof map](RC4_HOST_REFINEMENT.md). Its accepted mathematical gate
is closed: the three new models and 21 direct axiom endpoints pass at
2 GiB; the clean baseline passes 222 modules and 102 exact endpoints.
All current Lean bodies match that baseline modulo imports. The revised
parallel build configuration has separate, still-open release validation.

Status: conditional release route, 2026-10-17. The direct-moment route removes
the historical table-accuracy premise from a selective theorem and proves a
**total** theorem under explicit actual-RC4 population inequalities. We call
the theorem's explicit `RC4ScoreMomentTotal.H_RC4` alias for `Interior` at the exact
uniform-key population and fixed weights `H_RC4`; it is an empirically
supported hypothesis. The
result is a rigorous conditional `2^-128` bound, including calibration
rejection and attack exhaustion; it is not an unconditional property of RC4.
The fresh predeclared calibration completed with all observed guards
passing. Its linked 16,271,766,400-query attack recovered the expected
30-byte cookie with every margin certificate, and the independent receipt
audit passed. The separate predeclared `2^39`-key hypothesis test completed
and its verified receipt is cached in
[`data/rc4_empirical_2p39`](../data/rc4_empirical_2p39/README.md).
The pinned table and saved fixture are supporting evidence,
not a proof that the hypothesis holds for uniform 16-byte keys.
The release gate counts a rejected calibration as failure; the selective
accepted-event theorem below cannot close Challenge 56 on its own.
The broader paper audit is in
[RC4_BIAS_AUDIT.md](RC4_BIAS_AUDIT.md).

## Independent empirical test of the population hypothesis

`RC4EmpiricalInterior.lean` adds a prospective test of the exact
`H_RC4` premise. It fixes the score weights from the
published table, then requires **fresh, IID uniform 128-bit keys independent
of that table**. For at least `2^39 = 549,755,813,888` keys, both z16/z32
histograms must pass all 255 first- and second-moment guards:

| Position | Observed first moment | Observed second moment |
| --- | --- | --- |
| z16 | `<= -3·2^-22 - 2^-23` | `<= 7·2^-21 - 2^-27` |
| z32 | `<= -2^-21 - 3·2^-26` | `<= 7·2^-22 - 2^-27` |

Lean proves the exact integer-histogram equivalence and, for every possible
uniform-key RC4 output law, the frequentist error bound
`Pr[fresh independent evidence passes AND H_RC4 is false] <= 2^-130`.
`uniform_key_integer_guard_false_interior_130` states this bound directly for
the integer guard evaluated by both host implementations. Its focused
Lean 4.35.0-rc3 audit lists only `propext`, `Classical.choice`, and
`Quot.sound`.
`RC4EmpiricalGate.uniform_key_empirical_pass_and_failure_128` combines that
bound with the sharpened `3·2^-130` recovery theorem and proves, without an
RC4-law premise, that the **joint event** of an independent validation pass
and a subsequent calibration/attack failure is at most `2^-128`. A rejected
validation run remains a rejection; this joint-event theorem does not make
total recovery unconditional. Python's `load_empirical_interior_evidence`
independently recomputes all guards and hashes from the completed C# or
Python histogram and the finisher writes `empirical-interior-audit.json`.
It also proves that the published `2^45`-sample table satisfies the *numeric*
thresholds, using its squared-distance certificates. That table supplied the
score weights, so **it cannot certify itself statistically**. Python's
`check_empirical_interior_row` and C#'s `CheckEmpiricalInteriorRow` implement
the same integer guards; `scripts/check_rc4_moment_routes.py` checks every
shift across both languages and records the paper-table result as diagnostic.
The completed `53,687,091,200`-key total calibration is a distinct run with a
different guard and a smaller budget; it is not a completed `2^39`-key
independent interior certificate. No posterior probability for `H_RC4`
follows from a passing test without a prior. The modeled `2^-128` recovery
theorem continues to take `H_RC4` as an explicit hypothesis, with
rejection and missing margins counted.

The validation rule was fixed after the current total calibration had already
collected partial data. Those earlier draws must **not** be reused for this
`2^-130` evidence claim. A separate `2^39`-key checkpoint was initialized
with one fresh key under protocol `2026-10-17-fixed-2p39-v1`. It completed
independently of the earlier calibration and attack. The first
collector process used an older executable that omitted the protocol field
from checkpoint JSON, although the guard, budget, and protocol had been fixed
before this run began. We stopped it at 8,803,000,001 samples, archived the
original checkpoint, added only the missing field, and resumed with a current
C# build. The [repair receipt](../outputs/7.56/empirical-interior-protocol-repair.json)
records both checkpoint hashes and the old assembly hash; the histograms and
sample count were unchanged. Both collectors now reject a large existing
checkpoint without the marker, and the finisher draws one key before a long
run to verify the chosen executable preserves it. The OS entropy and
independence premises remain explicit. If interrupted, resume the checkpoint
with either runner:

```text
dotnet run --project CSharp -- --calibrate-rc4-56 549755813888 --workers 4
python -m Python.Set7.moment_calibration_56 549755813888
```

The 53.7-billion-key collector was restarted from its checkpoint on
2026-10-17 after fixing its receipt format. Its result lists only the
uniform-key and calibration/attack independence assumptions. The separate
fixed-protocol run is the only one allowed to list independence from the
reference table. Both Python and C# qualification loaders check this split
against the checkpoint marker, and their paired receipt test rejects a
mislabelled empirical claim.
The historical `finish_rc4_qualified.py --wait --empirical-after` process
performed the linked attack audit before the independent sample began.
The completed sample was moved from its remote checkpoint into the verified
receipt cache. Ordinary checks replay that cache rather than resampling.

Use one language for the collection; both use the same new checkpoint name.
The collector's completed result includes `empiricalInteriorObservedGuardPassed`,
`empiricalInteriorSampleBudgetMet`, and the prospective `2^-130` bound only
when both conditions hold and the new run carries the fixed-protocol marker.
That marker prevents accidental reuse of the completed earlier calibration as
a formal validation sample; it cannot itself attest to OS entropy or
independence from the source data.

## Why repeating the attack is not enough

Concentration bounds amplify a positive population separation. They cannot
establish that separation. The relevant published RC4 formulas use
approximations or additional randomness assumptions; the measured count
table is not an exact census of all `2^128` keys. A successful fixture run
also cannot establish a `2^-128` failure probability.

The previous sufficient condition required tight agreement with every bin
of the table. The new route only checks the 510 expectations that actually
enter the likelihood-tail proof: two positions and 255 nonzero XOR shifts.

A further obstacle to importing a closed formula is key repetition. The
actual KSA uses `key[i mod 16]`; the seventeenth round reuses byte zero.
`RC4KSARepeatedKey.lean` proves that the first swap index reveals that byte,
so it is not fresh randomness relative to the earlier KSA history. This
pinpoints why a transition calculation that assumes a newly independent
random key byte at every one of 256 KSA rounds is not, by itself, an exact
law for the challenge's uniform 16-byte key. The result does not bound z16
or z32 and leaves the exact population premise open.
The complementary `RC4KSAPivotCoordinates.lean` proof establishes an exact
bijection between uniform 16-byte keys and their first 16 KSA swap indices.
It transports the actual z16/z32 counts and score sums into those coordinates,
with the later 240 KSA rounds computed from the reconstructed repeated key.
The transformed sums still need a non-enumerative bound before the
rejection-inclusive gate can close.

## Exact weight, with no floating-point square roots

For positive reference counts `a = q[k XOR d]`, `b = q[k]`, define

```text
U(a,b) = (a² + 6ab + b²) / (4b(a+b))
U(a,b)² - a/b = (a-b)^4 / (16b²(a+b)²) >= 0
F(a,b) = ceil(2^64 * (a-b)(a+3b) / (4b(a+b)))
f(a,b) = F(a,b) / 2^64
```

Thus `sqrt(a/b) <= U(a,b) <= 1 + f(a,b)`. The signed ceiling is essential:
rounding negative ratios toward negative infinity would invalidate the
upper bound. Python uses `-(-top // bottom)`; C# uses `BigInteger.DivRem`
and increments exactly when the remainder is positive. Lean proves the
formula and upward rounding, rather than assuming a root approximation.

The pinned count intervals imply `|F| <= 2^60`, hence `|f| <= 1/16`.
For the actual output distribution `p`, the attack's score moment obeys

```text
M_r(d) = sum_k p_r(k) sqrt(q_r(k XOR d)/q_r(k))
       <= 1 + E_p[f_r,d].
```

Consequently `E_p[f_r,d] <= -2^-22` gives the required moment loss without
any per-bin table-accuracy assumption.

## Selective qualification experiment

Fix the table, weights, thresholds and sample budget **before** drawing new
keys. Use at least `N = 100 * 2^27 = 13,421,772,800` independent uniform
128-bit keys, recording z16 and z32 from each. Both rows may use the same
keys; independence between rows or shifts is not assumed. Each row's
observations must be IID, and the later attack uses a separate key source.

For every shift, accept only if both integer inequalities hold:

| Position | First-moment sum | Second-moment sum |
| --- | --- | --- |
| z16 | `sum counts[k]*F[k] <= -3*2^42*N` | `sum counts[k]*F[k]^2 <= 7*2^107*N` |
| z32 | `sum counts[k]*F[k] <= -2^43*N` | `sum counts[k]*F[k]^2 <= 7*2^106*N` |

The implementation also checks the weight range and sample budget. Lean
proves these histogram guards equivalent to the sample-sum guards used in
the probability proof.

The mean test has radius `2^-21` for z16 and `2^-22` for z32. The second
moment caps are respectively `2^-18` and `2^-19`, with downward test radii
equal to the corresponding mean radii. Splitting on the true second moment
gives a distribution-free false-qualification bound of `2*exp(-100)` per
shift. A union bound over all 510 shifts gives

```text
Pr[all guards pass AND some required score moment is too large]
  <= 1020 exp(-100) <= 2^-130.
```

The later attack uses `1,016,985,400` encryptions at each of 16 alignments,
or `16,271,766,400` encryptions. Given the moment bounds, the existing
integer likelihood selector and margin certificate have

```text
Pr[any of 30 recovered bytes is wrong OR lacks its margin] <= 2^-129.
```

The proof includes the `2^-83 + 2^-96` log-weight error, all 7,650 rivals,
alignment, the first-maximum selector and the missing-margin event. Combining
the two experiments proves

```text
Pr[qualification accepts AND recovery is wrong or lacks a margin]
  <= 2^-130 + 2^-129 < 2^-128.
```

This is a **joint event bound**, not `Pr[failure | acceptance]`. A
conditional bound would require division by the acceptance probability.
In particular, an experiment that always rejects vacuously satisfies the
displayed joint bound. It does not meet the user's completion requirement.

## Total calibration, with rejection counted

The stricter mathematical premise for a total guarantee is an **interior
bound on the true uniform-key RC4 distribution**. For each of the 510
position/shift pairs, let `p` be the actual byte law and `f` the fixed weight
above. The new Lean `Interior` structure requires

| Position | Actual `E_p[f]` at most | Actual `E_p[f²]` at most |
| --- | ---: | ---: |
| z16 | `-3*2^-22` | `7*2^-21` |
| z32 | `-2^-21` | `7*2^-22` |

These are properties of RC4 itself. They are numerically the same thresholds
used by the **sampled** selective guards above, but seeing those guards pass
does not establish the corresponding population inequalities.

If the interior premise is true, use `N = 100*2^29 = 53,687,091,200` fresh
independent uniform keys and the following looser observed guards:

| Position | First-moment sum | Second-moment sum |
| --- | --- | --- |
| z16 | `sum counts[k]*F[k] <= -2^43*N` | `sum counts[k]*F[k]^2 <= 15*2^106*N` |
| z32 | `sum counts[k]*F[k] <= -3*2^41*N` | `sum counts[k]*F[k]^2 <= 15*2^105*N` |

Lean proves the exact integer/sample equivalence. Each guard has a gap from
its population bound: `2^-22` at z16 and `2^-23` at z32. Upper-tail bounds for
the sample mean and second moment then give rejection probability at most
`2*exp(-100)` per shift, or at most `2^-130` across all 510 shifts. The
previous attack theorem gives wrong recovery **or a missing margin** at most
`2^-129`. The product-experiment theorem therefore proves, under the stated
population interior and independent calibration/attack draws,

```text
Pr[calibration rejects OR recovery is wrong OR margin is missing]
  <= 2^-130 + 2^-129 < 2^-128.
```

The new API is `check_total_row` in Python and `CheckTotalRow` in C#. The
previous selective guards remain available for comparison. The saved full
run passes all 510 new observed guards, but its two rows have fewer than
`53,687,091,200` samples and were used to choose the parameters. They do
not count as fresh calibration. At the earlier measured rate near 1.3
million keys/second, one fresh total calibration would take roughly 11 h
28 m; this is a planning estimate.

The executable fresh-key routes are:

```text
python -m Python.Set7.moment_calibration_56 53687091200 [max-new-queries]
dotnet run --project CSharp -- --calibrate-rc4-56 53687091200 [max-new-queries] [--workers 1..32]
```

The C# collector uses up to four workers by default. Each worker owns its
oracle and count rows; their rows are summed before an atomic checkpoint.
This changes throughput, not the predeclared guards or sample budget.
The read-only `python scripts/inspect_rc4_total_calibration.py` reports exact
rational empirical headroom for all 510 first and second moments, the
observed guards, and whether the full sample budget is met. It reads one
checkpoint snapshot without altering or resuming the running collector;
its `populationHypothesisProved=false` field is deliberate.

After a completed, passing total-calibration result exists, a **new** attack
run can be bound to that receipt in either language:

```text
python -m Python.Set7.reference_run_56 1016985400 --calibration-result outputs/7.56/total-calibration-53687091200-result.json
dotnet run --project CSharp -- --run-rc4-56 1016985400 --calibration-result outputs/7.56/total-calibration-53687091200-result.json [--workers 1..32]
```

`python scripts/finish_rc4_qualified.py --wait` waits for the receipt,
rejects a failed calibration, resumes the distinct qualified attack
checkpoint, and writes `reference-qualified-...-audit.json` only after an
independent result audit. The four-worker finisher completed on 2026-10-17.
The qualified result and original independent audit are in `outputs/7.56/`.
The complete calibration/attack checkpoints and result files are also
preserved in the committed `data/rc4_qualified_56/` cache. Run
`python scripts/cache_rc4_qualified.py` to verify them, and
`python scripts/check_rc4_host_routes.py` to replay the actual current
Python/C# runners without collecting fresh keys.

Use one full attack implementation, then independently audit its checkpoint.
For a completed qualified run, pass all three artifacts to the auditor:

```text
python scripts/audit_rc4_reference_run.py outputs/7.56/reference-qualified-1016985400-<receipt-sha256>.json --result outputs/7.56/reference-qualified-1016985400-<receipt-sha256>-result.json --calibration-result outputs/7.56/total-calibration-53687091200-result.json
```

The audit recomputes all recovered bytes and margins, validates the calibration
receipt and its checkpoint, checks the receipt hash in the attack filename and
result, and rejects a released candidate without every margin certificate.
Both runners require the completed sample budget, matching reference hash and
checkpoint SHA-256, and a fresh recomputation of every total-profile guard.
The C# attack collector also uses up to four workers by default, with local
count rows merged before each atomic checkpoint.
Their qualified attack checkpoint name includes the receipt SHA-256, so the
earlier diagnostic `reference-1016985400.json` cannot be silently reused.
Only a qualified result with all 30 host margin certificates exposes
`releasedCandidateHex`; the candidate remains diagnostic otherwise. The
receipt validates observed data, not the `Interior` or OS-entropy assumptions.
`scripts/check_rc4_qualified_routes.py` checks both languages' binding and
tamper rejection using a synthetic control-flow fixture with `2^46` counted
samples, above the total-profile minimum. Its rows are doubled from the
pinned table solely to exercise control flow; they are not fresh empirical
RC4 evidence.

Both write the same resumable two-row checkpoint,
encrypt a 32-byte known zero prefix under each fresh 16-byte key, and count
ciphertext bytes at zero-based indices 15 and 31. Both apply the total-profile
integer guards only when the requested collection is complete and report
budget/guard outcomes separately from `actualPopulationInteriorProved=false`
and `unconditionalFailureBoundCertified=false`. The small checkpoint/resume
smokes pass. The full fresh calibration completed on 2026-10-17 at
`outputs/7.56/total-calibration-53687091200-result.json` with all 510
observable guards passing; the linked qualified attack and its independent
audit also completed. The distinct `2^39`-key empirical hypothesis test
completed on 2026-10-18 and has a qualifying cached receipt.
The final result now also names `RC4ScoreMomentTotal.Interior` as the exact
population hypothesis. When the total sample budget is met it reports the
conditional `2^-128` bound and its three failure modes, plus the distinct
`2^-130` bound on accepting while a required *first* score moment is bad.
These are pre-run probability theorems, not a claim that the particular
sample proved `Interior`; the output keeps `populationHypothesisProved=false`.
`RC4MomentCalibrationHost`
proves that this zero-prefix extraction and its source-shaped tally equal
the Lean z16/z32 key-byte histogram used by the statistical theorem. The
`RC4MomentCalibrationDecision` bridge then proves that all 255 per-row
weight-range and integer moment checks, together with the sample minimum,
are exactly the Lean qualification event. Its host-shaped rejection theorem
and full wrong-or-rejected theorem still take the exact RC4-law interior as
an explicit premise. The bridge does not verify Python/C# compilation or
the OS entropy implementation. Algorithmic host-loop correspondence is
now closed in [the host refinement](RC4_HOST_REFINEMENT.md). Physical OS
entropy and the actual RC4 population inequalities remain explicit model
premises, rather than conclusions of the implementation proofs. The
independent attack run has completed; ideal OS-entropy sampling is still a
model assumption.

A cross-language smoke loaded one seven-sample checkpoint in both programs
and compared the status, budget and guard flags, all failed-shift indices,
reference hash and checkpoint hash exactly. They agreed. That check validates
the operational arithmetic correspondence on one nontrivial input; the Lean
decision theorem establishes the mathematical event correspondence for every
modeled sample stream.

## Exact interior certificate for the published count table

The pinned `2^45`-sample count table now has a separate Lean proof of all
510 reference-law first- and second-moment margins. For a nonzero XOR shift
`d`, let `S_d = Σ_x (q_count[x xor d] - q_count[x])²`, `T = 2^45`, and let
`m` and `M` be the row's minimum and maximum counts. The rounded score
`f_d` obeys the proved bounds

```text
E_q[f_d]  <= -S_d/(8 M T) + 2^-64
E_q[f_d²] <= c² S_d/(m T) + 2*2^-64 + 2^-128,
c = (m + 3 M)/(4(m + M)).
```

The second bound uses `M <= 2m`, which both rows satisfy exactly.

The first inequality pairs each byte with its XOR-shift partner; their
unrounded score excesses sum to a negative squared difference. The second
uses a pointwise bound on the rational square-root upper approximation and
the exact signed-ceiling error. `RC4L2Core.lean` represents absolute count
differences with natural-number subtraction in both directions;
`RC4L2Bridge.lean` proves that this equals the real squared difference.
The generated chunk proofs use `decide` on the pinned Lean count constants.
The focused checker also compares all 512 Lean count numerals with the
SHA-256-pinned source extract before accepting the proof report.

| Row | Minimum `S_d` | Maximum `S_d` | First-moment margin | Second-moment margin |
| --- | ---: | ---: | ---: | ---: |
| z16 | 44,990,980,378,586,695,168 | 61,166,639,626,169,114,388 | about `4.08e-7` | about `1.14e-7` |
| z32 | 20,718,643,139,874,144,592 | 31,596,286,126,408,175,960 | about `4.62e-8` | about `1.36e-8` |

`RC4L2Concrete.empirical_reference_interior` discharges the complete
`Interior` structure for the **empirical reference law**. The 66 generated
chunk/aggregate results, 19 algebra/bridge results, eight exact rational
arithmetic results, nine concrete results, and 13 squared-distance transfer
results passed Lean 4.35.0-rc3 axiom audits with only `propext`,
`Classical.choice` and `Quot.sound`. The normal Lake build and source-hashed
115-result audit also pass; see
`docs/benchmarks/rc4-l2-proofs.json`. These facts neither
identify the empirical law with actual uniform-key RC4 nor establish that
fresh calibration almost surely accepts. No `2^-128` total-failure claim is
derived from the table alone.

## A two-inequality exact-law alternative

`RC4L2Transfer.lean` proves a more compact sufficient condition. Let `K_r(x)`
be the **exact** number of uniform 16-byte RC4 keys producing byte `x` at
one-indexed position `r`, and let `Q_r(x)` be the published count in that bin.
Because the table has `2^45` samples, set

```text
D_r(x) = K_r(x) - 2^83 Q_r(x).
```

The entire total theorem, including calibration rejection, follows if **each**
of `r = 16, 32` satisfies the single integer inequality

```text
sum_{x=0}^{255} D_r(x)^2 <= 2^214.
```

The identity behind this is exact:

```text
sum_x (p_r(x)-q_r(x))^2 = sum_x D_r(x)^2 / 2^256 <= 2^-42,
```

where `p_r=K_r/2^128` is the actual law and `q_r=Q_r/2^45` is the fixed
reference law. Cauchy–Schwarz, the proved empirical second moments, and
`q_r(x)>=1/300` show that this squared distance changes any first score
moment by at most `2^-25` and any second score moment by at most `2^-27`.
New exact rational certificates prove that the table margins exceed those
allowances for all 510 shifts. The bridge therefore derives the actual-law
`Interior` premise and invokes the existing total wrong-or-rejected theorem.

This reduces the required **form** of the population certificate from 1,020
separate score inequalities to two squared-distance inequalities. Neither
inequality has been proved for actual 128-bit-key RC4. The table is a sample,
and its size or hash alone does not bound this fixed keyspace distance. The
Lean theorem explicitly takes the two inequalities as hypotheses; this is
another route to the same unresolved gate, not unconditional closure.

The [key-schedule support proof](../lean/RC4KeyScheduleSupport.lean) rules out
one tempting shortcut: approximating the actual uniform-key **whole state**
by a uniformly random permutation with a small total-variation error.
There are at most `2^128` reachable permutations out of `256!`, and this
support gap persists after every fixed PRGA step. This says nothing by
itself about either 256-bin output-byte law. A proof of the two displayed
inequalities must therefore target the z16/z32 marginals directly (or use
another RC4-specific relation with a quantified error), rather than rely on
whole-state closeness.

Reproduce the certificates with
`python scripts/generate_rc4_l2_proofs.py`,
`python scripts/register_rc4_l2_proofs.py`,
`python scripts/register_rc4_l2_math.py`, and
`python scripts/register_rc4_l2_concrete.py`, and
`python scripts/register_rc4_l2_transfer.py`, followed by
`python scripts/build_lean_serial.py AuditSet7RC4L2Transfer` and
`python scripts/check_rc4_l2_proofs.py`.

## The exact unresolved deductive contract

For each position `r` and each nonzero shift `d`, it suffices to prove

```text
sum_{key in (Fin 16 -> Fin 256)} F_r,d(RC4_r(key)) <= -2^170.
```

There are exactly 510 such integer inequalities. Dividing by the `2^128`
uniform keys and `2^64` weight scale gives `E[f] <= -2^-22`. The Lean
bridge then proves the complete modeled attack's wrong-or-missing-margin
bound at `2^-129`, without calibration or any table-accuracy premise.
The inequalities themselves remain **unproved**. Their explicit statement
does not claim that enumerating `2^128` keys is a feasible solution.

For the **total** route, the actual-law interior is the remaining premise.
Equivalently, for every position and shift, exact integer sums over all
`2^128` keys would need the following bounds:

| Position | Sum of `F(RC4_r(key))` at most | Sum of `F(RC4_r(key))²` at most |
| --- | ---: | ---: |
| z16 | `-3*2^170` | `7*2^235` |
| z32 | `-2^171` | `7*2^234` |

These are 1,020 inequalities, stronger than the 510 first-moment bounds
needed for a direct attack without calibration. They are a precise research
target, **not proved by the sampled guards or by the published papers**.
The earlier all-bin interior theorem remains a conditional alternative.
Repeating calibration without a proved acceptance lower bound cannot close
bounded exhaustion.

## Runtime and verification evidence

The four selective modules contain 41 public results and passed the normal
Lake build (3,898 dependency jobs) and focused exhaustive axiom audit on Lean
4.35.0-rc3. The two total modules add 12 public results, and the exact-keyspace
bridge adds four. All **57** results across seven modules pass the current
focused axiom audit with only `propext`, `Classical.choice` and `Quot.sound`;
all seven modules pass their normal Lake targets. This is a focused gate,
not a fresh repository-wide proof coverage claim.

The Python/C# guard implementations agree on 16 paired cases and 4,080
shift checks across both profiles, including flat and wrong-shift
counterexamples. The Python unit tests cover signed rounding, exact
square-root domination, validation, and rejected distributions. Reports retain
`unconditionalFailureBoundCertified: false`.

As a diagnostic, the saved full run's known-cookie histograms were shifted
back to keystream values and pooled. Both rows pass all 255 guards:

| Row | Samples | Minimum mean slack | Minimum second-moment slack |
| --- | ---: | ---: | ---: |
| z16 | 16,271,766,400 | approximately `4.04159e-7` | approximately `2.20462e-7` |
| z32 | 14,237,795,600 | approximately `5.23636e-8` | approximately `4.93674e-8` |

These data helped choose the parameters. They are **not fresh validation**,
and the known cookie is used only in this diagnostic, never in the guards.
The predeclared 53,687,091,200-key fresh calibration completed on
2026-10-17 with all observed integer guards passing. Its independently
linked fresh attack completed, recovered the cookie, and passed the receipt
audit. The separate fixed-protocol `2^39`-key validation completed on a
remote Linux server on 2026-10-18, with all guards passing. The local
checkpoint stopped after 36,102,000,003 draws, transferred with a matching
SHA-256 hash, and resumed there without reset. Its Lean false-certification
bound is `2^-130`, but its rejection probability is not bounded by `H_RC4`
alone. The finished histogram and result were independently verified and
installed in [the receipt cache](../data/rc4_empirical_2p39/README.md).
Python and C# use that cache by default for full-budget runs; ordinary
checks require it and never repeat the huge sample. See
[the adopted contract](RC4_REMEDIATION.md).

Reproduce the focused checks from the repository root:

```sh
python -m pytest tests/test_rc4_moments.py
python scripts/check_rc4_moment_routes.py --saved-run outputs/7.56/reference-1016985400.json
python scripts/build_lean_serial.py AuditSet7RC4ScoreMomentKeyspace
python scripts/check_rc4_moment_proofs.py
python scripts/check_rc4_moment_total_isolated.py
```

The Lean models concern the mathematical algorithms and independent uniform
keys. They do not prove Python/.NET execution, OS entropy or an unreviewed
paper approximation. The direct score-moment core needs a measured 2304 MiB
compiler allowance after failing at 2048 MiB; the total-rejection modules
compile at 2048 MiB. The import-heavy combined audit uses 2304 MiB.
Module-specific measurements and source hashes are recorded in
`docs/benchmarks/rc4-score-moment-isolated.json`, with the
three additional source-matched 2048 MiB measurements in
`docs/benchmarks/rc4-score-moment-total-isolated.json`. The normal integration
result is recorded separately in
`docs/benchmarks/rc4-score-moment-proofs.json`.
