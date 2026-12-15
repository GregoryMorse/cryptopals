# Reliability target: at most 2^-128 total failure

> **Live verdict (2026-12-15)** · 64/66 scoped Lean results accepted. **F07-B2 accepted** for the [47 and 48 Python experiments](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) at 95% simultaneous confidence. The [workspace proof](PADDING_47_48_SOURCE_MAP.md#simultaneous-storage-at-each-controller-prefix) covers every controller prefix in a fixed layout. Intermediate evaluation coverage, host proofs and final receipts remain open. The full release is OPEN with 10 work units in 9 gates, none deferred. F22/F23/F27 cover papers, curves and hosts. Challenge 56 assumes `H_RC4`. Challenge 66 assumes uniform raw words and an ideal fault-output function. [Live status](CURRENT_STATUS.md#snapshot-what-remains) · [machine ledger](LIVE_CLOSURE_LEDGER.json) · registered proof cutoff `e03362f7`.
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

## Live reliability status

**F07-B2 accepted for 47 and 48, 2026-12-14.** The [fixed-message validation](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) observed zero wrong or missing messages in 128 and 64 fresh-padding trials of the Python reference exercises. The upper confidence limits on failure are **2.8409% for 47** and **5.6010% for 48**. The 95% figure describes simultaneous coverage of both limits. Stronger population guarantees are optional research. Changes to the tested sources or trial law require revalidation.

The [47 and 48 lower bounds](PADDING_47_48_SOURCE_MAP.md#what-the-budget-proofs-establish) rule out a `2^-128` ceiling for the current deterministic first stages at the default and every positive signed 32-bit budget under the stated input laws. The two fixed fixtures remain successful. The [numeric result for 66](benchmarks/fault66-scalar-domain-proofs.json) covers all scalars in `[2^124, challenge60Order)` at the concrete base. The uniform finite source has mass one. The complete wrong-or-missing probability is at most `2^-128` under the uniform raw-word and ideal fault-output assumptions. The host version requires the sampler and controller return contracts. F27 repeats the native checks on frozen sources.

Challenge **56** has a proved whole-event bound `3·2^-130 < 2^-128` **conditional on the unproved `H_RC4` population moment law and fresh-key premise**. The [separate validation proof](RC4_REMEDIATION.md#what-a-successful-validation-establishes) bounds the probability of passing and later failure. It establishes no unconditional bound on either rejection probability. An unconditional RC4 result is optional research under the adopted premise-aware standard and would reopen 56 under a stronger standard. The fixed-source scope of 61–62 and other named source/admission premises remain part of their accepted claims. No physical OS/SHA law or native runtime is certified merely by a Lean ideal-source theorem.

## Historical first-24 mathematical disposition acceptance — 2026-11-16

[Challenges 17-24](CHALLENGE_SET3_MATHEMATICS.md) join the earlier sixteen:
**24 ordered mathematical rows accepted, 42 remaining, next Challenge 25**.
The [S3-R1 source receipt](CHALLENGE_SET3_ENTRY_ACCEPTANCE.md) checks 176 exact
names and adds 63 declarations. The accepted entry receipt union has 486
distinct names and 53 sources; it is not a fresh combined publication.

Boolean-oracle-only padding recovery has a 4352-per-block query bound.
Actual ragged/common-width CTR readout, public crib derivation and guards
compose. MT actual-observation cloning and complete matching are reused;
unique readout and language/crib admissions remain explicit. The token
whole event has an exact finite-uniform bound: the existing 32-byte route
and window <=2000 meet 2^-128 for authentic recent positives/uniform negatives
and their mixtures. No MT-word IID/uniformity assumption is used. The legacy
16-byte configuration and first-match reference uniqueness restriction stay
visible; native profile selection/execution remains a release requirement.

New padding/CTR sources pass at 2048 MiB. The finite-set/combined modules
use a justified 3072 MiB Job envelope after a retained 2048 MiB import failure;
the highest final peak is 2284.914 MiB. All internal Lean caps stay 2048 MiB.
No native protocol source changed or ran; protected hashes still match.

The plan remains **7 rounds / 20 pending units / 60 primary actions**, with
three of ten challenge passes checked. All entry-proof reserves are retired.
Remaining conditional review/publication allowance: **5-10 focused hours plus
build waits**. The all-43 paper scope stays accepted; the full 66-row,
complexity/A6e.2 and R11 gates remain open. Published combined baseline: 8691.
Earlier notices below are historical.

## Historical first-sixteen mathematical disposition acceptance - 2026-11-16

[Set 1](CHALLENGE_SET1_MATHEMATICS.md) and
[Set 2](CHALLENGE_SET2_MATHEMATICS.md) now have **sixteen accepted ordered
mathematical rows and sixteen explicit empty whole-bad-event theorems**.
The [S2-R1 source receipt](CHALLENGE_SET2_ENTRY_ACCEPTANCE.md) adds 19 proof
declarations in a fresh 105-name query. Its union with the first 205-name
component has **310 distinct names and 37 sources**; this is not a fresh
combined publication. All Set 2 checks pass at 2,048 MiB (largest Job peak
1,877.531 MiB).

The complete suffix length and prefix index are now derived by finite
observed-only scans, including empty suffixes and padding-dependent tails.
Derived prefix metadata drives dictionary/length normalization and complete
readout. Strict padding acceptance is proved in both directions. Heuristic
admission in 3/4/6 remains explicit; fixed-oracle contracts and native/runtime
interpretation are kept separate. No native protocol source was changed or
executed and all protected hashes match.

**Next: R10.4e.2/D1, Challenge 17. Fifty mathematical rows remain.**
The full ledgers are partial. The plan remains **7 rounds / 20 pending units /
60 primary actions**, with two of ten review passes checked. All three
S1/S2 proof reserves are retired; the remaining conditional review/publication
allowance is **5-10 focused hours plus build waits**. New required theory
receives a bounded repair. The all-43 paper scope stays accepted; R10.4e.2,
A6e.2, R11 and the full goal remain open. Published combined baseline: 8691.
Earlier notices below are historical.

## Historical first-eight mathematical disposition acceptance - 2026-11-16

[Challenges 1-8](CHALLENGE_SET1_MATHEMATICS.md) now have accepted manual-route
mathematical dispositions and eight explicit empty whole-bad-event theorems.
The [S1-R2 source/query receipt](CHALLENGE_ECB_ENTRY_ACCEPTANCE.md) checks
**205 exact names**, including **38 new declarations**, over a 25-source union.
The actual manual nested-pair count, strict all-line parser, complete positive
filter and streaming insertion rank are proved, including stable ties,
input origin, successful return and finite comparison/output bounds.

The challenge and probability ledgers are **partial: eight accepted rows,
58 remaining, next Challenge 9**. Score/ranking data admission in 3/4/6 stays
explicit; no probability that arbitrary English data satisfies it is claimed.
Native/reference routes and source hashes are recorded; no native source or
protocol runner was changed or executed in this component. Their release
checks remain separate. Protected delegated source hashes still match.

The complete plan remains **7 rounds / 20 pending units / 60 primary actions**.
The first of ten challenge-review passes is checked. Both S1 proof reserves
are retired; the remaining conditional review/publication allowance is
**5-10 focused hours plus build waits**. New required theory gets its own
bounded repair. The all-43 paper scope remains accepted; R10.4e.2, A6e.2,
R11 and the full goal remain open. Published combined baseline: 8691.
Earlier notices below are historical.

## Historical S1-R1 acceptance and complete finish plan - 2026-11-16

[The complete-entry repair](CHALLENGE_SET1_ENTRY_ACCEPTANCE.md) passes
**167 exact names**, including **61 new general proof declarations**, over
22 pinned sources. E1/E4/E6 now compose the actual manual codecs, all-line
selection and finite repeating-XOR ranking/column/key/plaintext/shortest-period
programs. Data-admission predicates remain visible; no universal English
identifiability or heuristic population law is claimed.

**Next: R10.4e.2/D1, Challenge 7**, retaining the general results for 1-6.
The [complete remaining plan](PURE_MATH_EXECUTION.md) contains **7 acceptance
rounds / 20 pending units / 60 ordered actions**, with ten ordered review
passes and a specific mathematical checklist for each challenge 55-66.
Every unit has dependencies, exact exit, validation/rejection criteria,
evidence and commit boundary. The earlier Set 1 repair reserve is retired.

The rebased **5-10 focused-hour review/publication allowance plus build waits**
is low confidence and conditional on proof reuse. Newly evidenced required
theory gets a named bounded repair; unknown proof work is not priced as done.
The exact 43-paper acceptance remains valid. The 66-row and whole-failure
ledgers, complexity/A6e.2 and R11 release remain open. Component receipts do
not replace the published combined baseline of 8691. No native/protocol code
was changed or executed; protected delegated files were hash-checked only.
Earlier notices below are historical.

## Historical exact 43-paper acceptance - 2026-11-16

[The complete paper ledger](PAPER_SCOPE_ALL_43.md) accepts R10.4e.1:
**43 unique paper IDs and 256 result bundles**, with **5507 directly mapped
result names**, an **8421-name accepted result/supporting corpus** and
**3749 pinned sources**. All original subset/domain/law/cost/errata boundaries
remain visible. Supporting helper names are distinguished from direct result
endpoints; neither count is a fresh combined publication.

**Next: R10.4e.2/D1**, inspect challenges strictly in order 1-66 and build
exactly 66 manual/reference/domain/whole-failure rows. The complete allocation
must include every applicable wrong, none, rejection, calibration, exhaustion
and fallback event, with total at most `2^-128` under displayed premises or
an empty deterministic bad event. No fixture, library route or paper mean
can replace the actual general theorem and law.

The [detailed plan](PURE_MATH_EXECUTION.md) has **7 rounds, 20 pending
units and 60 ordered actions**. The remaining **3.5-7 focused hours plus
build waits** is low confidence and conditional on reuse. An evidenced
required omission gets a bounded repair and revised forecast. A6e.2,
R11 and the full 1-66 goal remain open; published baseline stays 8691.
Earlier notices below are historical.

## Historical construction/work checkpoint - 2026-11-15

The [construction/work map](COLLISION_CONSTRUCTION_WORK.md) and
[checked receipt](benchmarks/collision-construction-work-source-checkpoint.json)
close **R10.4b.2**. A fresh joined standard-axiom query checks **267 exact
names in 29 modules**, including 57 new diamond/path/herding/storage
results. All new source builds have zero diagnostics; prior sources and
evidence are reused by exact hash. New source compiler time is 42.143
seconds; the joined query is 6.602 seconds, peaking at 2364.770 MiB with
the documented 3072 MiB OS cap and contained-import lower-cap baseline.

**Next: R10.4b.3**, the full P16-P18 paper/event/law acceptance. The
[eleven-name budget component](COLLISION_PROBABILITY_BUDGET_WORK.md) now
passes. The [thirty-name counting/selection component](COLLISION_UNIFORM_SELECTION_WORK.md)
now proves full-stream cross exhaustion, actual-search symmetry and the
conditional `1/64` whole-attempt rate. The [twenty-one-name retry component](COLLISION_RETRY_WORK.md)
now checks source-coupled fresh retries and complete all-attempt work.
The [fifty-one-name composition component](COLLISION_COMPOSITION_COMPONENTS_WORK.md)
now checks local retry probabilities, adaptive finite-kernel composition,
generated retry constructors and occupied-target bridge bounds. E4 must
still prove the actual generated solver/process refinement before any
whole-challenge probability claim; paper acceptance also remains open. The
[arbitrary-prefix freshness repair](COLLISION_FRESHNESS_REPAIR.md) now
has a twenty-eight-name checked manual allocator core. E4b must still
produce the actual query history and its count domain, then establish
solver/process correspondence. No parent round closes here. Follow the [detailed worksheet](PURE_MATH_ROUNDS.md#r104b3-probability-completion-worksheet). Generated
controllers, complete compression work and explicit payload/dense/sparse
storage counts pass. Stage/bridge intersections and duplicate-parent
rejection still require the complete quantitative failure contract; no
concrete AES/IID law has been inferred. The [native handoff](COLLISION_NATIVE_HANDOFF.md)
records total-counter scopes, the proved one-level solver admission issue
and native reliability follow-up. No native code changed or ran.

**10 acceptance rounds / 32 unchecked work units remain**, out of 34
registered units. The [ordered plan](PURE_MATH_ROUNDS.md) and status register
match. The revised low-confidence envelope is **12-26 focused hours plus
builds**, adding a 3-6-hour reserve for finite counting, selection symmetry
and fresh-retry composition. Reforecast at P16-P18 acceptance; no parent
round closes at this component checkpoint. All six protected hashes match. The full goal and A6e.2 stay
active; published combined baseline stays 8,691. R11 owns the fresh
combined source build. Earlier notices below are historical.

## Historical manual-codec exit and mathematics plan - 2026-11-14

**R10.4a1 is source-closed** in the [manual LZSS package](LZSS_PROGRAM_WORK.md):
70 exact names/seven modules, zero source diagnostics and a fresh full
standard-axiom query, all at 2048 MiB. The actual cache, maximal/oldest-tie
selection, full consumption, overlapping decode, byte serialization and
all-finite-input round trip are proved. Both key encodings, invalid-pair
rejection and generated OTP/CBC length laws are included. Eleven unchanged
prerequisites reuse the fresh foundational source checks. No native code
changed or ran; protected hashes match and no owned compiler is live.

**12 acceptance rounds remain: seven R10 and five R11. Next: R10.4a2.**
The [detailed plan](PURE_MATH_ROUNDS.md) retires the checked codec card's
2-4-hour allowance: **8.75-19 provisional focused hours plus builds** remain.
The exact first-eight beam/certificate proof is still open; a lossless codec
does not prove the secret survives tie truncation. R10.4a, A6e.2 and the full
goal remain open. R0-R9 / A6e.1 and R10.1-R10.3 stay closed on their stated
domains. Published combined baseline remains 8,691; R11 owns the fresh
combined publication. Pure mathematics only. Earlier dated notices below
are historical; no unproved population law is converted into a theorem.

## Historical foundational-paper checkpoint and plan - 2026-11-14

The [fresh foundational checkpoint](FOUNDATIONAL_PAPER_WORK.md) passes 113
project sources across 36 roots at 2048 MiB with zero source diagnostics.
Eleven new exact padding-oracle endpoints pass a fresh standard-axiom query:
complete collected-match uniqueness, complete CBC recovery and a conservative
4352 queries per AES block. External library artifacts are reused; this is
a component build, not the final combined publication or all-paper audit.

**13 acceptance rounds remain: eight R10 and five R11. Next: R10.4a1.**
The [complete plan](PURE_MATH_ROUNDS.md) now gives two evidenced P15 omissions
their own ordered cards: actual manual LZSS/cache/overlapping decode, then
exact first-eight beam selection and a checked recovery certificate domain.
Existing token-length lemmas do not establish these claims. Required pure
mathematics remains here; host/oracle interpretation stays delegated.
The other eleven card allowances are retained, adding 3.5-7 provisional
focused hours: **10.75-23 hours plus build waits** remain. Review after
R10.4a2 and R10.5; this is not measured historical time or a deadline.

R0-R9 / A6e.1 and R10.1-R10.3 remain source-closed on their stated domains.
Published combined baseline remains 8,691. R10.4a, A6e.2, R11 publication
and the full goal remain open. No protected native source changed or ran;
all six delegated hashes match and no owned compiler remains live. C2
is inactive. Older dated notices below are historical.

## Historical SEA-complexity exit and plan - 2026-11-14

**R0-R9 / A6e.1 and R10.1-R10.3 are source-closed on their stated domains.**
The [SEA package](SEA_COMPLEXITY_WORK.md) passes **24 exact names in three
modules**, a fresh standard-axiom query and 2,725 unchanged prerequisites.
The actual report's complete work has degree 29 in the full original radius,
degree 58 for bounded canonical/default inputs, and degree `29*d` under
explicit supplied-limit growth bounds. Its cardinality premise retains
prime-field, actual admission, sampler-shape and native domains. All policies,
layouts and kernel routes are covered; no successful fast path is assumed.
The separate seven-row primary-paper table labels every tighter claim's
arithmetic/precomputation/availability boundary. Source diagnostics are zero:
three endpoints at 2048 MiB, 21 at 3072 MiB by pinned import-baseline reuse.
The fresh query takes 24.286 seconds at 3072 MiB.

**11 acceptance rounds remain: six R10 and five R11. Next: R10.4a.**
The [plan](PURE_MATH_ROUNDS.md) gives every round exact inputs, ordered tasks,
acceptance checks and evidence, including 43 paper-result worklist rows and
the required 66-challenge crosswalk. Both complexity packages now pass.
The R10.3 forecast review retires only its 1-2-hour allowance, leaving
**7.25-16 provisional focused hours plus builds**; review again at R10.5.
Required new mathematics needs an exact repair and explicit count/forecast
revision. C2 stays inactive. Published combined baseline remains 8,691;
R11 owns the fresh combined source build and reproducible checkout check.
Source/native evidence is reused by exact hash. No native code changed or
ran; all six delegated hashes match and no owned compiler is live. Pure
mathematics only: host/protocol/distribution interpretation stays delegated.
A6e.2 and the full goal remain open. Older dated notices below are historical.

## Historical classical-complexity exit and plan - 2026-11-14

**R0-R9 / A6e.1 and R10.1-R10.2 are source-closed on their stated domains.**
The [new classical package](SCHOOF_COMPLEXITY_WORK.md) passes **28 exact
names in three modules**, a fresh standard-axiom query and 2,722 unchanged
prerequisite pins. The same actual report has its cardinality result and
a complete degree-14 signed-input work bound; the canonical field-width
specialization requires bounded public settings. Primality, actual
admission, sampler shape and native-domain premises remain explicit.
The conservative degree-14 majorant does not certify the paper's
ninth-power bound. Source checks have zero diagnostics; the thin helper
uses 2048 MiB, the full-curve modules/query 3072 MiB by pinned import-baseline
reuse. The query takes 40.218 seconds. Prior sources/native evidence are
reused by exact hash; no native code changed or ran. All six delegated
hashes match. No owned compiler is live. Published combined baseline
remains 8,691; R11 owns the fresh combined source build.

**12 acceptance rounds remain: seven R10 and five R11. Next: R10.3.**
The [detailed plan](PURE_MATH_ROUNDS.md) covers every remaining mathematical
obligation, existing inputs, ordered tasks, exact exits and evidence.
It now includes 43 individual paper-result/boundary worklist rows. Finish
SEA's deterministic controller bound and separate conditional faster claims,
then the four scoped paper audits, complete 66-challenge probability/errata
reconciliation, A6e.2 and final combined publication/handoff.

Retiring only R10.2's 1-2-hour allowance leaves **8.25-18 provisional focused
hours plus builds**. Reforecast at R10.3/R10.5; new required mathematics
needs an exact repair and explicit count/forecast revision. C2 is inactive.
Pure mathematics only; protected host/protocol work stays delegated.
Conditional laws remain theorem premises. A6e.2 and the whole 1-66 goal
remain open. Older dated notices below retain their historical scope.

The target is that **each challenge returns the correct answer with failure
probability at most `2^-128`**, counting both an incorrect answer and failure
to find an answer within its resource budget. This target is **not yet proved
for every challenge**. A bounded search that raises on exhaustion avoids a
wrong answer but still counts as failure. Challenge 56 has completed a
statistically certified full-cookie recovery and a fresh validation run; its
total-failure theorem is conditional on the explicit, empirically supported
`H_RC4` population-moment hypothesis. The exact RC4 output-law inequalities
are not claimed as proved.

The curve-order parameter gate A6e.1 and the [fixed arithmetic model
R10.1](CURVE_ARITHMETIC_MODEL_WORK.md) are source-closed. Both original
entries have complete finite prices and uniform original-input majorants,
including rejection/sampler abort, and correct cardinality after admission
on the explicit prime-field domain. This does not bound admission rejection/
exhaustion or infer primality from a Boolean. R10.2-R10.3 still export the
actual asymptotic/cardinality compositions; R10.4 audits every scoped
probability law, event and total allocation. The [remaining plan](PURE_MATH_ROUNDS.md)
has 13 acceptance rounds and retains every conditional/delegated boundary.

Challenge 56's actual manual host release now has its complete algorithmic
bridge in `RC4HostResult56.conditional_finish_failure_128`. It includes
operational calibration rejection and every missing-margin/no-cookie path.
The configured minimum experiment uses 69,958,857,600 queries, with its
counter bound proved; committed caches make ordinary replay cost zero
new queries. The 21 new endpoints pass direct 2 GiB axiom checks and a
clean baseline passes all 102 combined endpoints. Its current Lean bodies
are unchanged modulo imports. The later parallel configuration remains
a separate release-validation item. See [the exact contract](RC4_HOST_REFINEMENT.md).

Challenge 55 now has a complete **zero** wrong-or-no-answer theorem for the
reviewed Python/C# algorithmic route, including the actual host guards,
cached/reset selector, independent verifier and counted outer loop.
`MD4HostComplete55` proves completion for every finite sequence of valid
64-byte starting blocks. The same modifier on zero input supplies the
verified final attempt, rather than a stored collision pair. Its failure
event is empty for any distribution of that prefix, so no IID assumption
or paper-model per-trial success probability enters the `2^-128` bound.
Both serialization/digest routes remain checked. C#'s widened counter
also accommodates its largest supported random-attempt budget plus one.
See [the exact source/proof scope](MD4_HOST_REFINEMENT.md).

Challenge 59's complete manual Schoof and fast SEA counting models now
have **zero** wrong-order or mathematical no-order probability over prime
fields and smooth curves. `SEAFastNativeCount59.count_correct` includes
the automatic prime prefix and bounded manual point scan, both generated
SEA branches, whole-fiber unit guards, manual CRT/matching and finite exact
refinement. Point-search and matching-budget exhaustion hand off to exact
completion; they are not assumed improbable. `SEAFastReliability59` proves
the failure event empty and its probability at most `2^-128` for any law
of valid optimization choices. Published field primality is independently
certified. Arbitrary external input primality validation and machine/OS
resource failure are outside that mathematical counting statement.
See [the proof map and validation receipts](SEA_CONTROLLER.md).

The [direct RC4 score-moment checkpoint](RC4_SCORE_MOMENTS.md) proves
`Pr[fresh qualification accepts AND wrong or missing margin] < 2^-128`
without assuming historical table accuracy. A second profile bounds
qualification rejection at `2^-130` and total failure below `2^-128`, provided
the actual RC4 mean and second moments satisfy stated interior inequalities.
Those inequalities remain unproved. The alternative direct `2^-129` recovery
proof needs 510 unproved keyspace-average inequalities. Neither successful
diagnostics nor repeated qualification establish them.

For Challenge 66's chosen deterministic fixture, Lean now checks all
thirty complete 50-operation no-fault oracle runs, all thirty canonical
point lifts, branch classifications, and accepted scan steps. The finite
monotone scan theorem connects those witnesses to all nonfinal bits, and the
verified public point supplies the final bit. The resulting premise-free Lean
theorem proves exact recovery of scalar `0xD3A5B79D` within the mathematical
scan bound. Both hosts now complete an exhausted scan through deterministic
elliptic-curve baby-step/giant-step on the known-prefix suffix, with an
independent public-point check. `Fault66OfflineCompletion` proves this
mathematical fallback recovers **every canonical 32-bit scalar** on the
published base point, using 46,341 baby entries, so its exhaustion
probability is zero without a SHA hazard law. Lean also proves that a sound
multi-stage scan's MSB-first output lies in the exact numeric prefix interval
used by the offline completion theorem. A separate partial-scan model retains
all inferred bits when the point cursor exhausts and proves that the remaining
suffix still fits the 32-bit offline limit for every sound 32-bit execution.
The independent host verifier
still confirms 79 source queries and 3,557 screened points for the chosen
fault-only route. Literal Python/C# Tonelli-Shanks, dictionary/walk and
search-loop refinement remain open. The configured 32-unknown-bit fallback
does not supply the same guarantee for larger unknown suffixes.

`Fault66HostTable` strengthens the mathematical bridge for that fallback:
below the certified base order, no baby point repeats within the host's
square-root table width. The full first-insert table and giant scan therefore
agree with the previously proved early-repeat model. Lean composes a sound
finite scan's prefix with exact full-table suffix recovery. This is a
group-level model of the Python/C# loop; literal dictionary, curve-operation,
point-lift, and control-flow refinement remain open.

`Fault66HostWalk` also proves the source-shaped running-point loops at the
group level: baby insertion, stride derivation, giant-step updates, and
first successful lookup produce the same bounded log as the full-table
model. Its scan-prefix theorem recovers the remaining canonical scalar.
This reduces the loop-model gap; concrete host representation and arithmetic
are not certified by that abstract-group theorem.

`Fault66FullBudget` additionally bounds a full-width 125-bit scalar's
123 nonfinal unknown bits. Conditional on the adaptive `1/512` per-coordinate
success premise, 60,416 uniform trials per bit give an exhaustion union bound
below `2^-128`; 7,431,168 total coordinates fit beneath the hosts' inclusive
`2^23` cap. The Lean theorem counts adaptive uniform paths. The current hosts
scan sequential x coordinates under a fixed SHA-256 fault law, for which that
hazard premise remains unproved. The 125-bit host run recorded in the
[execution ledger](PROGRESS_55_66.md) is an operational example, not a
distributional proof.

For a single run of all 66 challenges to meet the same joint target, Lean
proves `66 * 2^-135 ≤ 2^-128`: a uniform `2^-135` per-challenge allowance
would suffice. Allocating `2^-136` to each of the two failure modes in each
challenge also suffices. These allocations are not evidence that the current
solvers meet them.

Challenge 22 receives one 32-bit MT output and a timestamp window. The solver
returns **all** matching seeds, so the true in-window seed is never omitted by
the deterministic search. If two seeds in that window yield the same output,
no decoder using only that output can always select the right one; Lean proves
this ambiguity. A uniform `2^-128` guarantee for unique seed identification
is therefore unavailable from the challenge transcript without additional
observations.

The distinction matters for educational attacks. Many use random keys, IVs or
hidden prefixes only to create a realistic transcript. That randomness changes
the instance, but it does not make a result probabilistic when the result is
checked against a public relation such as re-encryption, signature verification,
hash equality or oracle acceptance.

Lean also checks that allocating `2^-129` to wrong answers and `2^-129` to
exhaustion suffices for a `2^-128` total bound. Each randomized challenge still
needs both bounds established for its actual algorithm and input distribution.
For Challenge 63, the executable Lean three-transcript model cannot return a
wrong key on authentic abstract GHASH packets with a nonzero difference
polynomial. A proved deterministic subclass uses two chosen one-block packets
with the same AAD and length and distinct ciphertexts: the difference
polynomial is nonzero, and every consistent candidate is the true key, so the
factor-and-select model returns it for any authentic third packet. Python and
C# now factor a multi-block transcript and use that deterministic chosen pair
to select the correct root; their third packet is a consistency check. Lean
also proves the hybrid factor-and-select model returns the key from authentic
packets under a nonzero multi-block polynomial and a correct inverse. An
execution-budget argument and byte-level/control-flow refinement to Lean
remain open.

## Exact integer contracts

[reliability.py](../Python/reliability.py),
[Reliability.cs](../CSharp/Shared/Reliability.cs) and
[Reliability.lean](../lean/Reliability.lean) use integer inequalities rather
than rounded floating-point probabilities.

For independent trials with failure probability `f/t`, the retry budget is the
smallest positive `n` satisfying

```text
f^n * 2^128 <= t^n.
```

Lean proves both sides of each minimality boundary used by Challenge 55:

| Model | First acceptable attempts | Previous attempt |
|---|---:|---:|
| Wang reevaluation, success `21/1024` | 4,282 | 4,281 fails |
| Assumed corrected-source success `1/4` | 309 | 308 fails |

These are conditional IID calculations about the papers, not the operational
completion argument. The runtime independently hashes both messages before
returning a collision. Both hosts now follow any capped random search with the
same Wang/Naito modifier on an all-zero input block. The Lean executable model
proves that this input reaches a verified collision at inner-search index 1.
Consequently, the modeled complete search has **zero exhaustion probability**
for every finite sequence of earlier random inputs. The hosts do not embed a
collision pair; they compute and verify this fallback with the regular code.

For Challenge 55, the Lean source-to-collision theorem now proves that every
candidate selected by the modeled corrected source is a distinct collision;
the final verifier cannot reject it. The executable Lean source program makes this
claim about the *same checked c5/b5/a6/d6/c6 pipeline* on every modeled
input, certifies the concrete index-7 host fixture, and certifies zero-block
index-1 completion. `MD4WangTotalSearch55.lean` proves the complete modeled
loop always returns a collision. The source-to-host
refinement proof for arbitrary inputs remains open, although the
read-only three-way parity harness matches all 15 source-stage blocks for
644 structured and seeded inputs across Lean, Python, and C#. All six C5 and
three B5 bit stages had both unchanged and changed outputs in that sample. The Lean stage
trace is proved result- and rejection-equivalent to the modeled source for
every 16-word input; the host parity count remains finite regression evidence.
For A6, D6 and C6, the guard-free host skip/repair expressions now have Lean
equivalence theorems under the prepared shields, including the complete
three-step A6 and two-step low-C6 loops, composed into one late-stage result.
This removes the apparent mismatch
caused by commented-out host guard rejections on the source-reachable path;
the other host branches still need arbitrary-input refinement.
`scripts/profile_md4_sampler.py` probes the exhaustion event:
with seed `0x55a55a`, all 100,000 reproducible candidate blocks passed the
implemented path and manual digest checks, and no fallback search went beyond
index 40. The four prepared-block b9/a10 sign outcomes `00/01/10/11` appeared
`25,373/24,927/25,046/24,654` times. Every post-c6 prepared block also
passed the 124 path conditions preceding those sign tests. These are empirical
observations, not a distributional or worst-case proof. The fresh-block
sampler's exact success distribution remains unknown. Its earlier 309-attempt
`2^-128` claim is unproved and unnecessary for completion because the
deterministic fallback runs after those attempts.

## Prime generation

Random RSA generation uses 80 independently sampled Miller–Rabin witnesses.
For an odd composite, the standard worst-case false-prime bound is `4^-80 =
2^-160` per candidate. With the `2^17` prime-candidate cap, one capped RSA
operation performs fewer than `2^27`
witness batches across both prime searches, all 256 key-pair attempts and the
final parameter checks. Its union bound is therefore at most `2^-133`, below
the baseline. Lean proves that whole-operation inequality with exact integers
in [`Rsa39PrimeBudget.lean`](../lean/Rsa39PrimeBudget.lean).

Candidate generation and rejection sampling are separately bounded. Under the
explicit 1024-bit, `e=3` population premise that at least `1/800` of forced-bit
candidates are suitable primes, Lean bounds one `2^17`-candidate search by
`2^-192` and all potential searches by `2^-183`. Under a separate `>=3/8`
conditional accepted-pair premise, the 256-pair exhaustion tail is `<=2^-160`.
[`Rsa39PrimeBands.lean`](../lean/Rsa39PrimeBands.lean) now derives the finite
`1/800` count and two upper-band fractions from the published theta estimate
as an explicit theorem premise. [`Rsa39PairPopulation.lean`](../lean/Rsa39PairPopulation.lean)
proves the source valid-pair rectangle count and its `3/8` fraction.
[`Rsa39FirstPrimeLaw.lean`](../lean/Rsa39FirstPrimeLaw.lean) proves generic
first-hit exchangeability, successful-table partitioning and the exact
conditional two-table product law. [`Rsa39SourcePairLaw.lean`](../lean/Rsa39SourcePairLaw.lean)
connects the source population to that ideal law. [`Rsa39SamplerMap.lean`](../lean/Rsa39SamplerMap.lean)
proves four distinct accepted-word preimages per candidate core, transfers
the `1/800` prime-density count to accepted words exactly, and proves that
the 1025-bit mask accepts exactly half its values for the power-of-two
candidate bound. [`Rsa39ByteSampler.lean`](../lean/Rsa39ByteSampler.lean) matches the manual
big-endian fold, bounds its 129-byte result, proves each masked residue has
128 raw-word preimages, and counts exactly 512 raw preimages per prime core.
Under independent uniform raw blocks this gives a `1/1600` prime hit per
raw draw, with rejected mask values included. The finite first-accepted
retry law is now proved in [`Rsa39BoundedSampler.lean`](../lean/Rsa39BoundedSampler.lean):
all 256 raw draws reject with exact probability `2^-256`, and every
accepted candidate core has the same finite first-hit count. The raw-to-mask
table pushforward count is also exact. [`Rsa39SourceLoops.lean`](../lean/Rsa39SourceLoops.lean)
proves the fault-aware prime and key early exits over preallocated trials,
separates Miller–Rabin misclassification from prime/pair exhaustion, and
proves that a returned pair gives a valid 2048-bit RSA key and decrypts every
in-range integer message. Variable-length OS stream consumption, the
quantitative source witness/recheck law and the final host failure-event union
still need proofs. [`Rsa39FailureEvents.lean`](../lean/Rsa39FailureEvents.lean)
proves the exact wrong-or-no-key event inclusion, and
[`Rsa39TotalProbability.lean`](../lean/Rsa39TotalProbability.lean) proves
the `<2^-128` union inequality once the three source-event bounds are supplied.
The failure events are priority-partitioned: prime-search failure excludes
Miller–Rabin disagreement, and pair exhaustion excludes both earlier faults.
For a clean failed pair trial, Lean further identifies either a bounded
sampler abort or a complete scan of genuinely ineligible prime cores.
[`Rsa39EventBudget.lean`](../lean/Rsa39EventBudget.lean) derives the required
three bounds from per-index probabilities over the configured `2^27`
primality tests, 512 prime searches, and `2^34` bounded samplers, plus the
clean pair-exhaustion bound. Coverage of the actual variable-length source
trace and its independent-OS per-index laws are still explicit premises.
[`Rsa39ScheduledTrace.lean`](../lean/Rsa39ScheduledTrace.lean) maps each
Miller–Rabin disagreement in the full 256-by-two-by-`2^17` potential-trial
schedule to a unique indexed candidate event. It likewise maps each clean
prime failure to one of 512 full failed scans or a specific sampler abort.
The primality and prime-search bounds follow from per-slot strong-liar and
prime-tail laws. A candidate trial may contain up to 81 bounded sampler
calls, so the `2^-256` bound belongs to each *call*, not each candidate.
The sampler bound therefore uses an explicit `2^34`-call event family.
[`Rsa39SamplerCallSchedule.lean`](../lean/Rsa39SamplerCallSchedule.lean)
proves that all `5,435,858,944` potential candidate and `FromPrimes` recheck
calls fit within it, with disjoint injective indices. It derives the indexed
bound from a per-call law, and counts recheck aborts as host failures under
explicit fault-attribution premises.
[`Rsa39SamplerProbability.lean`](../lean/Rsa39SamplerProbability.lean)
transfers the exact finite raw-table count into a real-valued
`2^-256` exhaustion probability for each **fixed** positive sampler bound
under an explicit uniform-table `HasLaw` premise. Witness bounds depend on
earlier candidate values, so their conditional law and the OS-stream
coupling are still required. The prime-tail and strong-liar per-slot laws,
fault attribution, and adaptive sampler law also remain open.
[`Rsa39PairRetryLaw.lean`](../lean/Rsa39PairRetryLaw.lean) proves the exact
256-round finite all-reject bound `≤2^-160` from a `3/8` accepted-pair
fraction, transfers it under a uniform pair-table law, and composes it with
the source-indexed failure budget. The accepted fraction follows from the
published-theta premise when the latent pair/accepted-set cardinalities match
the proved source sets. The remaining host bridge must show that clean pair
exhaustion is covered by this independent latent table under variable-length
OS reads.
[`Rsa39AdaptiveTail.lean`](../lean/Rsa39AdaptiveTail.lean) now proves the
adaptive retry argument directly on source-shaped failure prefixes. If each
prime candidate, conditional on all earlier genuine misses, has *escape*
mass at least `1/800` of its prefix mass, all `2^17` trials fail with probability at
most `2^-192`. If each pair round, conditional on earlier genuine rejections,
has escape mass at least `3/8`, all 256 rounds fail with probability at
most `2^-160`. Lean proves the deterministic hit/rejection disjointness and
combines those conditional laws with the Miller–Rabin and per-call sampler
premises to obtain total wrong-or-no-key probability `<2^-128`. The focused
`-M 2048` axiom audit uses only foundational Lean axioms. The two conditional
escape laws, adaptive witness-sampler probability, Miller–Rabin strong-liar law,
and abort fault attribution still need derivation from the source's sequential
independent OS blocks. An escape includes either a successful hit or an abort;
abort events are separately charged to the per-call fault budget. This theorem
does not claim its source-level probability premises are proved.
[`Rsa39AdaptiveSampler.lean`](../lean/Rsa39AdaptiveSampler.lean) proves that a
finite-valued sampler bound chosen from earlier observations does not increase
the `2^-256` failure budget: a `2^-256` conditional bound on every bound fiber
mixes to the same unconditional bound. It also proves the 256-draw prefix
contraction from a per-draw conditional half-rejection law on each adaptive
bound fiber, and identifies complete rejection with the source's
`firstGood = none` branch. The required conditional fresh-draw law for the
variable-length OS stream remains open.
[`Rsa39GeneralSampler.lean`](../lean/Rsa39GeneralSampler.lean) extends the
finite raw-word count to every non-power-of-two limit in the upper half of a
masked range. It proves that the complete `firstGood = none` event has uniform
table probability at most `2^-256`, transfers that bound under an explicit
uniform-table law, and proves every generated 1024-bit candidate's
Miller–Rabin witness bound `candidate - 3` falls in one of the two applicable
upper-half ranges. Thus the fixed-bound witness law no longer relies on the
power-of-two special case. Applying that table law to the source's concrete
adaptive history and variable OS offset is still open.
[`Rsa39FreshOffset.lean`](../lean/Rsa39FreshOffset.lean) proves the
probabilistic stopping-offset bridge from an IID uniform OS-byte family:
any event determined by bytes before a fixed offset is independent of the
next block, that next block has the uniform finite-table law, and finite
mixing over prefix-determined choices of offset, width and bound preserves
the fixed-block error bound. The call schedule also proves fewer than
`2^48` bytes can be consumed even if every potential call uses 256
maximum-width draws. To instantiate the bridge, the concrete Python/C#
execution still needs a proof that each call's chosen offset and bound depend
only on the consumed prefix and that its byte fold/rejection event agrees
with the fixed-table event.
[`Rsa39ByteFoldEquiv.lean`](../lean/Rsa39ByteFoldEquiv.lean) now proves that
the manual left-to-right base-256 fold is exactly a bijection from an ordered
byte block to a raw integer. The proof includes the source-style `BitVec 8`
fold, 129-byte candidate and both 128-byte witness mask sizes, and exact
uniform-event transfer under that bijection. It also proves the source's
`(bit_length + 7) / 8` formula gives 129 candidate bytes and 128 witness
bytes throughout the allowed witness range. [`Rsa39ByteChunks.lean`](../lean/Rsa39ByteChunks.lean)
proves that the 256 consecutive width-byte attempts after an offset use
precisely byte `offset + coordinate + width * attempt`.
[`Rsa39SourceRawTable.lean`](../lean/Rsa39SourceRawTable.lean) composes these
equivalences and transfers any finite uniform byte-block event to its
raw-word-table event; its explicit per-attempt formula is the source-style
left-to-right fold of exactly those addressed bytes. [`Rsa39SourceRawLaw.lean`](../lean/Rsa39SourceRawLaw.lean)
derives that table law directly from IID OS bytes at a fixed offset, then
proves a bound for any finite adaptive selection whose offset and width are
prefix-determined. These are mathematical models of the manual Python/C#
loops; the unproved step is still the source execution trace's correspondence
to the model, including the prefix property of adaptive call choices and
every abort.
[`Rsa39SourceCursor.lean`](../lean/Rsa39SourceCursor.lean) models the actual
256-attempt sequential loop with a byte cursor. It proves that both the
outcome and cursor depend only on the bytes the call could read, that the
cursor stays within its fixed budget, and that an abort consumes all 256
blocks and occurs exactly when all their masked values reject.
[`Rsa39CursorTable.lean`](../lean/Rsa39CursorTable.lean) identifies this
abort with the 256-word raw table event despite successful calls stopping
early. [`Rsa39CursorFraction.lean`](../lean/Rsa39CursorFraction.lean) transfers
the general upper-half rejection count to that exact event.
[`Rsa39CursorOsLaw.lean`](../lean/Rsa39CursorOsLaw.lean) proves a fixed call's
abort chance is at most `2^-256` from IID OS bytes and proves the same bound
for a finite adaptive choice under an explicit prefix-determined-choice
premise. The nested RSA execution must still provide that premise for each
actual candidate, witness, pair retry and `FromPrimes` recheck, and attribute
each abort to its indexed call.
[`Rsa39AdaptiveCursorTrace.lean`](../lean/Rsa39AdaptiveCursorTrace.lean)
proves a stronger causality statement: a completed sampler call can be
reproduced from only the bytes it actually consumed, even when it accepted
early. For any deterministic controller choosing later call parameters from
earlier results, the entire run state is prefix-determined; each observed
next-call descriptor is a measurable cylinder event over bytes before its
starting cursor. A source-specific controller still has to encode the RSA
candidate, Miller–Rabin witness, pair and recheck control flow and attach
those call descriptors to the existing numbered fault slots.
[`Rsa39CandidateController.lean`](../lean/Rsa39CandidateController.lean)
instantiates that controller for one default 1024-bit prime candidate. It
uses the source's forced-bit candidate expression and e=3/small-divisor
screens, reads one 129-byte candidate word, then requests at most 80 lazy
128-byte witness draws. An abstract deterministic witness-report function
controls early rejection; proving its Miller–Rabin arithmetic and strong-liar
law belongs to Round 04c. Each realized call is tagged with the repository's
`CallSlot`: ordinal zero is the candidate, ordinals one through eighty are
witnesses. Lean proves that the tag maps to its existing `candidateCallIndex`
and that the tagged call is a measurable past-byte event.
[`Rsa39PrimeController.lean`](../lean/Rsa39PrimeController.lean) now folds a
flat call-result history into the source's `2^17` candidate trials. Failed
screens and rejected witnesses advance to the next candidate; 80 accepted
witness reports finish the search; a sampler `none` aborts. It proves an
outer abort implies an actual nested sampler `none`, while reaching the
candidate cap merely stops further calls. Every candidate and witness draw
is assigned its `CallSlot` and `candidateCallIndex`, and its realized tag is
prefix-determined. The witness verdict is still an abstract deterministic
function.
[`Rsa39KeyController.lean`](../lean/Rsa39KeyController.lean) now composes two
prime searches, up to 256 pair rounds and both 80-witness `FromPrimes`
rechecks. Its pair acceptance is proved equivalent to the earlier
`pairGood` model, and every emitted candidate, witness or recheck call has
one of the exact raw-space, mask and upper-half parameters required by the
`2^-256` OS-byte theorem. Its tagged call is a measurable past-byte event.
[`Rsa39ExecutionOrder.lean`](../lean/Rsa39ExecutionOrder.lean) proves that
the actual interpreter visits each potential slot at most once and makes
fewer than `2^34` entropy calls. [`Rsa39ObservedAbort.lean`](../lean/Rsa39ObservedAbort.lean)
attributes each real sampler exhaustion to its unique slot, while
[`Rsa39PartialStop.lean`](../lean/Rsa39PartialStop.lean) and
[`Rsa39SlotSelector.lean`](../lean/Rsa39SlotSelector.lean) derive the
optional adaptive per-slot `≤2^-256` law and the complete source sampler
union `≤2^-222` from independent uniform OS bytes. All focused Lean
audits pass under `-M 2048`.
[`Rsa39MillerRabinSource.lean`](../lean/Rsa39MillerRabinSource.lean) now
proves the modular-square early-exit loop equivalent to the canonical strong
probable-prime predicate on each sampled base. Its modular exponentiation
uses the already proved manual arithmetic in `ModularArithmetic`.
[`Rsa39WitnessTable.lean`](../lean/Rsa39WitnessTable.lean) proves that a
quarter bound on the exact passing-base count yields at most `4^-80` for a
fixed uniform 80-witness table. It also proves that Rabin's published
full-range `1..n-1` quarter premise implies the source's `2..n-2` quarter
bound: base 1 is always a liar and its removal more than compensates for the
smaller denominator. [`Rsa39MillerRabinHost.lean`](../lean/Rsa39MillerRabinHost.lean)
ties a sampled witness and the prime controller's found branch to the
canonical predicate. The Rabin/Monier cardinal theorem remains a named
premise, not a Lean-proved group theorem.
[`Rsa39PrimeWitnessCompleteness.lean`](../lean/Rsa39PrimeWitnessCompleteness.lean)
proves the other direction from Fermat's theorem and a general integral-domain
square-chain lemma: every nonzero base passes for a genuine prime. The host
bridge proves eligible primes pass the deterministic screen and reach
`.found` after 80 successfully sampled witnesses. `Rsa39FirstAcceptedLabel`
counts the bounded rejection sampler's first accepted masked value and proves
uniform accepted residue labels. `Rsa39CursorOutput` identifies that value
with the exact source byte cursor. `Rsa39CursorOutputLaw` proves the fixed and
adaptively selected one-witness passing probability is at most `1/4` under
IID OS bytes and the named Rabin/Monier premise. `Rsa39StoppedRelative` and
`Rsa39WitnessPrefixTail` give a relative stopped-prefix law and conditional
80-witness tail at most `2^-160`. `Rsa39SourceWitnessStep` additionally
identifies the bounded-sampler event with the actual prime-phase continuation
or eightieth `.found` transition, and transfers the fixed and adaptive
one-call bounds to that transition. The prime/key controller still must
establish the candidate-wide passing-prefix trace equalities and whole-report
failure event, including sampler aborts.
`Rsa39KeyPhasePrefix` proves a selected source slot, together with any
predicate of the key phase at that call, is determined by OS bytes before the
slot's cursor. This covers the phase, candidate word and prior witness count
as per-call prefix facts; the 80-step assembly remains open.
`Rsa39OptionalRelative` and `Rsa39OptionalWitness` prove the source witness
bound remains relative to the mass of an earlier passing prefix even when
the selected call is absent. `Rsa39OptionalWitnessPrefixTail` then gives the
80-step `2^-160` tail for optional source-phase transitions under explicit
controller event equalities. The whole-controller trace still must supply
those equalities before the fresh-key claim closes.
`Rsa39KeyWitnessTransition` proves the local source-controller equality
behind the nonfinal next-call event for both prime searches, including the
variable byte cursor. It separately proves the eightieth successful witness
changes controller phase, and records both recheck transitions. It now also
proves a passing nonfinal witness yields the next finite selected slot at
exactly the next source step and the actual consumed-byte cursor. The 80-step
indexed event assembly and final wrong-report event are still open.
`Rsa39WitnessLog` proves a reported prime has 80 passing sample results
contiguously after its candidate word in the actual prime-search answer
sequence. `Rsa39KeyWitnessLog` projects exactly to the source key controller
and proves a reported key carries two such 80-witness passing segments in
the full key-generation answer list through both prime searches, pair
selection and rechecks; both candidate words passed the source screen.
`Rsa39KeyWitnessSlots` proves exact finite slot, step and byte-cursor
selection for any live logged witness prefix in either prime search, and
proves that a passing nonfinal sample advances one source step, one witness
ordinal and exactly the bytes its bounded sampler consumed. `Rsa39WitnessRun`
assembles 80 selected slots and their final phase transition when actual
sampler results are supplied. `Rsa39WitnessOrigin` finds each reported run's
historical source start, while `Rsa39AnswerPrefix` and `Rsa39AnswerSegment`
prove its 80 answers are consecutive actual sampler results.
`Rsa39ReportedWitnessRun` consequently derives both 80-slot source traces,
including live round/trial bounds and exact byte cursors, from a reported key.
`Rsa39PairReadyTrace` proves that key passed the distinct/full-width source
test. The adaptive indexed-event union and false-prime bound remain open;
these deterministic certificates alone do not establish the fresh-key
failure probability.
`Rsa39ReportedPassingSlots` proves a false-prime report includes a composite
factor's actual 80 selected passing calls. `Rsa39PassingPrefixEvent` matches
their next-prefix event to the source transition. `Rsa39SelectedSlotOrder`
and `Rsa39PassingPrefixCausal` prove the required past-byte fibers and give
`≤2^-160` for one fixed candidate and word under the published quarter
premise. `Rsa39QuarterSelected` and `Rsa39QuarterPrefixLaw` mix over the
adaptively selected word at no extra factor; `Rsa39FalsePrimeUnion` takes
the `2^26` candidate-slot union and proves a false-prime report at any
observation time has probability `≤2^-134`. This remains conditional on
IID uniform OS bytes and the named Rabin/Monier strong-liar quarter premise.
Abort and whole-source failure accounting are now proved in
[`Rsa39AllAbortCoverage.lean`](../lean/Rsa39AllAbortCoverage.lean) and
[`Rsa39SourceTotalFailure.lean`](../lean/Rsa39SourceTotalFailure.lean).
Every actual stopped state is found, aborted, prime-capped or pair-capped;
no live-counter overflow or nested terminal state is silently treated as
success. A wrong key OR no key after the finite source-call budget is
covered by one composite event, sampler fault, prime cap or full
rejected-pair history. Under IID uniform OS bytes, the named published theta
estimate and the explicit strong-liar quarter count, their total bound is
`2^-134 + 2^-222 + 2^-183 + 2^-160 < 2^-128`. This is a source probability
theorem, not an exhaustive entropy-fixture replay. The quarter count is now
proved in `Rsa39StrongMonier` and `Rsa39StrongQuarter` from exact unit-group
roots and complete prime-power CRT. `Rsa39SourceGuarantee` instantiates this
source theorem without the strong-liar premise. Its remaining assumptions
are IID uniform OS bytes and the named published theta estimate, for the
default fresh 2048-bit e=3 generator. The full wrong-key OR no-key bound
includes prime/pair exhaustion and all sampler/recheck aborts. A failed
search raises an exception and is included in that bound.
The repository's challenge runners use fixed,
independently generated RSA fixtures, so routine verification does not depend
on fresh prime-search luck.

The Python/C# reliability helpers compute Miller-Rabin rounds for a declared
maximum test count and a *separate* false-prime allowance. For example,
`2^27` candidate tests at 80 independent uniform bases per composite give the
simple union bound `2^27 * 4^-80 = 2^-133`. The Challenge 39 Lean theorem uses
its sharper adaptive bound and separately accounts for sampler, prime-search
and pair-search exhaustion before asserting `<2^-128` for the whole run. The
fixed Challenge 48 certificate route spends zero probability on primality.

PARI/GP is a useful certificate producer, but the solution does not depend
on calling GP at runtime. Its documented `isprime` first screens with
Baillie–PSW, then proves survivors by a suitable p−1 test, APR-CL (typically
below 1,500 bits), or ECPP. Its `ispseudoprime` alone is not a proof. See the
[PARI/GP primality documentation](https://pari.math.u-bordeaux.fr/dochtml/html-stable/Arithmetic_functions.html)
and [FAQ](https://pari.math.u-bordeaux.fr/faq.html). The Python and C#
`PrimalityCertificate` implementations instead check complete recursive Lucas
factor trees using integer multiplication, modular powers and gcd. The fixed
Challenge 48 primes have such certificates, which Lean also checks; their
primality has zero statistical failure. Fresh 2048-bit RSA generation keeps
the faster randomized Miller–Rabin route. Its 80-witness false-acceptance
allowance is only one term in the proved Challenge 39 whole-run bound; witness
sampling, prime/pair search exhaustion and aborts are counted separately.
Reimplementing APR-CL, ECPP or AKS in both hosts is unnecessary for this route.
For an independent exact reference, both hosts now expose an optional
`gp -q -f` adapter that calls `isprime(n,0)` for supplied Challenge 39 RSA
factors. This removes false-prime acceptance for a completed GP call, but a
missing GP installation, timeout or process failure is an operational failure;
it does **not** by itself prove a `2^-128` whole-challenge completion bound.
The default fresh-key path retains the Lean-budgeted 80-witness Miller–Rabin
search, while the fixed Challenge 48 path uses the exact recursive Lucas
certificate checked in Python, C# and Lean. GP is not installed in the
current development environment, so the host protocol tests use a controlled
process response and the real-GP smoke test is conditional on installation.

For Challenge 59's published curve orders, Lean independently proves the
128-bit field modulus and every selected order component prime using recursive
Lucas certificates. This removes primality uncertainty from those fixed
mathematical premises. The general Python and C# order-certificate search still
uses Miller–Rabin for arbitrary input factors.

## Rejection sampling and PKCS#1 padding

Uniform integer sampling permits at most 256 rejected draws. A correct OS
entropy source has rejection probability below one half per draw, making an
all-rejected run at most `2^-256`. The production and fixture entropy APIs use
the same visible bounded sampler in both Python and C#; exhaustion raises rather
than falling back to a biased value.

PKCS#1 v1.5 encryption padding needs nonzero random bytes. Each byte slot uses
17 draws before failing. For at most 255 requested slots, the union bound is

```text
255 / 256^17 < 2^-128.
```

Lean proves this exact inequality. Padding code never substitutes zero or
returns a short block when the draw budget is exhausted.

## Statistical attacks

Challenge 11's oracle chooses a new mode for each call, as specified by the
[official challenge](https://cryptopals.com/sets/2/challenges/11). Repeated
queries therefore cannot amplify a decision about one call. A single probe
contains 64 `A` bytes followed by 64 `B` bytes. For every allowed 5–10-byte
prefix, ciphertext block 4 encrypts a mixture of `A` and `B`, while blocks
5–7 contain only `B`. ECB makes blocks 5–7 equal and block 4 different. In
CBC, if blocks 5 and 6 are equal, AES injectivity forces the preceding block
4 to equal them. Lean proves both implications, the exact prefix alignment,
and AES injectivity from its round model. The classifier's wrong-answer
probability is therefore **zero in the modeled oracle**, for every key, IV,
prefix content and suffix. This avoids a block-cipher pseudorandomness
assumption for this challenge; compiler/runtime refinement remains outside
the Lean proof scope.

The noisy timing attacks return a tag only after the service accepts the whole
tag. Noise may cause the bounded estimator to fail, but final verification
prevents an incorrect tag from being returned. For the deterministic Challenge
32 fixture, the two-attempt cap is 2,662,402 queries; Python and C# both
accept the Lean-certified HMAC tag at query 632,372 with identical query hashes
and 19 median rows. The manual routes generate the entire fixture stream with
handwritten SHA-256. Lean checks 37 of 158,094 noise blocks and 515 of 39,398
attacker blocks, including their final consumed prefixes. It proves both
observed rejection branches and the recorded median-row winners. The first,
second and final attacker shuffle windows each have a kernel-checked complete
256-candidate order and 255 accepted sampler draws. A composed Lean theorem
checks the first two shuffles on one full counter stream, advancing its byte
offset from 0 to 1,020 to 2,040 without rejection or exhaustion. The final
window's 26th control byte is the true tag byte `0x2e`, but
its starting offset is still a host-replay premise until the intervening
draw schedule is certified.
The complete seed-to-transcript calculation is retained as a Python/C#
regression, not a Lean proof gate. The modeled random-noise probability
bound and algorithmic host correspondence are closed in
[Round 03c](REMAINING_GAPS.md), under its stated virtual timing and OS-word
model. Literal Lean replay of all 197,492 SHA-256 blocks is unnecessary.

The algorithm-level refinement is now closed. The Python and C# loops use
Fisher–Yates swaps with each bounded draw in `0..index`; Lean proves the
source-shaped array swap preserves a permutation, that the resulting byte
order contains every candidate once, and that each rejected paired round
appends one observation per candidate. Consequently 1,025 rounds fill each
score list with exactly 1,025 observations. Lean also proves the two sorting
routes choose the same median, ties retain the first incumbent, accepted
full-length tags are exact, and the one-pass query cap. Both host routes pass
synthetic early-acceptance, rejection, exact-prefix, and three distinct
shuffle-pattern checks. The distributional failure bound is now closed in
[Round 03c](REMAINING_GAPS.md).

An implemented statistical variant uses 1,025 paired samples per candidate
and one attempt, with at most 10,496,001 timing queries. The full modeled
`2^-128` guarantee is Lean-proved in the later source-level theorems listed in
[Round 03c](REMAINING_GAPS.md). Assume independent uniform
jitter in `[-4000, 4000]` for each
measurement and independent positive `40000`-microsecond outliers with
probability `1/19`. The fixture's drift grows by `3` microseconds between
the candidate and control measurements, so the paired difference includes
`-3`. Its noise probability at most `-2500` is exactly
`2025320006/7703258787 < 27/100`; its probability at least `2500` is
`673914677/2567752929`, which is smaller.
Both fractions are now derived in Lean from an explicit finite sample
space of 23,109,776,361 equally likely jitter/outlier pairs: the lower
bad event contains exactly 6,075,960,018 pairs and the upper event exactly
6,065,232,093 pairs.
A median
can leave the plus/minus-2499 interval only if at least half of its 1,025
samples fall in one tail. Hoeffding would then bound the union of two tails
across all `20 x 256` candidate scores by
`10240 x exp(-2 x 1025 x (23/100)^2) < 2^-129`. The configured
10,496,001-query route makes at most 26,219,502 bounded uniform-sampler
calls. Its certified route uses one 192-bit word per call; assigning each a
`2^-179` rejection bound contributes less than
`2^-129`. Lean proves these numerical envelopes sum to at most `2^-128`.
An independent finite-binomial argument in
[`Timing32BinomialTail.lean`](../lean/Timing32BinomialTail.lean) proves
each 1,025-sample majority tail is below `2^-143` at the **exact** one-pair
probabilities. Its 5,120-score, two-tail union plus sampler allocation is
below `2^-128`. [`Timing32BinomialBridge.lean`](../lean/Timing32BinomialBridge.lean)
connects those parameters to the finite jitter/outlier event counts. The
[`Timing32BinomialLaw.lean`](../lean/Timing32BinomialLaw.lean) now identifies
the majority event with the corresponding binomial probability and transfers
its bound through an explicit Bernoulli product law for the 1,025 bad-sample
indicators. Later Round 03c theorems establish that the source's independent
bounded draws induce this product law, including the source candidate order
and rejection-sampler exhaustion.
[`Timing32MedianBridge.lean`](../lean/Timing32MedianBridge.lean) proves that
at most 512 observations in either tail give the score gap needed for full-tag
recovery within the configured query cap. [`Timing32EventBudget.lean`](../lean/Timing32EventBudget.lean)
proves the finite union bound for all 5,120 scores and sampler exhaustion,
conditional on explicit per-event laws and inclusion of every operational
failure in that union.
The reference bounded 32-bit rejection sampler has a separate finite proof:
[`Timing32UniformWord.lean`](../lean/Timing32UniformWord.lean) counts its
rejected words, proves that rejection is at most one half for every configured
bound, and proves each accepted residue has exactly the same frequency.
[`Timing32SamplerExhaustion.lean`](../lean/Timing32SamplerExhaustion.lean)
identifies the source-shaped 256-attempt exhaustion event and bounds it by
`2^-256` under independent uniform word laws. The certified route uses
[`Timing32WideWord.lean`](../lean/Timing32WideWord.lean): the 192-bit rejection
interval has exactly `2^192 mod bound` words, each accepted residue occurs
equally often, and C#'s three-limb reduction equals whole-word modulo. For
every used bound at most 8,001, rejection is at most `2^-179`. Python/C#
exercise both standard and handwritten big-endian parsing at the accepted
endpoint and rejected interval. [`Timing32WideBytes.lean`](../lean/Timing32WideBytes.lean)
proves the handwritten byte fold's 192-bit range and its exact equivalence to
the C# three-limb representation.
[`Timing32FullSchedule.lean`](../lean/Timing32FullSchedule.lean) maps the
complete one-pass loop to flat noise and shuffle draw indices, including the
final verifier. [`Timing32WideProduct.lean`](../lean/Timing32WideProduct.lean)
proves that under independent uniform 192-bit word laws, every finite event
of accepted bounded outputs has at most its ideal uniform-table probability.
This uses exact per-residue and finite-event product laws, with rejection
accounted for separately. [`Timing32SourceCursors.lean`](../lean/Timing32SourceCursors.lean)
models the source's early-stop and final-verifier draw cursors and proves the
8,001/19 noise and descending shuffle bounds fit 26,219,502 word calls.
[`Timing32SourceDistribution.lean`](../lean/Timing32SourceDistribution.lean)
instantiates the accepted-table theorem at those bounds and proves that the
union of all source-schedule sampler rejections is below `2^-129` under
uniform 192-bit word laws. Python/C# reference and manual trace tests confirm
the same bounds at early candidate, early control, round-end, and final-verifier
stops. [`Timing32SourcePair.lean`](../lean/Timing32SourcePair.lean) identifies
each source jitter/outlier quadruple and the three-microsecond paired drift
with the finite one-pair lower/upper tail events; it proves distinct loop
coordinates use distinct noise draws. [`Timing32PairBridge.lean`](../lean/Timing32PairBridge.lean)
gives an equivalence between typed four-draw atoms and the exact finite pair
space, together with a uniform atom-event formula. The lower/upper event
preimage card identities are supplied by the later `Timing32SourceAtomLaw`
and `Timing32PairBridge` proofs; the finite tail counts are no longer
external facts on this route.
[`Timing32SourceProduct.lean`](../lean/Timing32SourceProduct.lean)
shows the ideal dependent residue table is a product measure with the exact
uniform coordinate marginals and proves independence across every potential
candidate/control noise word. It also proves the full 1,025-round product law
for any fixed candidate slot sequence.
[`Timing32ShuffleNoiseLaw.lean`](../lean/Timing32ShuffleNoiseLaw.lean)
proves by a finite table bijection that relabeling independent uniform slot
noise by any fixed sequence of 1,025 candidate permutations preserves every
event count; even an uneven independent distribution over shuffle orders
cannot bias those counts. [`Timing32SourceShuffleNoise.lean`](../lean/Timing32SourceShuffleNoise.lean)
constructs the required slot-to-byte equivalence from the source-shaped
Fisher–Yates invariant. [`Timing32ShuffleUniform.lean`](../lean/Timing32ShuffleUniform.lean)
upgrades the finite bijection to an exact fixed-order event probability;
[`Timing32SourceOrder.lean`](../lean/Timing32SourceOrder.lean) applies it to
the actual 255 descending bounded draws per source round. Independently,
[`Timing32SourceStreams.lean`](../lean/Timing32SourceStreams.lean) proves the
complete ideal noise and shuffle streams have uniform product marginals,
are independent, and have their joint product law.
[`Timing32SourcePrefix.lean`](../lean/Timing32SourcePrefix.lean) proves that
any consumed-prefix sampler rejection, including a fault partway through a
shuffle or timing measurement, is contained in the full-schedule rejection
event and remains below `2^-129`. Python/C# manual and reference routes
exercise actual rejection at those three boundaries. The later
`Timing32SourceRoundAtoms`, `Timing32SourceShuffleMix`,
`Timing32SourceDecision` and `Timing32SourceScoreFold` proofs turn source
noise coordinates into the uniform per-slot pair table, combine the random
source order into each candidate's 1,025-pair score law, and refine the host
branches to the cursor model. The 5,000-microsecond signal exceeds twice the
2,499-microsecond median error. The completed modeled proof covers exact
verifier/early acceptance, the certified sampler's single-draw rejection
event, and the source's chosen configuration. Measured network timing does
not automatically satisfy the
stated independence or distribution assumptions.

For Challenge 56, the current full-cookie route is the exact score-moment
selector in Python and C#. Lean proves that calibration rejection, wrong
recovery, or no certificate has probability at most `3·2^-130 < 2^-128`
under the explicitly assumed `H_RC4` uniform-key output-law interior. A
separate predeclared `2^39`-key test has a `2^-130` false-certification bound
and completed after the fresh attack; its independently verified checkpoint
and result are committed in `data/rc4_empirical_2p39/`. Its possible rejection is not inside
the unconditional pass-and-failure theorem. The older estimators below are
documented comparisons; [RC4_REMEDIATION.md](RC4_REMEDIATION.md) states the
adopted event and its empirical boundary.

Challenge 56 exposes a real RC4 sampler and a conditional Hoeffding calculator.
The [RC4 bias paper](https://www.isg.rhul.ac.uk/tls/RC4biases.pdf) reports
several biased values at both `z16` and `z32`, so the old assumption that every
competitor has probability at most `1/256` is unsupported. The old
**102,050,272,694 samples per alignment** omitted the independent calibration
histograms and relied on floating-point logarithms; it is not a whole-cookie
budget. For an *assumed* exact gap of `7/160000`, the corrected conditional
**mode-only candidate** budget is 147,330,612,245 samples per alignment. It counts 30 cookie and
two calibration histograms, each with 255 competitors, then uses the exact
integer inequality `n·7² ≥ 2(128+13)·160000²` because
`32·255 = 8160 ≤ 2¹³`. Lean checks the budget and that one fewer sample fails
this inequality. The larger figure deliberately uses the conservative
`e^-x ≤ 2^-x` step and exact rational arithmetic in place of a rounded
natural logarithm. It bounds the chance of choosing a wrong mode without
requiring the empirical certificate to pass. For the solver that returns a
recovery only after certification, the new conservative **total-failure**
planning budget is **626,938,866,939 samples per alignment** under the same
assumed gap. The exact formula uses `M = histograms × 256 × 255`,
`e = 128 + 1 + ceil(log₂ M)`, and
`n = ceil((8e·denominator² + 4·numerator·denominator)/numerator²)`.
With `margin = floor(n·numerator/(2·denominator))`, the two 129-bit tails
fit into one `2^-128` allowance. When a gap is supplied, Python and C# require
this planned margin in addition to the empirical confidence test. Lean proves
the exact ceiling formula and both integer and real margin inequalities for
every positive rational gap, then checks the 30-byte instance. Neither the
paper nor this project establishes that RC4 has
the assumed gap, so this is still not an unconditional completion guarantee.
Both implementations recover a 17-byte test secret and the full 30-byte
cookie with a fixed-key,
point-mass fixture whose probability gap is exactly one. This verifies the
alignment and certification path, without establishing a gap for random keys.
Both implementations retain the exact budget even when it exceeds a signed
64-bit integer; a run's sample-count parameter remains bounded by the runtime.

The alternate all-bin likelihood estimator is now implemented in Python and
C# as an explicitly **uncertified candidate** route. It scores all 256
XOR-shifted histogram bins, as in the primary paper, with one calibration
pseudocount per bin. Lean proves the ideal score-shift identities, winner
selection under strict separation, and the indistinguishability caused by an
XOR-shift-invariant keystream distribution. Both hosts also contain a manual
exact integer-product reference, and Lean proves its score identities and
ideal real-log equivalence. `RC4Affinity.lean` now proves the idealized
independent-sample wrong-likelihood probability is at most the XOR-shift
affinity raised to the sample count, with zero-probability bins and ties
included; it proves strict affinity separation exactly when a byte
probability differs under that shift. It sums all 7,650 byte/rival masses
and proves that `7650 × a^n ≤ 2^-128` suffices when every actual affinity is
at most `a`. `RC4AffinityJoint.lean` proves a wrong ideal maximum-likelihood
cookie is contained in that union and preserves the bound for joint
experiments whose byte positions may be correlated. Calibration uncertainty, host
floating-point effects, and an actual RC4 separation bound are not yet
included in a total-failure theorem; see [RC4_BIAS_AUDIT.md](RC4_BIAS_AUDIT.md).

The supplemental exact integer cross-correlation route avoids floating-point
ranking. `RC4BinConcentration.lean` proves a two-sided `2 exp(-2nε²)` bin
tail; `RC4CorrelationMeasure.lean` combines all 8,192 bins without assuming
independence between cookie positions. `RC4SampledRecovery.lean` connects
the 17-run histogram arrays and exact uniform-key RC4 byte law to a
conditional whole-cookie `2^-128` wrong-output theorem. Its premises are
independent uniform 16-byte key draws within each run, a quantitative gap
for the actual z16/z32 distributions, and the numerical sample-budget
inequality. The latter two and finite-run exhaustion remain open, so the
host route does not yet meet the total-failure contract.

For a *supplied exact* minimum correlation gap `a/d`, Lean proves the
conservative count `floor(4544 d²/a²) + 1` per run suffices for the
`2^-128` wrong-output allowance; both hosts calculate the same value with
integer arithmetic. No such actual RC4 gap has been established, and this
bound does not account for running out of time, memory, or sample-counter
range during all 17 runs.

An exact observed-margin check now offers a gap-free **false-certificate**
bound for the correlation route. For radius `a/d`, the hosts require
`n a² ≥ 71 d²` and every winner's integer score to exceed every rival by
strictly more than `4 a n²/d`. Lean proves the normalized-score bridge and
that a certified wrong 30-byte output has probability at most `2^-128`
under the 8,192-bin fresh-sample model. The quantitative actual-key gap is
still needed to bound **no certificate by the query cap**, so this is not yet
a total-failure guarantee without a proved actual-key gap. The exact 17-run
instantiation and integer-score correspondence are described next; remaining
Python/C# loop-refinement details still need audit.

The 17-run instantiation and exact integer-score bridge are now proved in
`RC4HostCertificate.lean`. If the actual minimum RC4 correlation gap is at
least `a/d`, the radius `a/(16d)` and
`floor(18176 d²/a²)+1` samples per run make **wrong output or no certificate**
jointly at most `2^-128`. This uses one bad-bin event for both failure modes.
Python and C# implement the same integer budget; C# rejects a run whose
oracle query counter would overflow. The actual z16/z32 uniform-key gap is
still unproved. A separate fixed-reference full-cookie run completed all
16,271,766,400 planned queries and recovered the fixture; this does not
establish the actual-law gap or the published table's sampling provenance.

The authors' published `2^45`-key count table provides a separate empirical
check, reproducible with `scripts/inspect_rc4_reference.py`. Its 512 selected
z16/z32 counts show a mode margin at least `2608348203/2^45` after a
conservative 512-bin, `2^-130` confidence radius, **if** the published keys
were independent and uniform. Applying the existing 129-bit conditional mode
budget to that value would cost 3,711,921,215,311 sampling calls plus one
length-probe call. Lean checks
the observed count totals/margins, composes their concrete accuracy-to-gap
implications, and proves a `2^-130` 512-bin union bound for a predeclared
fresh sample of independent uniform 128-bit keys. Both output bytes may
come from each key. The event that such a sample matches the published
table while the claimed population separation is false has that same
bound. The external table's provenance as an actual predeclared random
sample remains a trust premise. This empirical evidence does not substitute for a proved actual-key
gap in the total-failure theorem.

The all-bin Challenge 56 route now has a sharper conditional ledger entry.
`RC4ReferenceSelectiveCalibration.lean` bounds false acceptance of a
fresh observed count cap without assuming historical-table accuracy;
`RC4ReferenceSelectiveJoint.lean` allocates `2^-130 + 2^-129` to an
accepted wrong cookie or missing margin certificate. The computable
integer count/mode/XOR guard and first-maximum selection are reflected
in `RC4ReferenceObservableGuard.lean` and in Python/C# checks.
`RC4ReferencePopulationInterior.lean` names exact true-law bounds on
all bins, mode gaps, and XOR distances; **if** the uniform-key RC4 law
satisfies them, fresh guard rejection is at most `2^-130`.
`RC4ReferenceTotalInterior.lean` combines the disjoint events into a
total `2^-128` bound for the modeled 30-byte attack. The exact RC4-law
interior premise has not been proved, and the live host experiment uses
the published fixed table rather than this fresh-calibration model.

`RC4ModeHost.lean` now closes the *modeled* 17-run route under that explicit
population-gap premise. It maps the 30 ciphertext and two calibration
histograms to the shared fresh-key runs, proves finite histogram counts equal
the range counts in the concentration theorem, derives every slot's exact
uniform-key byte law, and shows that its `Option` output is the correct
30-byte cookie except with probability at most `2^-128`, counting both an
incorrect output and no certificate. This does not establish the actual
RC4 gap or prove that Python/C# certificate control flow refines that model.

`RC4ModeCertificate.lean` narrows that source-to-model boundary: its
first-maximum/runner-up scan, 150-exponent squared-margin test, planned
margin, and XOR with the *measured* calibration modes match the host
algorithm mathematically. At the chosen sample count its Boolean
acceptance guard is proved equivalent to the fixed-margin guard, and its
calibrated cookie output inherits the conditional `2^-128` total bound.
Python/.NET execution semantics and the operating-system entropy law are
still external to Lean.

The mode-based solver calibrates both keystream positions using independent fresh
keys, collects ciphertext histograms from the oracle, and can certify the
empirical top mode of every histogram without assuming a gap. For a fixed
sample count `n`, it compares the winner with all 255 competitors and requires
`margin² ≥ 2n(129 + ceil(log₂ M))`, where `M` counts all 256×255 ordered pairs
across all cookie and calibration histograms. Hoeffding gives each false
ordering probability at most `exp(-margin²/(2n)) ≤ 2^-(129+ceil(log₂ M))`;
the union bound makes an incorrect *certified* recovery at most `2^-129`.
Lean now proves the byte-indicator expectation identity, the exact integer
histogram difference, Mathlib's Hoeffding bound for independent fresh-byte
samples, coverage of each wrong certified winner by an ordered comparison,
and the 2,088,960-event union. It proves that the same integer margin
inequality used by the executables implies certified-error probability at
most `2^-129` under that sample model, without a strict bias-gap premise.
Separately, Lean proves a conditional margin-shortfall bound for all
`32 × 255 = 8,160` true-mode/rival comparisons when each true mode has a
specified positive probability gap. This supplies the statistical ingredient
for bounding the chance of returning no answer. A combined Lean theorem
allocates `2^-129` to each tail and proves total failure at most `2^-128`,
conditional on a strict gap, independent samples, and the stated connection
between the concrete certificate and true histogram margins. The Lean proof
derives that connection for a maximal winner and a fixed-margin certificate;
the exact budget formula is then substituted into this theorem. A further
Lean module implements the finite byte scan, proves that its winner is
maximal, and shows its executable Boolean certificate has the same meaning.
Lean also proves that the finite 256-bin increment loop equals the exact
sample count, that both calibration modes cancel from all 30 cookie bytes,
and that a wrong recovered byte implies a wrong measured mode. Its
conditional `2^-128` theorem therefore bounds the actual cookie value in
the Lean counting-loop model. Python/C# source refinement and the sampler
distribution remain open. The actual RC4 gap also
remains unproved.
The Lean RC4 KSA/PRGA model maintains a permutation by construction; its
32-byte 128-bit-key stream passes the [RFC 6229](https://www.rfc-editor.org/info/rfc6229/)
vector as an executable check. Lean proves stream/position correspondence,
exact XOR translation of ciphertext probabilities, and that deterministic
RC4 output preserves independence when source keys are independent. The
RFC-vector check is executable evidence, not a kernel proof of that concrete
output. The actual OS key generator and Python/C# estimator have not been
refined to the Lean model, so this is not yet an end-to-end theorem about
those runs.
Both executables expose an uncertified guess only as `candidate`; `recovered`
is populated only when every histogram passes the fixed-sample certificate.
Without a proved RC4 gap, it does not bound the chance that the margin test
fails and no answer is returned. The default solver has zero samples and
reports no recovered plaintext. No full empirical certificate has yet been
collected.
The paper's recovery analysis uses fuller byte-distribution information;
the current mode-only estimator is not that maximum-likelihood attack. The
paper also reports several early-byte biases empirically without an analytic
lower bound for the strict mode gap required to prove eventual certification.

## Deterministic and verified searches

The following patterns have zero modeled wrong-answer probability:

- exhaustive finite key/seed searches retain all matching candidates or demand
  uniqueness before selecting one;
- padding, parity and replay-oracle recoveries re-encrypt or strictly unpad the
  final representative;
- DSA nonce recovery reproduces the public key and signature relation;
- timing attacks require final tag acceptance;
- toy-hash, CBC-MAC and MD4 constructions recompute both sides of the claimed
  equality;
- subgroup and invalid-curve attacks verify each tested residue through the
  original MAC oracle; the final completed-scalar checks differ by challenge;
- Pollard-kangaroo fixtures are accepted only when they satisfy both the
  interval congruence and the original group equation. Challenge 58's
  multiplicative and Challenge 60's elliptic wrappers complete an escaped
  bounded walk by deterministic baby-step/giant-step search. Lean proves an
  executable first-match table and giant scan sound and complete in
  multiplicative and additive groups, including early repeats and walk
  updates. For Challenge 58 it also certifies the generator's exact 128-bit
  prime order, both literal vectors' unique bounded logs, and complete
  post-confinement quotient recovery given the correct residue. The seven
  host-selected confinement elements have certified exact prime orders;
  a finite tag scan is proved to return each correct residue if tested subgroup
  points have distinct tags. At most 174,191 wrong comparisons give a
  conditional `2^-128` union budget for uniform 256-bit tags. The seven
  actual scans and CRT now compose with the checked kangaroo or
  deterministic fallback to recover every in-range scalar in Lean; a wrong
  result or exhaustion entails a bad tag. The hosts cap the wild walk at
  5,835,552 steps for the `2^40` and quotient runs, then allocate no more than
  1,048,577 baby entries for fallback. The actual HMAC distribution,
  source-level refinement, and byte-level memory-allocation guarantees remain
  open;
- Challenge 57 now has 32 audited source endpoints covering the actual
  computed factor/seed plan, byte comparison, injective encoding, finite
  incremental scan and generic manual gcd/inverse. The new scan theorem
  needs only absence of a wrong-vs-true tag match. Both fully manual hosts
  recover the official and boundary secrets and perform a final public
  check. The arithmetic budget `268057 / 2^256 < 2^-128` is established,
  and the actual manual CRT fold and full solution-set semantics now have
  audited mathematical proofs. The protocol final-return theorem and actual
  failure-event composition with a complete-derived-tag ideal model remain open. The
  assumption boundary must include SHA-256 key derivation; distinct HMAC
  keys alone do not establish it. See [the remaining composition](SUBGROUP_HOST_REFINEMENT.md);
- the x-only Challenge 60 attack uses a twist MAC transcript to select one
  scalar from the two base-coordinate sign candidates; if its bounded elliptic
  kangaroo escapes, a deterministic baby-step/giant-step search covers the
  interval. Both hosts now cap the optimized wild walk at 1,458,888 steps;
  Lean checks this exact budget. The cap routes a long walk into complete BSGS
  rather than affecting the success claim. Lean proves the square-root search
  width covers every exponent,
  the published base and twist orders unconditionally, and the full x-only
  twist scalar loop against the actual elliptic group. Explicit bounded-memory
  certificates give a valid exact-order probe for each prime factor at input
  `u = 6` and an exact attack-modulus-order probe at input `u = 1000`.
  Both hosts now enumerate at most `p` coordinate residues and explicitly
  report exhaustion; the Lean finite-scan theorem proves that an accepted
  seed at offset four or zero prevents exhaustion in the corresponding
  published search. The literal acceptance Boolean still needs refinement
  to those certified probe predicates.
  Every corresponding host-shaped ladder acceptance
  check is proved. The half-order tag scan recovers the unsigned residue under
  a point-separating tag premise, and 1,418,036 wrong comparisons fit a
  conditional `2^-128` union budget for uniform 256-bit tags. A Lean signed-CRT
  theorem covers the victim scalar modulo the attack modulus for every secret
  and proves the corresponding seven-bit, bit-indexed CRT candidate in the
  128-mask search is correct. The composed bounded-log theorem returns the
  exact quotient and reconstructs every in-range scalar from that candidate.
  A two-lift theorem proves that either square-root choice of the x-only
  public key leads to a tested branch with the correct bounded log.
  Python and C# now handle the all-zero unsigned-residue singleton that occurs
  when a valid scalar is a multiple of the attack modulus. The actual HMAC
  distribution, Python/C# source refinement, host CRT and dictionary control flow,
  and memory exhaustion remain open;
- lattice recovery reproduces the public key and every selected signature.
  The Challenge 62 fixed fixture has a deterministic 15,417-operation Lean
  row replay and a proved first-match extractor: every canonical candidate
  accepted by the published prime-order public-key check is the true key.
  The host LLL branch schedule is compared with the receipt by Python/C#
  execution; its literal source refinement and arbitrary-input success are
  separate open obligations;
- GCM root candidates are checked against an independent transcript, while the
  recovered `H` and every claimed forgery are checked by the manual GCM
  authenticator. The generic polynomial factorizer now has deterministic
  square-free, distinct-degree and equal-degree phases; its final trace-basis
  split is finite and complete under the stated field/CRT mathematics. Lean
  proves the executable field trace and the modular polynomial trace
  separate any two distinct roots with one of the exact 128 basis seeds,
  and that one gcd has strictly intermediate degree, exactly matching the
  splitters' finite-search success condition. The source-shaped word
  factorization model is proved, and the hosts check reconstruction, monic
  irreducible factors and positive multiplicities. Lean proves any such
  certified factor list retains the true key as a two-word linear factor.
  Literal host validator/byte representation refinement and finite resource
  accounting remain open;
- the truncated-GCM solver selects `r+1` tweak directions with independent
  public rank effects when `r` tag bits remain, then enumerates their
  Gray-code combinations. Every nonzero combination advances key-equation
  rank, and rank-nullity guarantees an accepted combination in that one
  window within 131,071 queries. Lean proves the abstract rank criterion,
  the independent-window progress theorem and a conditional bound of
  `127 × 131,071 + 1 = 16,646,018` total queries, including the final
  zero-versus-nonzero probe. Python and C# reached rank 127 in 74 rounds
  and 49,108 queries on the published instance and verify `H = AES_K(0)`.
  C# retains a 64-bit query counter. Both retry an unsuccessful adaptive
  choice with 16 forced bits. Lean now proves a 17-effect window exists for
  every independent candidate basis of dimension at least two in the
  source-word GCM model, and separately proves the final one-dimensional
  probe within the first 128 editable columns. Both hosts now restrict that
  probe to those columns; Python checks its query count against the victim.
  The packed-row model covers all 32 visible tag bits, but literal
  Python/C# row assembly and control-flow refinement are still needed to
  turn the conditional cap into a host-level no-exhaustion theorem;
- the affine length-extension attempt verifies its exact solution and either
  obtains oracle acceptance or takes the challenge's verified fallback;
- the fault attack uses only conclusive negative responses for bit decisions
  and checks the final scalar against the public point;
- challenge fixtures use deterministic entropy so Python, C# and Lean examples
  are reproducible.

Some deterministic weak-hash constructions search for an intersection between
two compression-function images. Finite state size alone does not guarantee
that two different images intersect. Those searches have explicit finite caps
and fail loudly if no bridge exists. The checked fixtures verify the resulting
bridge and final digest.

## What the proof does and does not assume

The Lean model proves retry arithmetic, monotonicity of repeated-failure bounds,
the Miller–Rabin candidate union inequality, the nonzero-byte union inequality,
the two-mode and 66-challenge allocation inequalities, and the rule that a
sound verifier cannot accept a wrong result. It does not
axiomatize an operating system RNG as IID or prove a machine implementation of
AES, SHA, zlib, networking or the Python/.NET runtime. Distribution claims are
stated as hypotheses; deterministic postcondition checks are enforced in the
executable code.

The remaining proof obligations are tracked in
[FORMALIZATION_STATUS.md](FORMALIZATION_STATUS.md).

## Lean resource budget

The proof audit checks all cached libraries for freshness in one Lake call,
then builds stale libraries one at a time. An unrestricted
clean `lake build` scheduled many unrelated targets concurrently and measured
about 7.0 GiB aggregate working set on the reference Windows machine; the
serialized audit prevents that avoidable overlap.
The latest sequential `python scripts/check_proofs.py` run passed all 450
registered build targets and checked 4,461 public theorems across 228 audit
sets, with dependencies only on Lean's standard foundational axioms.
The project now passes Lean's `-M 2048` compiler limit, including direct
recompilation of all four concrete curve-check modules and the eight axiom
audits. This limit governs Lean's own allocation accounting, not aggregate
Windows process memory.
The Set 8 axiom-audit process was observed with about 3,166 MiB of private
allocation and 1,153 MiB resident working set at one instant. Private
allocation is not a measurement of resident RAM, and this observation is not
a peak measurement; the audit cannot currently be claimed to fit a strict
2 GiB private-allocation cap.
With the concentration module, one Set 7 audit snapshot showed 3,984 MiB
private allocation and 1,626 MiB resident working set. The larger private
allocation is an additional reason to keep these audits sequential.

The pre-Mathlib Set 8 targets peaked below 424 MiB working set. Sequential
sampling of the new Mathlib, Pratt, and curve-construction targets measured at
most 1,811 MiB aggregate working set. Direct kernel-checked Mathlib scalar
relations for four 128-bit curve points peak at 2,138–2,167 MiB in isolated
modules; one base-period check alone measured 2,135 MiB. These are measured
Windows private-allocation exceptions to the suggested budget even though
the modules pass `lean -M 2048`. They discharge the actual elliptic
group-law premises without an unproved Jacobian refinement. The MT19937
reference proof
was refactored from a repeatedly rebuilt 624-word list to the mathematically
equivalent indexed seed recurrence, reducing its measured peak from about
4.40 GiB to 1.83 GiB.  Two earlier closed-fixture kernel reductions remain
documented exceptions to the suggested 2 GB target: Challenge 1.3 peaks at
about 2.30 GiB while exhaustively scoring all 256 byte keys, and Challenge 1.8
peaks at about 2.19 GiB while decoding and checking every block collision in
the published ciphertext.  They deliberately use kernel-checked decisions
rather than `native_decide`, whose generated-code trust axiom is rejected by
the repository's theorem audit.
