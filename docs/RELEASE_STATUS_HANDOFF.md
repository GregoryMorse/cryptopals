# Cryptopals 1–66: release status and handoff

> **Live verdict (2026-12-12; checked proof cutoff 4c2e1510):** 64/66 scoped Lean challenge results are accepted on stated domains and source laws; 47 and 48 remain open, none deferred. The full 1-66 release is OPEN: 11 identified exit tests in 9 gates. F07-B/C cover the two open results; F22/F23/F27 still require substantive paper, curve/source and host review; F24-F26/F28 freeze, audit, build and reconcile. 56 is conditional on unproved `H_RC4`; 66 is conditional on a uniform raw source and ideal fault-output function, with fixed SHA-256 and physical OS laws unproved. [Live status](CURRENT_STATUS.md#snapshot-what-remains) | [machine ledger](LIVE_CLOSURE_LEDGER.json).
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

**F07-B1 and B2 remain first.** The [47 and 48 lower bounds](PADDING_47_48_SOURCE_MAP.md#what-the-budget-proofs-establish) rule out the current deterministic first stages at the default and every positive signed 32-bit budget under the stated input laws. Require a practical total-work proof and a whole-event upper bound on the same route. F07-C1 and C2 then check both host mappings and publish separate receipts. The [live work units](CURRENT_STATUS.md#work-units-inside-the-open-gates) are the only active queue.

## Historical component evidence

**F21-A1 checked component (2026-12-11):** [Six exact-name Lean proofs](benchmarks/fault66-consumed-path-query-coverage-proofs.json) cover every fixed-path point by a strict prefix, include its proposed inputs in the path query set, identify the first-success consumed prefix, and derive its observations from that set. Equal full traces under fixed frames/keys then imply equal completed paths. The actual earlier raw/revealed-output fiber still must force trace-prefix agreement and cross-world completed-history equality; fresh-output mass, counted-child inclusion and both native hosts remain open. No result or gate closes.

**F21-A1 stronger checked component (2026-12-11):** [Three exact-name Lean proofs](benchmarks/fault66-completed-prefix-output-fiber-proofs.json) show that, for fixed stage frames and keys, agreement on the first run's consumed query pairs forces equal trace prefixes, first-success stopping points and completed paths. The unread trace suffix need not agree. The all-stage earlier raw/revealed-output fiber must still preserve selected keys and regenerated frames, then support the reached-history mass theorem and counted-child join. Challenge 66 and every F21 gate remain open.

**F21-A1 indexed-stage receipt (2026-12-11):** [One exact-name Lean theorem](benchmarks/fault66-indexed-completed-stage-fiber-proofs.json) proves a stage's completed path is fixed by the prior raw view and revealed outputs even when two worlds regenerate keys and global-prior frames separately, provided they share the supplied completed-history array. The remaining whole-run step must identify that supplied array with both actual arrays at every earlier stage and factor the reached event. F21-A1, fresh-output mass, counted-child inclusion and both native hosts remain open.

**F21-A1 actual-array receipt (2026-12-11):** [Two exact-name Lean proofs](benchmarks/fault66-actual-completed-array-fiber-proofs.json) identify actual completedHistory with its direct first-success trace and show that a stage-indexed family of equal prior raw views and revealed outputs on actual consumed prefixes forces equality of both actual 123-stage completed-history arrays. One reached-history prior projection must still imply that family; the whole reached-event factorization, fresh-output mass, counted-child inclusion and literal hosts remain open. No result or gate closes.

**F21-A1 reached-earlier-stage receipt (2026-12-11):** [Seven audited Lean names](benchmarks/fault66-reached-earlier-completed-fiber-proofs.json) prove that a single reached prior raw/output projection fixes every strictly earlier actual completed history across two source worlds. This discharges the earlier-stage part of the preceding note. Current-stage consumed-prefix causality at an arbitrary reached count, whole reached-event factorization, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**F21-A1 actual current-prefix receipt (2026-12-11):** [Three audited Lean names](benchmarks/fault66-actual-current-trace-prefix-proofs.json) make the current trace-prefix event equivalent across two raw/output source worlds using their separately regenerated keys, completed histories and global frames. Fixed-world reached predicates are invariant under global-prior frame installation. The cross-world stopping count and entire reached event, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**F21-A1 current stopping receipt (2026-12-11):** [Five audited Lean names](benchmarks/fault66-actual-current-stopping-fiber-proofs.json) prove prefix-local first-success reachability for the on-demand scan and equivalence of the combined current trace-prefix/consumed-count event under one reached raw/output projection. The generic list proofs pass at `-M 2048`; the actual source-world theorem passes at `-M 4096`. Cross-world earlier-stage success, the entire reached-event factor, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**F23 component received:** [Paired original-entry Schoof/SEA cost](benchmarks/curve-counter-paired-original-complexity-proofs.json) passes six exact-name/axiom checks on explicit matching-curve/family premises. F23's paper/domain/edge/native-source/build forecast join and the fresh combined all-66 build remain pending. The 63/3 and 11-gate counts do not change.

**F23 same-source receipt:** [Five further audited names](benchmarks/curve-entry-paired-complexity-family-proofs.json) join canonical default `O(n^58)` work and the finite `≤ 2^-128` joint bad-report count on the same original paired input-and-draw family. This does not certify physical entropy, the Python/C# counters, paper attribution or a fresh combined build; F23 remains open.

**F21-A1 current-stage receipt:** [Three audited names](benchmarks/fault66-indexed-output-prefix-causality-proofs.json) preserve the indexed current trace-prefix event from equal earlier raw tables and agreement on the computed prior output queries, with supplied completed histories. This is not the whole adaptive reached-history output fiber or the `1/4097` source law; Challenge 66 remains open.

**F21-A1 completed-history receipt:** [Ten audited names](benchmarks/fault66-actual-completed-history-proofs.json) now construct bounded first-success completed histories self-consistently and preserve current-prefix causality with separately regenerated frames. Actual completed histories still need cross-world equality on the revealed-output fiber, followed by the whole reached-history law and counted-child join. Challenge 66 remains open.

**F21-A1 observation receipt:** [Ten audited names](benchmarks/fault66-proposed-observation-invariance-proofs.json) prove proposed-pair observation invariance, consumed-only first-success stability and a generic completed-history equality interface. The actual earlier raw/revealed-output fiber still must supply those hypotheses; source law and native correspondence remain open. Challenge 66 is not accepted.

**Reconciled live index, 2026-12-11:** [Exact 11-gate closure table](CURRENT_STATUS.md#read-this-first-exact-remaining-work) · [machine ledger](LIVE_CLOSURE_LEDGER.json). **47, 48 and 66** still need accepted challenge results through F07-B/C and F21-A/B; F22–F28 remain before release. The 63 accepted results are scoped, and Challenge 56 assumes unproved `H_RC4`. The [66 modeled visit/stream proof](benchmarks/fault66-indexed-native-stream-coupling-proofs.json) and [all-branch sequential sampler](benchmarks/fault66-native-stream-windows-proofs.json) are components, not result acceptance. Older deferrals and 57-row/9-open counts in this file are historical only; there is no final all-66 handoff yet.

**Handoff is pending:** [The 17 remaining work units](CURRENT_STATUS.md#work-units-inside-the-open-gates) include seven substantive gates (F07-B/C, F21-A/B, F22, F23, F27) and four inventory/build/publication gates (F24–F26, F28). F27 is not merely packaging. No final 1–66 release receipt or clean combined Lean build exists yet; older “handoff” sections below are historical snapshots.

**Earlier handoff snapshot, 2026-12-10:** [Exact closure ledger](CURRENT_STATUS.md) · [machine ledger](LIVE_CLOSURE_LEDGER.json). **63 scoped Lean results accepted; 47, 48 and 66 open, with no deferrals.** F07-B/C and F21-A/B are the four challenge-result gates. F22–F28 are seven further gates, including substantive paper/errata, curve-order and native-route work. A clean all-66 build and complete Python/C# source audit have not been published. [The checked 66 one-sided transfer](benchmarks/fault66-synthetic-abort-transfer-proofs.json) still assumes clean-run agreement. All “active,” “current” and “deferred” headings below are historical checkpoints.

## Historical checkpoint: challenge 62

Challenges 47, 48, 60 and 61 are deferred by the user. Challenge 62 is active in F17. The ledger retains 57 accepted rows. The checked mathematics for 60 and 61 remains in its saved evidence. Challenge 62 requires separate proof of its lattice reduction and its full readout claim.

## Historical checkpoint before the deferral correction

The user explicitly requested skipping 60 and moving on. Challenges 47, 48
and 60 are now deferred and unaccepted; the active next round is F16 / 61.
The ledger still accepts 57 rows. Eight additional mathematical sources for
60 passed, including its full conditional failure and all-branch work sources,
but its final endpoint/axiom audit and acceptance publication were deferred.
Their saved record is `outputs/research/mathematics/twist-client60-wip.json`.

The [challenge-61 mathematical work order](KEY_SELECTION61_MATH_WORK.md)
starts with deterministic generator/private-scalar choice, including the
zero-message-coefficient case, then the RSA arithmetic/selection join. Native
sources remain outside this pass. Deferral does not count as completion.

## Historical challenge-60 foundations checkpoint

57 mathematical rows remain accepted: 1–46 and 49–59. Nine rows remain open;
47–48 are user-deferred, and 60–66 are pending. This is not final validation.
F15-R1/R2 are now checked: [the challenge-60 foundations](TWIST60_FOUNDATIONS.md)
cover 17 source/query checks, 2,504 new mathematical theorems and 93 literal
standard-axiom endpoints. The full challenge-60 result is still pending.

The next work is F15-R3: dynamic computed-count entry, the actual combined
response/filter join and composed recovery with all-branch work. F15-R4 must
then join the full wrong-or-absent event to the checked scan/parity allocation.
The exact remaining joins are in the linked foundations document. No native
protocol source was inspected or executed. Fifteen finish rounds and 46 parent
obligations remain; the published combined baseline remains 8,691 until F26.

## Previous accepted challenge checkpoint: 59

57 mathematical rows are accepted; nine remain (47?48 are user-deferred,
then 60?66). The next active round is F15, challenge 60. Fifteen execution
rounds and 46 parent theorem/release obligations remain; the goal is active.

[The complete challenge-59 mathematics](CURVE_FAMILY59_MATHEMATICS.md)
now joins both original Schoof/SEA counters to computed factor selection,
Cauchy-based source admissions, canonical signs, actual manual service
responses and full CRT recovery. Thirteen fresh source/query checks passed;
326 literal names have only standard axioms. The complete wrong-or-absent
bound is <=2^-128 under explicit canonical-input KDF/MAC collision laws.
These population laws and the certified prime/nonsingular input domains
remain visible. Native protocol sources were hash-checked only.

The official point-source bound is 32 coordinate tests per traversal; no
successful point or correct count is a client input. Both original admission
aborts and generated exact fallback work are included. Both curve-ordering
bonuses retain their general original-input domains. Source/name receipts:
`docs/benchmarks/curve-family59-math-proofs.json` and
`docs/benchmarks/challenge-finish-f14.json`.

The published combined baseline remains 8691 until F26. Larger counter imports
required a measured maximum final job peak of 6345.840 MiB; standalone sources
kept the 2048 MiB internal limit. All failure/cap evidence is retained.
Source portability, native parity and final combined validation remain their
explicit release gates. Earlier checkpoints below are historical.

## Historical pre-challenge-59 checkpoint

Status checked 2026-11-17. **The goal is active; the project is not at final validation.** The
[mathematics finish schedule](MATHEMATICS_FINISH_ROUNDS.md) records 56 accepted
challenge rows (1–46 and 49–58), 10 open rows, 16 open execution rounds
(F07 and F14–F28), and 49 pending theorem or release obligations. Forty-three paper
scope bundles are accepted, but their acceptance does not establish the missing
challenge-level algorithms, full failure events, or release checks. The
published combined proof baseline is 8,691 endpoints; a fresh full build and
standard-axiom publication are still pending. No all-66 proof or release claim
follows from the current receipts.

## User-directed execution exception

Challenges 47–48 (Bleichenbacher) are **deferred, not accepted**. The next
mathematical work continues at F15 / challenge 60; challenge 59 is accepted. F08–F13 (49–58) are accepted.
The accepted *contiguous*
prefix remains 1–46 even if later rows are individually completed. Return to
F07 before claiming all 66 rows or starting final release acceptance. This
exception supersedes the schedule's strict-order work rule for those two rows
only; it does not relax any proof or probability requirement.

## Mathematical work to pass to another agent

Use the exact input domains, accepted theorem anchors, paper IDs, and
acceptance tests in each [round card](MATHEMATICS_FINISH_ROUNDS.md#remaining-work-at-a-glance).
Process later challenges in order, one challenge result at a time. A component
or a passing fixture is not a complete row.

| Round | Rows | Required mathematical result |
| --- | --- | --- |
| F07 (deferred) | 47–48 | Efficient controller readout and finite work; join the accepted fixed-block sampler/separation law to the actual source, then original RSA, blinding, and byte semantics. |
| F08 (accepted) | 49–51 | [Complete byte/padding MAC equations and finite compression readout](CHALLENGE_SET7_MAC_COMPRESSION_MATHEMATICS.md): 36 audited names, 24 new theorems. |
| F09 (accepted) | 52–54 | [Complete collision constructors and supplied-target second preimage](CHALLENGE_SET7_COLLISION_MATHEMATICS.md): 125 audited names, 11 new theorems. |
| F10 (accepted) | 55 | [Complete measured Wang/Naito program](CHALLENGE55_MATHEMATICS.md), distinct full padded-digest collision, deterministic computed completion and full word-step bound. |
| F11 (accepted conditionally) | 56 | [Whole-cookie failure including calibration rejection](CHALLENGE56_MATHEMATICS.md) is at most 3*2^-130 < 2^-128 under explicit H_RC4 and sampling premises; cached evidence revalidated, zero new RC4 queries. |
| F12 (accepted conditionally) | 57 | [Complete public-input subgroup/CRT client](CHALLENGE57_MATHEMATICS.md), computed seeds, all-match preservation, whole failure and finite work; explicit full-derived-tag pair law includes the KDF term. |
| F13 (accepted conditionally) | 58 | [Computed observed residue, actual walk and complete manual BSGS](CHALLENGE58_MATHEMATICS.md), both inclusive intervals, full failed-walk/probe work and whole failure under the explicit KDF/MAC pair law. |
| F14 (pending) | 59 | [Original-counter completion checked](CURVE_COUNT59_COMPLETION_WORK.md): 14 new names remove the sampler-success premise and charge both attempts. Point/order selection and the full observation-to-scalar/effective-key readout review remain open before row acceptance. |
| F15 | 60 | Curve/twist orders, correlated signs, ladder exceptions, and final readout. |
| F16 | 61 | Both key-selection variants, arithmetic certificates, and any claimed generated-input guarantee. |
| F17 | 62 | Actual LLL basis, reduction, extraction, and whole recovery probability; a short-vector existence result alone is insufficient. |
| F18 | 63 | Manual field factorization, all root candidates, and verified GHASH reconstruction. |
| F19 | 64 | Computed binary matrices and complete adaptive rank controller with counted work. |
| F20 | 65 | All-word affine length edits, inconsistency handling, and complete challenge-64 fallback. |
| F21 | 66 | Official operation faults and separately labelled historical signed-carry faults, adaptive law, and readout. |

For every stochastic route, the **entire** wrong-or-no-output event, including
true rejection, calibration rejection, exhaustion, and fallback failure where
applicable, must be bounded by 2^-128 under the stated sampling/dependence law.
Empirical data and the RC4 `H_RC4` hypothesis must remain visibly conditional.
Deterministic routes need the whole bad event empty on their admitted domains.
The highest-risk unresolved mathematical routes are MR47 controller convergence,
MR61 generated-parameter admission, MR62 LLL extraction, and MR66 adaptive
fault-law composition; their exact exit conditions appear in the finish schedule.

After challenge results, F22 reconciles all research scopes, bonuses, and
errata; F23 closes supported complexity and build forecast; F24–F28 freeze,
freshly build, audit axioms and names, reconcile native evidence, and publish
the release. These seven rounds remain open. No final Lean build has been
accepted for this release.

### Unaccepted Bleichenbacher draft

The latest arithmetic-domain draft is retained as
[`PaddingEdgeWindow.lean.txt`](math-drafts/PaddingEdgeWindow.lean.txt), outside
the importable `lean/` tree because it does not compile. Its local source
snapshot and failed build evidence are also under
`outputs/research/mathematics/padding-controller-boundary-{source,development}/`.
The exact draft source SHA-256 is
`53a7ab83ef83ccd8f0b74be2d7c9302700526d369d2c9dbdebc6321f2438f2d6`.
Its 2026-11-16 Lean run failed after 84.713 seconds (internal 2048 MiB,
Windows job 3072 MiB) with three proof failures near lines 111, 121, and 180.
It proves no new accepted challenge row or controller convergence theorem.
The arithmetic-domain construction is **not** a certified RSA-key/challenge
counterexample. Reuse the checked C1, quantitative C2, and fixed-block joint
sampler receipts identified in [the padding checkpoint](PADDING47_JOINT_SAMPLER_WORK.md)
when F07 resumes.

## Separate Python/C# and release work

The mathematics lane explicitly excludes native protocol execution and
physical service/population interpretation. Python/C# consistency, manual
versus reference routes, cross-language outputs, finite caps, and the actual
protocol behavior still need an independently recorded release pass. Six
challenge-57 paths currently contain protected uncommitted work; preserve
them and do not overwrite, stage, or use them as frozen release evidence until
that work has a checked handoff: `CSharp/Set8/Solution8_57.cs`,
`Python/Set8/Solution8_57.py`, `docs/benchmarks/subgroup57-host-routes.json`,
`scripts/check_subgroup57_routes.py`, `tests/test_set8.py`, and
`lean/SubgroupHost57.lean`. Do not infer that prior
focused host tests replace an all-set release run. The final validation scope
is spelled out in F24–F28.

## Validation at this checkpoint

- `scripts/check_mathematics_finish_rounds.py`: passed; independently reports
  contiguous prefix 1–46, 16 remaining rounds, 49 pending obligations. The
  challenge/probability ledgers also accept 49–58 while preserving the deferral.
- `scripts/check_mac_compression_rows.py verify`: accepts the full 49–51
  mathematical dispositions on their displayed domains; 36 exact names use
  only the allowed standard axioms. No native source was read or executed.
- `scripts/check_collision_challenge_rows.py verify`: accepts 52–54 and the
  full 49–54 component; 125 names use only the allowed standard axioms. The
  supplied-target 53 extension and both target passes are proved explicitly;
  53–54 retain their visible conditional fresh-coordinate laws.
- `scripts/check_md4_challenge55.py verify`: accepts 55 by reuse of 17 exact
  endpoints in the verified 2,817-name P19/P20 source/axiom receipt union.
  Whole modeled failure is zero; every failed attempt and computed fallback
  is included in the finite word-step bound.
- `scripts/check_rc4_challenge56.py verify`: accepts 56 under H_RC4 and the
  exact sampling law, reusing the verified 265-name P21–P24 scope. Calibration
  rejection and absent output are included; the population hypothesis remains
  unproved and no new RC4 sampling was performed.
- `scripts/check_subgroup57_mathematics.py verify`: accepts 57 from 77 audited
  names, including 25 new theorems. Full failure is covered by 268,057 wrong
  comparisons, allowing one 2^-256 KDF term and one 2^-256 final-tag term per
  pair. All protected file hashes remain unchanged.
- `scripts/check_kangaroo58_mathematics.py verify`: accepts 58 from 170 audited
  names, including 35 new theorems in seven fresh source/query checks. Actual
  observed scans and manual CRT feed the transformed target and complete
  interval algorithm. Both table layouts, endpoints, arbitrary jump schedules,
  rejected observations and full fallback work are covered. Conditional whole
  failure is at most 348382*2^-256 under the full-derived-tag pair law.
- `scripts/check_curve_count_completion59.py verify`: checks fourteen new
  declarations in three fresh source/query checks on 1977 pinned mathematical
  sources. A missing original count falls back to the generated manual Schoof
  counter; both completed counters have an empty wrong-or-absent count event
  on the certified prime-field, nonsingular-input domain. The full challenge-59
  disposition remains pending; F14-R1/R2/R3 must check actual point/order
  selection, structural signs, observed candidates, reconstruction and the
  complete recovery failure/work law. No native protocol source was read or
  executed, and no challenge row was accepted by this component.
- `scripts/render_pure_math_execution_plan.py verify`: passed.
- `outputs/research/mathematics/snapshot_round_plan.py verify`: passed.
- `outputs/research/mathematics/validate_round_plan.py`: passed.
- The first Python 1–7 pytest invocation reached 17 passing tests, then its
  Set 1 C# parity fixture failed because `dotnet build CSharp` exited 1.
  Pytest captured the build output without printing its diagnostic; this is
  **not** a classified source defect or a passing C# validation.
- A Python-only 1–7 selection (excluding C# fixtures) progressed past 73%
  without a reported test failure, with one skip, then was interrupted during
  the slow Set 6 published-challenge portion. It has **no final passing
  summary**; challenges 47–48 are deferred. A separate narrowed Set 2 run
  recorded 107 passed before reaching a still-included C# fixture and exiting
  with the same `dotnet build` setup error. These partial results do not
  constitute a Python release pass.
- A focused Set 1–2 Python-only run, excluding C# fixtures and runner tests,
  completed: **128 passed, 29 deselected, one pytest configuration warning**
  (`cache_dir` is unknown when the cache plugin is disabled).
- Full Lean source/name/axiom build, all Python/C# challenge checks, and the
  final cross-language release gate: **not completed at this checkpoint**.

Lean target: 4.35.0-rc3. Prefer a 2048 MiB internal cap; retain measured
exact-source and contained-import failures when a larger cap is required.
Challenge 58 retains its failed 2 GiB internal and 2/3/4 GiB OS checks;
successful new-source checks use a 3 GiB internal/6 GiB OS envelope, with
measured successful peaks below 4.8 GiB. The challenge-59 counter component
retains its separate import/interpreter failures and uses a 3 GiB internal,
8 GiB OS envelope with successful measured peaks below 5.8 GiB. Preserve
accepted receipts and exact source hashes. Do not label a plan check as a
proof, an empirical distribution as an unconditional law, or this handoff as
completion of the 1–66 goal.
