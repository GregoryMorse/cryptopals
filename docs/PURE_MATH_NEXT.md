## Challenge 47–48 live gate pointer and historical work plan

> **Live verdict (2026-12-12; checked proof cutoff 13904e8b):** 63/66 scoped Lean challenge results are accepted on stated domains and source laws; 47, 48, and 66 have no accepted full result; none is deferred. The complete 1-66 release is OPEN: 16 identified exit tests in 11 gates. F07-B/C and F21-A/B cover the three result claims; F22/F23/F27 still require substantive paper, curve/source, and host review; F24-F26/F28 freeze, audit, build, and reconcile. 56 is conditional on unproved `H_RC4`; its empirical sample does not prove the true population law. [Live status](CURRENT_STATUS.md#snapshot-what-remains) | [machine ledger](LIVE_CLOSURE_LEDGER.json).
> **This ledger:** 47 and 48: F07-B1/B2 must establish one practical bounded route and its whole failure law; F07-C1/C2 must match both hosts and issue two result receipts. Earlier dated progress and queue statements below are historical evidence, not current gate dispositions.

**Reconciled live index:** [Exact remaining work](CURRENT_STATUS.md#read-this-first-exact-remaining-work). F07-B/C are the two open gates shared by **47 and 48**; **66** remains separately open at F21-A/B. F22 and F23 also contain substantive mathematical/evidence work. The old nine-row queue and later “next” directions below are historical, not extra live obligations.

**Live queue, 2026-12-11:** [The exact 11-gate table](CURRENT_STATUS.md#read-this-first-exact-remaining-work) · [machine ledger](LIVE_CLOSURE_LEDGER.json). **63 scoped results accepted; 47, 48 and 66 open.** F07-A is checked; F07-B/C remain for 47–48 and F21-A/B for 66. F22–F28 include substantive paper, curve-order and native-route work as well as release validation. [F21-B's modeled visit/stream coupling](benchmarks/fault66-indexed-native-stream-coupling-proofs.json) and [123-stage control bridge](benchmarks/fault66-native-loop-schedule-proofs.json) are checked; literal host correspondence and the adaptive source law remain. Everything below this banner is a historical mathematical plan.

**Modeled visit freshness:** [Eight audited names](benchmarks/fault66-native-visit-freshness-proofs.json) prove strict chronological index order and no repeated raw-table slot in the bounded indexed loop. This does not establish a conditional source law; F21-A/B and challenge 66 remain open.

**Sequential source-tape converse:** [Fifteen audited names](benchmarks/fault66-native-stream-windows-proofs.json) cover successful and first exhausted requests on any adequately long finite raw stream, extracting the matching full reserved tables and bounding consumed words. Separate receipts now assign tables to modeled slots and preserve the compatible nonexhausted modeled visit list. Mapping an actual source and both native Python/C# traces remains; F21-A/B and 66 stay open.

**Frozen modeled-slot assignment:** [Eight audited names](benchmarks/fault66-indexed-stream-assignment-proofs.json) now assign those tables to the distinct chronological indexes of the original modeled visit list on both success and first exhaustion. The required next proof is that the replacement preserves the **resulting** adaptive visit list; Python/C# source mapping and F21-A's conditional law remain open. This does not accept 66.

**Success-side modeled schedule join:** [Twelve audited names](benchmarks/fault66-indexed-stream-stability-proofs.json) now prove compatibility of selected raw outputs preserves the complete trace, point list and adaptive visited indexes. A finite sequential source witness exists for every nonexhausted modeled run with `≤256·visits` raw draws. The witness itself is not a proof of an OS distribution or native execution.

**Abort work-order correction:** [Three new and two rechecked names](benchmarks/fault66-abort-overapprox-proofs.json) show a represented exhausted slot belongs to the modeled abort event. The existing one-sided transfer does not require exact first-abort prefix equality. Next prove actual sequential source/host clean-run correspondence and a represented slot for any native sampler abort, then join F21-A's source law. The challenge and gate counts remain unchanged.

[F21-B's modeled-result join](benchmarks/fault66-native-modeled-host-result-proofs.json) now gives the source-shaped counted loop the same conditional `≤ 2^-128` full-result theorem. It does not change the F21-A/B or 63/66 status.

[F21-A's C# raw mask component](benchmarks/fault66-csharp-raw-mask-proofs.json) proves the deterministic 16-byte to 125-bit map and eight-to-one finite count. The actual OS-byte law and adaptive reached-history certificate remain open.

[F21-B's observation bridge](benchmarks/fault66-native-observation-bridge-proofs.json) proves the host-shaped checked prefix, victim and discriminator equal the modeled stage functions for all group points and bit lists. Native point construction, sampler visits and source laws remain open.

[F21-B's candidate-point bridge](benchmarks/fault66-native-scalar-point-proofs.json) now proves the low-bit-first scalar loop and accepted raw word produce the exact non-infinity modeled point on the certified curve. Native group-add semantics, actual sequential visited slots and the adaptive source law remain open. The 63/66 and 11-gate totals do not change.

[F21-B's raw affine bridge](benchmarks/fault66-native-affine-scalar-proofs.json) composes explicit all-branch affine addition and the host-shaped scalar loop into a checked encoded group-point result. The host integer inversion/modulo interpretation and actual visited-slot order remain separate obligations; this component does not accept 66.

[F21-B's manual-inverse bridge](benchmarks/fault66-native-manual-affine-scale-proofs.json) proves the source-shaped Euclidean inverse cannot fail in any reached addition or doubling of represented prime-field curve points, and the admitted Challenge 66 scalar returns finite coordinates. A paired short-route Python/C# fixture passes. Literal host integer/field interpretation and actual sequential visit order remain open.

**Historical nine-row queue:** At this earlier checkpoint, 47, 48 and 60–66 were open and 57 rows were accepted. Later receipts accepted 60–65 on their stated domains. This paragraph is retained solely to explain the earlier work order; it is not an instruction to reopen those six rows.

Use the [current mathematical round cards](MATHEMATICS_FINISH_ROUNDS.md#f07) for the executable work order. Inspect local Lean definitions, theorem signatures, counterexamples and pinned receipts. Leave any claim needing a paper download or external research unverified. The older checkpoints below record evidence and decisions at their dates.

The open mathematical requirements are listed in the [current gap table](REMAINING_GAPS.md#active-mathematical-work).

From the repository root, run `python -X utf8 scripts/check_lll_git_evidence.py` to verify the eight committed F17 receipts from Git. The checker verifies archived SHA-256 pins, including exact CRLF reconstruction of normalized text, and checks the recorded theorem names and axioms. The Lake commands below rerun the proof checks.

Lean checked the exact difference between the geometric LLL row factor and its standard power bound for every rational parameter between 1/4 and 1. It also verified the strict squared-norm bound for rows after the first. The three theorem endpoints use only standard Lean axioms. The challenge-specific readout and whole failure bound remain open. [Proof receipt](benchmarks/lll-quality-slack62-proofs.json)

For every allowed rational LLL parameter and every rank, Lean constructed a reduced integer basis in dimension four times the rank that attains the geometric bound at each row. The product of the row factors gives a sharp bound on the squared orthogonality defect of every prefix. [Proof receipt](benchmarks/lll-quality-sharp62-proofs.json)

The actual Lean reducer returns a basis with a row-specific squared-length factor F(i) times alpha to the power m - 1 - i for zero-based row i of rank m. The theorem compares the output with the (i + 1)th squared successive minimum of the input lattice. It also bounds the product of the output squared lengths against the original Gram determinant and retains the iteration bound. An input whose coefficients have magnitude below one half and whose Lov?sz tests pass is preserved after exactly m - 1 forward iterations, with zero iterations for an empty basis. The default reducer has the same row-specific and strict-input guarantees. [Proof receipt](benchmarks/lll-source-quality62-proofs.json)

Run the LLL proof checks with the pinned toolchain and installed Lean dependencies.

```text
python -X utf8 scripts/check_lll_quality_proofs.py
```

The command builds four focused Lake targets, refreshes stale modules serially under a 2 GiB Lean memory setting, and checks the 96 named axiom reports in the resulting Lake traces. The first run rebuilt 13 libraries and confirmed freshness across the 98-module dependency graph. [Lake verification receipt](benchmarks/lll-quality-lake-build.json)

The bounded host check covers 13,929 matrices across the manual and reference routes in Python and C#. It checks the returned basis and exact row-operation trace against independent Gram?Schmidt recomputation, then compares squared lengths with exact successive minima and the original Gram determinant. It verifies the strict-input behavior and reconstructs iteration counts from the swap trace. The shared host domain starts at nonempty bases. All four routes reject an empty basis, and Lean also verifies rank zero. [Host verification receipt](benchmarks/lll-host-quality.json)

Run the host check with the installed .NET 10 SDK.

```text
python -X utf8 scripts/check_lll_host_quality.py
```

Lean proves that a complete checked LLL trace starting at index i in rank m takes exactly m - i + s + r outer iterations, with natural subtraction. The flattened trace supplies s swaps and r swaps at an index greater than one. Lean also proves the formula for the default reducer?s own input-derived trace with m - 1 in place of m - i. [Iteration-count proof receipt](benchmarks/lll-iteration-accounting62-proofs.json)

Run the iteration-count proof check with the pinned Lean toolchain and installed dependencies.

```text
python -X utf8 scripts/check_lll_iteration_accounting.py
```

The compact LLL checker compares the supplied integer operations with the default reducer?s source-derived trace. Lean proves that acceptance supplies the exact reduced basis and visit count, with lattice preservation and fresh reducedness. A half-tie trace matched all four host routes and returned two visits in Lean. The kernel rejected a missing swap and an extra pair of inverse operations. [Compact trace proof receipt](benchmarks/lll-compact-trace62-proofs.json)

Run the compact trace proof checks with the pinned Lean toolchain and installed dependencies.

```text
python -X utf8 scripts/check_lll_compact_trace.py
```

Lean also verifies a work-counting variant of the compact checker. It returns the same result and inspects at most one more list position than the length of the reference trace, regardless of the supplied trace length. Rejected traces replay zero operations. The number of emitted operations, inspected positions and replayed operations has a polynomial bound in the input dimensions and entry height. The bound counts operations on pre-parsed traces. [Compact trace work proof receipt](benchmarks/lll-compact-trace-work62-proofs.json)

Run the structural work audit with the pinned Lean toolchain and installed dependencies.

```text
python -X utf8 scripts/check_lll_compact_trace_work.py
```

## Historical challenge 61 checkpoint

The user has explicitly deferred challenges 47, 48 and 60, without accepting them. The accepted ledger still has 57 rows; the active next challenge is 61. Challenge 60's eight later passing source checks are saved in `outputs/research/mathematics/twist-client60-wip.json`; its final audit/publication was deferred. Challenge 61 now has checked generator-selection geometry and a deterministic four-candidate selection theorem for the nonzero message coefficient, with 12 literal standard-axiom endpoints. The signed zero-coefficient/manual-arithmetic join and RSA search/composition remain pending. See [the current work order](KEY_SELECTION61_MATH_WORK.md). Earlier notices below are historical.


## Historical checkpoint: F14 accepted - 2026-11-17

57 mathematical challenge rows are accepted; 9 remain. Challenges 47-48 remain deferred; next active work is F15, challenge 60. The plan has 15 pending execution rounds and 46 pending theorem/release obligations. See [the accepted result](CURVE_FAMILY59_MATHEMATICS.md). The goal is active; no native source was read or executed. Earlier notices below are historical.


> **Historical F14 checkpoint (2026-11-17):** Challenge 58 is accepted and committed. F14 now has a checked original-counter completion component: fourteen new exact names, three fresh source/query checks, and an empty wrong-or-absent count event for both completed counters on the certified prime-field/nonsingular domain. All first-attempt and generated-fallback work is charged. This does **not** accept challenge 59 or F14. Continue F14-R1/R2/R3: actual observation/sign semantics, computed point/order admissions and coverage, then full candidate/CRT readout and its whole failure/work law. There remain 56 accepted rows, 10 open rows, 16 pending rounds and 49 pending parent obligations. Challenges 47-48 remain deferred. See [the checked counter component](CURVE_COUNT59_COMPLETION_WORK.md) and [the detailed F14 card](MATHEMATICS_FINISH_ROUNDS.md#f14).

# Remaining pure mathematics

## Historical checkpoint: F13 accepted - 2026-11-17

56 mathematical challenge rows are accepted; 10 remain. Challenges 47-48 remain deferred; next active work is F14, challenge 59. The plan has 16 pending execution rounds and 49 pending theorem/release obligations. See [the accepted result](CHALLENGE58_MATHEMATICS.md). The goal is active; no native source was read or executed. Earlier notices below are historical.


## Historical checkpoint: F12 accepted - 2026-11-17

55 mathematical challenge rows are accepted; 11 remain. Challenges 47-48 remain deferred; next active work is F13, challenge 58. The plan has 17 pending execution rounds and 52 pending theorem/release obligations. See [the accepted result](CHALLENGE57_MATHEMATICS.md). The goal is active; no native source was read or executed. Earlier notices below are historical.


## Historical checkpoint: F11 accepted - 2026-11-17

54 mathematical challenge rows are accepted; 12 remain. Challenges 47-48 remain deferred; next active work is F12, challenge 57. The plan has 18 pending execution rounds and 55 pending theorem/release obligations. See [the accepted result](CHALLENGE56_MATHEMATICS.md). The goal is active; no native source was read or executed. Earlier notices below are historical.


## Historical checkpoint: F10 accepted - 2026-11-17

53 mathematical challenge rows are accepted; 13 remain. Challenges 47-48 remain deferred; next active work is F11, challenge 56. The plan has 19 pending execution rounds and 58 pending theorem/release obligations. See [the accepted result](CHALLENGE55_MATHEMATICS.md). The goal is active; no native source was read or executed. Earlier notices below are historical.


## Historical checkpoint: F09 accepted; continue at 55 - 2026-11-17

Challenges 52-54 are mathematically accepted in the complete 49-54 component: 125 audited names and 11 new theorems, including the arbitrary supplied-target 53 solver, complete whole-failure union and full work with both target passes. There are 52 accepted rows (1-46 and 49-54), 14 open rows, 20 pending execution rounds and 61 pending theorem/release obligations. Challenges 47-48 remain deferred; next active work is F10 / challenge 55. The goal is active. See [the completed proof map](CHALLENGE_SET7_COLLISION_MATHEMATICS.md). No native source was read or executed.

Remaining conditional reuse allowance: 17.75-50.5 focused hours plus builds; unresolved new theorem discovery remains unestimated. Older frontier notices below are historical and do not override this checkpoint.


## Historical checkpoint: F08 accepted; goal paused - 2026-11-17

Challenges 49-51 are accepted in challenge-finish-f08.json: 36 exact-name/standard-axiom results, including 24 new theorems. There are 49 accepted mathematical rows (1-46 and 49-51), 17 open rows, 21 pending execution rounds, and 64 pending theorem/release obligations. Challenges 47-48 remain deferred; the contiguous prefix is 1-46. Next active work when resumed: F09 / challenge 52. See [the completed proof map](CHALLENGE_SET7_MAC_COMPRESSION_MATHEMATICS.md). No native source was read or executed.

The goal is paused. The older frontier notices below describe prior checkpoints and must not override this checkpoint. Remaining conditional reuse allowance: 18.75-53.5 focused hours plus builds; unresolved route discovery remains unestimated.


**Historical F07 checkpoint: F07 / R10.4e.2/D1, Challenge 47. Forty-six ordered mathematical
rows are accepted; 20 remain.** The [finish schedule](MATHEMATICS_FINISH_ROUNDS.md)
has **22 pending execution rounds** inside seven acceptance gates/twenty units.
Challenge 46 is accepted within F07; 47-48 remain open. Every challenge 55-66
retains its own complete-result round.

Every pending round now has a detailed execution packet in the
[finish schedule](MATHEMATICS_FINISH_ROUNDS.md): **69 numbered theorem/release obligations: two checked and 67 pending** across 22 rounds, with input domains, first
actions, accepted paper bundles, exact reuse anchors and false-closure checks.
These are acceptance rounds, not a promise of one chat turn per round.

Use the [numbered execution board](MATHEMATICS_FINISH_ROUNDS.md#remaining-work-at-a-glance)
and the full round cards as the working queue. **22 full-result rounds**
cover the entire remaining mathematics and release lane. Seven parent gates
and twenty work units describe the same work at coarser levels. No additional
round is created by a compiler wait, helper proof or context boundary.

The explicit mathematical risk cards are MR47 (controller convergence/work),
MR61 (general parameter generation), MR62 (lattice extraction) and MR66
(adaptive fault law). Their statements, next investigations and acceptance
tests are in the finish schedule. Unknown theorem discovery is unestimated;
the conditional 19.75–55.5-hour allowance must not be presented as a deadline.

[Challenge 46](CHALLENGE_SET6_PARITY_MATHEMATICS.md) adds eight theorems in a
fresh 32-name query: the public-input Boolean-oracle loop, derived ceiling
readout, public re-encryption guard, exact bit-length query budget and optional
known-width bytes. The accepted challenge-entry union is **1859 names and
279 sources**: 43 empty whole events and three explicit nonempty allocations.
No native protocol source changed or ran. The combined baseline remains 8691.

Nine separate verified padding-domain lemmas prove that the old coarse
`3B<=n` domain alone cannot imply singleton termination. This is not a
counterexample to the actual byte-width challenge or a paper erratum.
The [R47-C repair](PADDING47_COMPLETION_WORK.md) now specifies the exact
controller, convergence/full-exhaustion and original-input/byte obligations.
A completed fixture trace does not close that general mathematical gap.

Working budgets sum to **19.75-55.5 focused hours plus builds**, including
F07's remaining 2.25-6-hour reserve after the checked C1 allowance is retired. These are low-confidence conditional
allowances, not a completion deadline. Any residual convergence theorem is
explicitly unestimated until its route is established and reforecast.
All internal caps remain 2048 MiB; largest final parity Job peak 3147.105 MiB
under the justified 4096 MiB envelope. The boundary query passes under a
2048 MiB Job cap, peak 866.215 MiB. All failures and source evidence remain.

The [empty-band progress dependency](PADDING47_BAND_PROGRESS.md) adds eight
verified theorems at 2048 MiB: every 3B consecutive quotient windows contain
a nonempty band. This bounds empty-window progress, not oracle acceptance.
The [scan/empty-window checkpoint](PADDING47_SEARCH_PRIMITIVES.md) adds
17 verified declarations in three source/query checks, with largest Job peak
893.695 MiB. It proves exact rejected-prefix/query accounting and finite
empty-window seeking. The [complete C1 controller](PADDING47_SOURCE_CONTROLLER_WORK.md)
is now checked: 40 new declarations in a 57-name audit, peak 929.621 MiB.
It derives its own execution, counts all pending/initial calls, has no artificial
geometry failure on admitted reachable states and proves conforming no-result
uses the entire query budget. R47-C2 convergence/full exhaustion and R47-C3
RSA/blinding/bytes remain pending. Challenges 47-48 and F07 remain open.

The [C2 quantitative checkpoint](PADDING47_QUANTITATIVE_WORK.md) adds 55
checked declarations: actual finite next-search completion, wide-domain
identifiability, exact uniform separation of every wrong candidate, and
129-bit all-rival/sampler count allocations. The first-46 entry union remains
unchanged; this is dependency evidence, not another accepted challenge.
Next complete **C2-SOURCE and C2-JOIN**, reusing the accepted fixed-block
C2-SAMPLER checkpoint below: bound the actual controller's readout and
computation, bind its source policy, then join the complete source events.
Uniform random multipliers may fragment explicit
intervals badly; their query-count theorem alone certifies no practical
fallback or whole-challenge failure bound.

The [bounded-sampler checkpoint](PADDING47_SAMPLER_WORK.md) is committed as
`dcc80d4f`: 23 exact names, three fresh successful checks, largest final Job
peak 2305.148 MiB under the justified 3072 MiB Mathlib envelope. It establishes
the manual source and exact **single-request** accepted/exhausted counts.
The subsequent [joint checkpoint](PADDING47_JOINT_SAMPLER_WORK.md) is committed
as `f7f4d477`: 41 new names, five fresh successful checks, peak 2358.629 MiB.
**C2-SAMPLER is checked for the explicit fixed-block manual route**: equal
joint output fibers, flat stream/block equivalence, all exhaustion and
reserved-word costs, and the exact 2^-128 sampler/separation event bound.
The variable-consumed-offset alternative is not certified. C2-SOURCE/JOIN
must bind the proved route to an actual efficient controller/readout; neither
challenge 47 nor 48 is yet accepted. Use new isolated proof/evidence archives
for the next package and preserve accepted checkpoints unchanged.

[Historical evidence replay](PADDING47_EVIDENCE_REPLAY.md) validates the
receipt-owned archive entries. The old scan/seek metadata-regeneration command
sees later C1 files and fails its final archive-list comparison; all original
pinned evidence remains unchanged and passes the pinned-evidence checker.

| Order | Acceptance gate | Remaining exit | Conditional focused hours |
| --- | --- | --- | ---: |
| 1 | R10.4e | Complete all 66 domain/failure rows and errata | 16.25-46.0 |
| 2 | R10.5 | Supported Schoof/SEA complexity, A6e.2 and build forecast | 1.0-3.0 |
| 3 | R11.1 | Complete source/name inventory and serial registration | 0.5-1.0 |
| 4 | R11.2 | Checkout/hash transport, premise audit and frozen preflight | 0.5-1.5 |
| 5 | R11.3 | Fresh complete source/name/standard-axiom publication | 0.5-1.5 plus build |
| 6 | R11.4 | Reproducible release and isolated arithmetic evidence | 0.5-1.5 |
| 7 | R11.5 | Reconciled ledgers and exact mathematical handoff | 0.5-1.0 |

## First concrete actions

1. Execute F07/R47-C2-SOURCE and JOIN using the checked quantitative and
   fixed-block SAMPLER checkpoints, then R47-C3 original-input composition in 47-48 and continue
   through 66. Reuse the first-46 rows and
   exact paper receipts; stop on the first required mathematical omission. Record the actual manual/reference
   route, admitted domain, algorithmic claim, exact accepted names and paper IDs.
   Use the accepted 43-paper ledger; do not substitute a fixture or library check
   for the general manual-route statement.
2. For each stochastic route enumerate all applicable whole failure events,
   actual dependence law, integer cap, union split and exact allocation endpoint.
   Deterministic routes require an empty whole bad event on the admitted domain.
3. Validate exactly 66 unique rows and all full allocations, publish the challenge
   and probability ledgers, then continue directly to errata reconciliation.

For stochastic rows count every applicable wrong/no-answer, true rejection,
calibration rejection, exhaustion and fallback event. Retain the actual
dependence law and finite cap; require total failure at most `2^-128` under
visible premises. Deterministic rows prove the whole bad event empty on
their admitted domain. Empirical evidence does not make a physical
population premise unconditional.

Reuse accepted Wang/Naito, conditional RC4, Schoof/SEA, sign, LLL, GCM,
factorization and signed-fault mathematics. Runtime/ABI/protocol meaning
and physical population laws remain explicit separate handoffs; no missing
required arithmetic can be relabelled as native interpretation. The larger
1-66 goal remains active while separately delegated requirements remain.

Use Lean 4.35.0-rc3, one owned compiler and stable live source/import
closures. Prefer `-M2048`; retain exact-source/contained-import memory evidence
for justified larger caps. OS envelope and Lean internal cap are different
measurements. No protected draft or native protocol runner is inspected,
imported or executed. The combined published baseline remains 8,691 until
R11's complete fresh build passes.

```text
python -X utf8 outputs/research/mathematics/checkpoint_field_fault_scope_join.py verify
python -X utf8 scripts/render_pure_math_execution_plan.py verify
python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify
python -X utf8 outputs/research/mathematics/validate_round_plan.py
```
