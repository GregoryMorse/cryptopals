# Lean proof coverage

> **Live verdict (2026-12-15)** · 64/66 scoped Lean results accepted. **F07-B2 accepted** for the [47 and 48 Python experiments](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) at 95% simultaneous confidence. The [workspace proof](PADDING_47_48_SOURCE_MAP.md#simultaneous-storage-at-each-controller-prefix) covers every controller prefix in a fixed layout. Intermediate evaluation coverage, host proofs and final receipts remain open. The full release is OPEN with 10 work units in 9 gates, none deferred. F22/F23/F27 cover papers, curves and hosts. Challenge 56 assumes `H_RC4`. Challenge 66 assumes uniform raw words and an ideal fault-output function. [Live status](CURRENT_STATUS.md#snapshot-what-remains) · [machine ledger](LIVE_CLOSURE_LEDGER.json) · registered proof cutoff `e03362f7`.
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

The [same-input proof group](benchmarks/common-failure47-48-proofs.json) verifies 45 exact names, including 19 new results for finite choice and the simultaneous 47 and 48 bounds. The [earlier replay](PADDING_47_48_SOURCE_MAP.md#replaying-the-mathematical-checks) also includes the numeric 66 result. Some names overlap.

## Tracked Lean inventory

The [planning receipt](benchmarks/tracked-lean-build-forecast.json) covers the
committed source configuration at `e03362f7`. All 15,264 Lean sources have
Lake registrations. The project has
5,658 default targets. The pinned Lean header parser found 29,909 project edges,
including 1,945 extra Lake prerequisites. A topological sort includes every
tracked source once. Uncommitted files are excluded and a changed tracked
file fails the source comparison, allowing for LF/CRLF checkout conversion.

| Selection | Distinct modules | Matching timing records | Illustrative serial hours |
| --- | ---: | ---: | ---: |
| Imports and prerequisites of all default targets | 12,664 | 1,479 | 50.508 |
| Default targets plus static and generated audit roots | 15,261 | 1,638 | 59.699 |
| Every tracked module | 15,264 | 1,638 | 59.709 |

The three remaining files are the separate `Runner.lean` entry point used
by `scripts/check.py` and the export-only `SchoofPsi11PowerStages` and
`SchoofPsi13PowerStages` modules. They appear in the all-source order.
The clean all-source build must explicitly include these three if using the
default and audit roots as its starting set.

The root scanner identifies **56,314 candidate public theorem names**.
The 3,755 static audit modules contain 38,545 distinct queries and 12,028
repeated occurrences. Of those distinct queries, 38,346 match the root
theorems. The remaining 199 include 184 definitions, two abbreviations,
three instances and ten geometry queries in `AuditTauCetiSEAGeometry`.
This leaves **17,968 generated queries** in 120 initial batches. The batcher
keeps one module's declarations together, including groups larger than 128.
These are source counts. Only Lean's exact-name and axiom checks on the final
build can establish the release result.

The inventory checks the import paths of all 50,374 static references to
root theorems, including repeats. Lake build prerequisites alone do not
establish visibility. It also checks the parser on the 56,513 distinct
planned query names. [A separate Lean check](benchmarks/sea-axiom-query-coverage.json)
covers six SEA definition queries added to two previously empty audits
and six names from the source-array module. The parser now preserves the
trailing apostrophe distinguishing two of those theorems.

The timing comparison rechecks the historical source and graph fingerprints,
keeps 1,523 observations with matching target bytes, drops five changed
targets and incorporates the paired curve, paper, errata, numeric 66 and
joint 47/48 replays. The 1,638 retained timings total 48,416.748 seconds.
The other 13,626 targets use an illustrative median of 12.222 seconds.
Newer runs replace overlapping timings.
This limited sample cannot predict the final wall time reliably. Machine
and dependency costs can vary. The estimate excludes dependency build time
outside the project, repeated axiom queries, retries, Lake overhead and host
checks. Of the retained runs, 193 used a Lean cap above 2,048 MiB. Physical
peak memory needs separate measurement.

For the focused receipts, dependencies of the 47 and 48 lower bounds cover
32 and four modules respectively. The joint 47/48 selection covers 33.
The numeric 66 result covers 310 and the paired 59 result with cumulative
capacity covers 2,790. The eight curve edge proofs cover 385 modules.
Their union has 3,110 modules, removing 444 repeated occurrences. These six selections
describe particular receipts, not every theorem for each challenge.

Run these commands from a full checkout with the pinned compiler,
manifest packages and historical Git objects available.

```text
python scripts/forecast_tracked_lean.py verify --emit-plan
python scripts/replay_tracked_lean.py 47-48-common
python scripts/replay_tracked_lean.py 66-supported
```

The [isolated 47/48 build](benchmarks/common-failure47-48-fresh-closure.json)
compiled all 33 project modules in that selection, with only external
package objects on the search path alongside the fresh output directory.
The static audit and two generated jobs checked 244 distinct names.
All 45 names from the [joint proof receipt](benchmarks/common-failure47-48-proofs.json)
had identical axiom lists. Peak compiler working set was 1,460,654,080
bytes with no warnings or memory retries. The direct compilation took
517.269 seconds in total on this machine.

The [isolated 66 build](benchmarks/fault66-supported-fresh-closure.json)
rebuilt the 310 numeric dependencies and 15 additional support modules.
All 31 names from the seven support groups have the same axiom lists as
before. The two phases checked 1,657 queries for 1,646 distinct names,
with three warnings and no memory retries. See the [replay details](FAULT66_FULL_WIDTH_MATH.md#dependency-replay)
for the scope, warning review and timings.

The [edge cardinality proofs](benchmarks/curve-edge-orders-proofs.json)
recompile three project modules with prebuilt prerequisites. The thirteen
queries cover all eight orders plus the general isolation argument,
the period check and the field primality proof. Peak working set was
853,413,888 bytes. The larger `59-edge-orders` selection includes the
Hasse proof and is listed separately in the schedule. The [native replay](benchmarks/curve-edge-orders-native.json)
uses the eight closed equations as expected results.

The component checker also compares each reported axiom set with the
archived set when the receipt records it. An added or lost dependency
fails that comparison even if both sets use only the permitted axioms.
For the [local errata evidence](benchmarks/errata-domain-proofs.json)
this includes eight direct declarations and five supplementary queries.
The checker validates the additional source pins and regenerates the
supplementary queries in its temporary build directory. Reproduce with
`python scripts/check_lean_components.py docs/benchmarks/errata-domain-proofs.json`.

The [validation probability audit](benchmarks/validation-probability-proofs.json)
recompiled two modules, checked thirteen new results and matched the six
earlier Challenge 56 statements to their exact recorded axiom lists. The
[selection example](RC4_REMEDIATION.md#what-a-successful-validation-establishes)
distinguishes a small joint probability from failure given a pass. Run
`python scripts/check_lean_components.py docs/benchmarks/validation-probability-proofs.json`.
Both runs stayed below 2 GiB with prebuilt imports. The forecast keeps its
existing timing sample and treats these two new modules as untimed.

The incremental build check now follows public imports and imports of
private declarations when checking for stale objects.

The forecast command validates and emits a plan at
`outputs/proof-coverage/tracked-plan.json`. Each replay checks its graph,
order, source and query fingerprints, then rebuilds the selected
dependencies without the project's Lake object directory. It recalculates
the generated queries for that selection so a missing external audit
module cannot hide a local theorem. Receipts go under
`outputs/proof-coverage/`. The `all` selection includes the three additional
roots and is a long build. The direct compiler check does not attest
external package builds or replace the separate frozen release checks.

### Current claim and theorem inventory

The [ordered inventory](benchmarks/scoped-challenge-inventory.json) has one entry for every challenge. The 64 accepted rows contain 571 references to 567 distinct declarations in 128 Lean modules. Challenges 47 and 48 carry an open status and no positive bound. This distinction prevents a proof of an obstruction or success on a fixed example from being counted as general completion.

- The 57 older entries link the frozen mathematical and probability rows by challenge, domain, event and proof receipt. The check compares all 18 prefix receipts, 2,956 Lean inputs and 104 native source pins. It reconstructs 66 mixed LF/CRLF files from line-ending records. The one additional lemma in `Rsa39FirstPrimeLaw` has its own scheduled query. Removing that addition for comparison recovers the historical file. Of 543 references, five for Challenge 42 need the supplemental signature entry receipt.
- Lean 4.35.0-rc3 stopped evaluating the powers in two arithmetic proofs for 42 under its default exponent limit of 256. At `a2be9ad8`, both modules use `exponentiation.threshold 1024`. The byte conversion proof also requires `maxRecDepth 10000`. Both files compiled with zero warnings at `-M 2048`. The inventory checker removes exactly those three option lines at fixed positions and verifies the original byte hashes, including proof bodies. Earlier compilation timings for these files have been dropped.
- [F15–F20](benchmarks/ordered-results-60-65.json) now have a current ordered replay. The 13 endpoint modules were built from source against prebuilt imports. Six fresh query modules checked all 26 names with no warnings. Challenge 60 retried with `-M 4096` after the 2,048 MiB limit failed. Its peak was 2,512,474,112 bytes. The other five groups used `-M 2048`. A group’s import count includes its original audit modules. Only its listed endpoint modules and generated query file were compiled for this run.
- The [66 receipt](benchmarks/challenge66-scoped-result.json) supplies the scalar theorem and separate host-contract theorem. The controller and physical source assumptions remain explicit.

The [per-challenge table](CHALLENGE_PREMISES.md) summarizes the scope and failure bound of every row. The registered bounds are exact rational transcriptions of the accepted statements on their respective domains. The checker verifies the older arithmetic against the target by integer cross multiplication. For 60–65 it records the reviewed conclusion of each named theorem. The checker verifies source identity and planned queries. It cannot infer an interpretation from a theorem name. Each row has a digest covering its axiom lists, source paths, hashes and scheduled jobs. The full build must still execute those jobs without reusing any project objects.

The inventory groups the 567 distinct declarations by their exact dependencies. Four use no axioms, 40 use only `propext`, 139 also use `Quot.sound`, and 384 use both plus `Classical.choice`. The command `python scripts/replay_tracked_lean.py all` checks the inventory digest and query coverage before compilation and repeats that check before writing the receipt. Each result must have its registered list, even if a different list would pass the general allowed-axiom check. A successful combined receipt records the inventory digest, the number of matched names and a digest of their dependencies in `scopedComparison`. This comparison covers the scoped results in the pinned inventory. It cannot certify the two open challenges.

After emitting the plan above, use these commands to check the receipts or inspect one row. The `show` command prints the full names, source files, exact axiom lists, planned jobs and recorded scope. Use `replay` in place of `verify` on the first command to repeat the six ordered module groups and write fresh measurements.

```text
python scripts/check_ordered_results.py verify
python scripts/check_challenge_inventory.py verify
python scripts/check_challenge_inventory.py show 56
```

### Rechecking all registered results with the local cache

The [scoped replay](benchmarks/registered-lean-replay.json) checked **all 567 names** in nine fresh query groups. Every name had its own expected axiom list. The first run at `068ef359` had six compiler warnings. At `e03362f7` the proof files remove four unused simplification arguments, replace one deprecated lemma name and raise the arithmetic evaluation threshold in the rank bound. There were no changes to the declaration index or the import and query graphs.

The second pass compared all source changes to `068ef359`. It recompiled each changed file and every direct or indirect importer in this selection. That covered **30 modules**. The other 547 compilations have the same object hashes and run records as the first pass. All 577 selected compilation records and the nine new query groups are warning-free. The run records include ten retries after reaching the memory limit. The largest single process used 2,943,393,792 bytes, about 2.74 GiB. The largest sum of three independent process peaks was 2,233,294,848 bytes, about 2.08 GiB.

The [Yun work audit](benchmarks/squarefree-yun-execution-work63-proofs.json) and the [factorization trace audit](benchmarks/polynomial-checked-ddf-edf-execution-trace63-proofs.json) also include individual dependencies for ten supplemental declarations that previously had type checks only. All 17 distinct names in these two audits were checked with the revised imports. These are supplemental checks, outside the count of nine query groups.

Use `python scripts/check_scoped_replay.py replay` after emitting the tracked plan. This check is intentionally smaller than the `all` release build. It follows the real import graph of the 128 files declaring the registered results. It starts the module build with 66 and then proceeds in numeric order. It reads the local Lake cache and writes separate objects under `outputs/proof-coverage/registered-replay/`.

The first attempt exposed the two arithmetic failures in 42. A separate inspection compared 2,275 local Lake trace records with their source and primary object hashes. There were 2,230 matches for both hashes, 36 matching objects whose source had changed, and nine objects that differed from the recorded object. The remainder of the 3,510 available objects had no local trace. A trace describes a past build. It cannot certify an object that has since been replaced.

- The source changes for 32 RC4 modules affected imports. The checker reads the earlier Git blobs, verifies both source hashes and compares every declaration after removing only import lines. It also checks the other 190 Lean files against the [focused source snapshot](benchmarks/rc4-host56-clean-build.json). This supports the [body comparison](benchmarks/rc4-host56-source-body-identity.json). It does not show that the local objects came from that build.
- The other four objects matched the older polynomial sources at `51a160e6`, before the change at `48781f86`. The replay requires recompilation of those four files, two related proof files and every dependent module in the selected graph. The original checkout had 290 missing objects. This rule adds 287 rebuilds, giving 577 compilations and 3,223 prebuilt project inputs across 3,800 modules.

Reissuing the same command after an interruption checks the input digest, completed prefix and object hashes before resuming. Run one replay at a time. The default is serial and starts each process at `-M 2048`, with a possible retry at `-M 4096` after a memory error.

To parallelize just the numbered compression suffix proofs, add `--suffix-jobs 2` or `--suffix-jobs 3`. Each member must have the same single project dependency. These batches stop on a memory error and can be resumed serially. Their first four measured serial peaks were about 630 MiB each. The sum of process peaks in the report is an upper bound on the concurrent working sets of the Lean processes in a batch, excluding the driver. Timings are summed compiler seconds, so parallel batches overlap in wall time.

The receipt is written only after every query, the final source and object checks and the comparison of individual axiom lists succeed. To inspect this run, use `python scripts/check_scoped_replay.py verify` after generating the tracked plan. This compares the result to current source pins, exact claim lists and the earlier Git snapshot, without compiling proof files. A new measurement changes the receipt. Run reproducibility checks that rewrite receipts in a separate checkout.

The optional `prepare --reuse-from COMMIT` mode is for a source-only change after a successful local replay. It requires the complete 40-character commit ID of the earlier receipt and the corresponding local compilation directory. It rejects changes to the declaration set, import graph, query schedule, toolchain or configuration. It checks every reused object and re-elaborates the changed modules and their dependents. For this pass, `python scripts/check_ordered_results.py replay --imports DIRECTORY` used the directory printed by `prepare`. The updated inventory and its digest were then registered before `python scripts/check_scoped_replay.py replay --reuse-from COMMIT` rechecked every axiom list. A new checkout can always use the full scoped replay with no prior scoped objects.

This pass keeps the prebuilt imports explicit. Only the clean combined build can remove the reliance on those project objects.

### Resuming a build from project sources

The resumable build uses an isolated directory and excludes the project's Lake objects. It copies pinned, LF-normalized inputs, compiles one module at a time and publishes a checkpoint only after a successful compilation and exact axiom checks. It trusts the installed Lean toolchain and the external packages. The receipt includes the compiler executable hash, package source identities and a digest over the external build artifacts. These digests identify inputs without proving how the external packages were built.

Start with a current tracked plan. The first command below recreates the plan from the checked forecast. Run a single writer per series.

```text
python scripts/forecast_tracked_lean.py verify --emit-plan
python scripts/replay_clean_lean.py run --through-set 4
python scripts/replay_clean_lean.py run --through-set 6
python scripts/replay_clean_lean.py run --through-set 7
python scripts/replay_clean_lean.py verify --through-set 7
```

Reissuing a run restores verified checkpoints from `outputs/proof-coverage/source-replay/`. The key covers the source content, compiler and package identities, configuration, parent results, expected queries and memory limits. The driver checks object hashes when restoring them, rechecks all compiled artifacts before publishing the receipt, and compares inputs before and after the build. A change to a prerequisite invalidates its dependents. Lean starts at `-M 2048`. A reported memory error can trigger a retry at a higher configured limit. The receipt keeps both attempts and their measured peaks.

A set checkpoint selects static audits for the accepted rows through that set and builds their dependencies. Unregistered intermediate results from those audits count toward the total distinct names checked. Only registered names with their exact expected axiom lists count toward scoped challenge coverage. The deterministic selection favors covering more required names with fewer additional modules at each step. It makes no claim to a minimum. The following counts are **planned cumulative selections** for the current inventory.

| Through set | Accepted rows selected | Registered names | Project modules | Distinct names checked if completed |
| --- | ---: | ---: | ---: | ---: |
| 1 | 8 | 40 | 22 | 205 |
| 2 | 16 | 79 | 33 | 310 |
| 3 | 24 | 124 | 49 | 486 |
| 4 | 32 | 164 | 103 | 645 |
| 5 | 40 | 233 | 249 | 1,676 |
| 6 | 46 | 282 | 273 | 1,859 |
| 7 | 54 | 366 | 896 | 4,557 |
| 8 | 64 | 567 | 4,784 | 10,080 |
| All tracked files and 120 additional query batches | 64 | 567 | 15,264 | 56,513 |

At Set 8 the schedule also includes **516 supporting declarations**. They comprise the [421 curve results](CURVE_COUNTER_SOURCE_MAPPING.md#individual-theorem-dependencies), 45 counterexample results for 47–48, 19 validation results for 56 and 31 results for 66. The previous registration-only selection contained no direct queries for the 421 curve names. The expanded selection adds 204 project modules. The combined build and the Set 8 checkpoint now compare each of these 516 answers to its own pinned axiom list. Four supporting names are also registered challenge conclusions, so there are **1,079 distinct names** with exact reference lists across both groups. The other queries still require the allowed axiom checks.

After the Set 7 prefix, the compiler first visits the selected dependencies for the 45 lower-bound declarations and the 31 Challenge 66 declarations. They finish at project modules 929 and 1,214 in this plan. Reordering those jobs leaves the 4,784-module selection unchanged. For each job, the driver checks new or restored answers against the expected lists before proceeding. A new compilation with a mismatched answer cannot enter the checkpoint cache. The final receipt still requires verification of the full selection.

**Completed through Set 7.** The [project-source receipt](benchmarks/clean-source-through-7.json) covers all 54 accepted rows through Set 7, challenges 1–46 and 49–56. All 366 registered names matched their exact axiom lists. Lean answered 4,676 queries for 4,557 distinct declarations across 896 modules. The ledger checks that all 273 earlier jobs, source pins, compiler identity, external package digests and query answers survived the extension unchanged. The new receipt adds 623 compilations with no imports from the project's prebuilt Lake cache.

The cumulative compiler time was 10,292.468 seconds, including retries. The only new retry was `RC4ScoreMoment`, which passed at the configured 2,304 MiB limit with a measured peak of 2,167,590,912 bytes. There were no new warnings. The cumulative peak and two earlier warnings are described below. The successful numeric checks still depend on the stated RC4 population and fresh-sampling premises for the operational theorem. The 47 and 48 lower bounds remain separate.

Check the latest receipt with `python scripts/replay_clean_lean.py verify --through-set 7 --receipt docs/benchmarks/clean-source-through-7.json` after regenerating the tracked plan. The bare `verify --through-set 7` mode separately restored and checked all 896 local checkpoints without compiling new objects.

**Earlier Set 6 checkpoint.** The [project-source receipt](benchmarks/clean-source-through-6.json) covers all 46 accepted rows through Set 6. Lean 4.35.0-rc3 answered 1,959 queries for 1,859 distinct declarations. All 282 names registered for challenges 1–46 matched their individual axiom lists. There were 273 project compilations across the resumed build and zero imports from the project's prebuilt Lake cache. The first 103 module records, including compiler output hashes, match the earlier Sets 1–4 checkpoint exactly.

The compiler attempts sum to 1,846.043 seconds. The kernel hit its 2,048 MiB limit on `Solution1_8` and succeeded on the configured 4,096 MiB retry. Peak working set was 2,279,034,880 bytes, about 2.12 GiB. Lean reported two exponentiation threshold warnings in [Timing32BinomialTail](../lean/Timing32BinomialTail.lean#L89) at lines 89 and 115. The simplifier left powers with exponents 512 and 1,025 unevaluated. Both proofs compiled. These warnings belong to the separate source build. The earlier cached 567-name replay still reports zero.

To check the published receipt after regenerating the tracked plan, run `python scripts/replay_clean_lean.py verify --through-set 6 --receipt docs/benchmarks/clean-source-through-6.json`. The [live ledger](LIVE_CLOSURE_LEDGER.json) pins its SHA-256 digest. The Set 6 receipt excludes the later 18 accepted rows and both open results. Earlier independent source checks for 47–48 and 66 retain their original scope.

The 47 and 48 lower bounds have [separate evidence](benchmarks/common-failure47-48-fresh-closure.json). Both challenges stay open. The live checker ties the 45 joint proof names to the 244-name independent replay and checks the corresponding source hashes. A proof that a probability exceeds the allowed limit is evidence against acceptance.

For a new independent run use a previously unused `--series` name. Omitting `--through-set` selects all tracked project sources. For example, `python scripts/replay_clean_lean.py run --series frozen-1` starts a separate full build and the same command resumes it. It regenerates and compares the query schedule in Git tree order before compiling. This is a long build. The current registration still excludes the two open results. A combined build on the current state cannot satisfy the final release gates by itself.

The local `verify` command requires compiled objects and checks the corresponding local receipt. With `--receipt PATH` it instead checks a published receipt against the tracked plan, original source pins, compiler job keys, name lists, dependencies and totals. That mode needs the tracked plan and sources only. It does not recompile Lean, measure memory again or authenticate the recorded external binaries.

### External sources and project checks

The source-state check compares both scoped replays with the current
project files, toolchain and package manifest. All 33 common 47/48
inputs and all 325 inputs of the 66 replay still match. The former replay
predates the two validation libraries. The latter also predates the three
curve edge libraries. Lake only appends these libraries and default targets. Any change to earlier
targets or build options fails the check. The comparison needs the
original Git blob for the earlier configuration.

The [source-state receipt](benchmarks/tracked-lean-source-state.json) matches
the nine local Git checkouts to the revisions in `lean/lake-manifest.json`.
Eight have no tracked changes. The Mathlib checkout differs only by removing
one three-line deprecated alias in `Mathlib/Algebra/Order/Hom/TypeTags.lean`.
The [compatibility helper](../scripts/repair_mathlib_typetags_rc3.py)
pins the original and corrected hashes. It reports the current state when
run without arguments. To reproduce the change on the original pinned
revision, use `python scripts/repair_mathlib_typetags_rc3.py --apply`
before building Mathlib.

Run `python scripts/check_lean_source_state.py verify` for the offline
comparison and marker scan. All 15,264 project files were checked.
Twenty-three files contain a raw match and none retained a match outside
comments. The scan covers `sorry`, `admit`, `axiom`, `native_decide`,
`sorryAx` and `ofReduceBool`. The external source check does not attest
to the provenance of the installed package objects.

Regenerate with `record` after the final 47/48 sources and acceptance
receipts are ready. F24 must add their positive results and freeze all
66 sets of names and source pins. F25 and F26 must reproduce and check those names on
clean inputs. A local no-build probe reported stale dependencies including
`Mathlib.Algebra.Ring.CompTypeclasses`. No combined build is claimed.

**Coverage work still open:** [Exact units F24–F27 and their prerequisites](CURRENT_STATUS.md#work-units-inside-the-open-gates). Accepted scoped challenge receipts and cached imports cannot substitute for the clean combined 4.35.0-rc3 build, premise/axiom audit or native reproduction.

**Earlier live snapshot, 2026-12-10:** [Exact closure ledger](CURRENT_STATUS.md) · [machine ledger](LIVE_CLOSURE_LEDGER.json). **63 scoped Lean results accepted; 47, 48 and 66 open.** F24–F27 still require inventory, preflight, a fresh combined Lean 4.35.0-rc3 build and native-source reproduction. The November construction/work checkpoint and its “next” pointer below are historical.

## Historical construction/work mathematics checkpoint - 2026-11-15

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

## Historical arithmetic-model checkpoint - 2026-11-14

**R0-R9 / A6e.1 and R10.1 are source-closed on their stated domains.**
The [complete arithmetic model](CURVE_ARITHMETIC_MODEL_WORK.md) passes
304 exact names in 25 mathematical modules and a fresh full standard-axiom
query. All four original-input price bounds have checked uniform witnesses;
classical degree 14 and SEA degree 29. Source checks are reused by exact
hash; this is not R11's fresh combined source build. The published combined
baseline stays 8,691. The [remaining plan](PURE_MATH_ROUNDS.md) has 13
acceptance rounds: eight complexity/paper and five publication rounds.
Next is R10.2. A6e.2 and whole 1-66 acceptance remain open. Older checkpoint
counts and notices below retain their historical scope.



The Lean toolchain is pinned to `v4.35.0-rc3`. The last successful inventory on
2026-10-24 found **32,664 explicit public theorem and lemma declarations**
in root `lean/*.lean` modules. The scanner now includes same-line
attributes and public/protected declarations; seven regression tests
cover the scanner and dependency freshness behavior.

At that inventory checkpoint, `Audit*.lean` files listed 17,689 unique names,
of which 17,564 matched the public inventory. Another 15,100 public names
were absent from those *audit listings*, not absent from the Lean sources.
The inventory recorded 189 repeated static listings. The generated gate
grouped the 15,100 additional names into 115 batches to ask Lean for each theorem's
transitive axiom dependencies.

The current mathematics-first checkpoint passes **5,896 exact endpoints**
across **2281 local source/audit modules**, with all **2288 pinned inputs**
matching. A5 adds 57 endpoints for arbitrary-start Jacobian scalar APIs,
exact raw Python/C# equality, guards and outer-loop call counts, all at
2 GiB; see [the complete map](JACOBIAN_SCALAR_API.md).
A6a adds another 52 endpoints for signed convolution prefixes and complete
normalized schoolbook arithmetic-core bit work, all at 2 GiB. Remaining
quotient and full-counter cost obligations are recorded in
[the A6 proof and cost map](SCHOOF_COEFFICIENT_WORK.md).
A6b adds 78 endpoints for the exact untrimmed Karatsuba source, every
reachable signed input/product/write prefix and complete normalized
arithmetic cost. Universal quadratic and sharper equal-length bounds
include the existing unbalanced fallback; see [the full map](SCHOOF_KARATSUBA_WORK.md).
A6c.1 adds 73 endpoints for canonical quotient reduction and nonmonic
division: both native preparation policies, exact source arrays/counts,
every reached operand, telescoping pops and complete per-call bit-work
budgets including the manual inverse. See [the quotient map](SCHOOF_QUOTIENT_WORK.md).
A6c.2 closes another 70 endpoints for the generated Euclid execution,
all coefficient lengths including discarded updates, complete plain gcd
and inverse budgets, exact nonunit rejection and both literal final
checks. See [the Euclid map](SCHOOF_EUCLID_WORK.md).
A6c.3a closes 84 additional endpoints for exact fixed-width Newton arrays,
generated reciprocal caches, hit/reset behavior and complete engine/session
work, plus actual fast-reducer correctness with a derived high-cell guard.
A6c.3b adds 42 endpoints closing raw subtraction bounds, complete fast-call
and verification work, exact degree-96 dispatch and retained cache state.
This completes the 126-endpoint A6c.3 gate; see
[the complete composition map](SCHOOF_FAST_REDUCTION_WORK.md).
A6d.1a closes 56 more endpoints for arbitrary signed cached modular
products and polynomial powers: exact arrays and quotient-ring semantics,
derived cache invariants, exact binary counts including the final unused
square, and complete exponent/product/reduction work. The parent A6d.1 preparation gate is now closed by the
[complete weighted memo composition](SCHOOF_WEIGHTED_DIVISION_WORK.md). A6d.1b.1-2 close another **96 endpoints** for general nonmonic
reference powers, exact modular sums, lazy cubic state, pair powers and
both valid ordinate signs, with complete arithmetic costs. See
[the reference/pair proof map](SCHOOF_REFERENCE_PAIR_POWER_WORK.md) and
[the remaining preparation subgates](SCHOOF_CACHED_POWER_WORK.md). A6d.1b.3a
adds **47 endpoints** for actual Frobenius/projection calls, exact native
reads, complete work, every returned coordinate/state bound and actual
first/second image semantics. A6d.1b.3b now adds **58 endpoints** deriving
nonmonic construction and eager/lazy prepared invariants, with exact root
acceptance, all signed entry/rejection costs and complete original-modulus
image semantics. This closes A6d.1b. A6d.1c.1 adds **85 endpoints** for literal memo
schedules, retained sessions, manual lookup work and derived cached-output
degree/height bounds. A6d.1c.2a now adds **94 endpoints** for derived raw bases, eager setup and
complete local recurrence arithmetic, including checked cubic division and
computed inverses. A6d.1c.2b now closes **85 endpoints** for weighted memo arithmetic,
complete signed public entry and fresh/retained sessions; see
[the complete memo cost map](SCHOOF_WEIGHTED_DIVISION_WORK.md). The parent
A6d.1 preparation gate is closed.

A6d.2a now adds **79 endpoints** for full pair primitives,
generated norm-inverse attempts, unique certified unit-cache entries and
zero-query work/soundness for either ordinate sign. See
[the exact source/proof map](SCHOOF_PAIR_PRIMITIVE_WORK.md).

**A6d.2b.1 adds 61 endpoints:** reached-work composition, all source-order
projective arithmetic blocks, exact point-formula erasure and complete
block/query-prefix work are closed. See [the exact map](SCHOOF_POINT_SCHEDULE_WORK.md).
**A6d.2b.2 adds 65 endpoints:** all complete source double/add/equality
branches, returned bounds, exact split coordinates and full reached
work are closed, with the manual field laws derived at either sign.
See [the complete point-branch map](SCHOOF_POINT_BRANCH_WORK.md).
**A6d.2b.3 adds 33 endpoints:** complete scalar/candidate loops, manual
match accumulation/reversal, unique and rejected selection, and their
composed trace report are closed. Every reached prefix is charged, including
earlier matches before a split. See [the loop proof map](SCHOOF_POINT_LOOP_WORK.md).
**A6d.2b.4 adds 38 endpoints and closes A6d.2b:** complete constructed
component attempts now derive their actual starting contexts, points, images
and runtime invariants. Normalization, initialization, initial getters, signed
Frobenius, remainder and all point/selection prefixes have complete work.
On the genuine geometric domain the result is the exact trace or an exact
split. See [the prepared-attempt map](SCHOOF_PREPARED_ATTEMPT_WORK.md).
**A6d.2c.1 closes another 50 endpoints:** the actual failed payload has
derived canonicality, degree, coefficient bounds and nonunit failure.
The once-only derivative/cubic checks and their rejection work compose
with the first trace on their actual reached state. Acceptance follows
from squarefreeness and cubic coprimality; see
[the precheck proof map](SCHOOF_ODD_TORSION_CHECKS_WORK.md).
**A6d.2c.2a adds another 92 endpoints:** exact quotient-polynomial norms,
zero-y signed trace invariants, the actual split prefix, computed proper
factors and both child constructors have complete bounds and work. See
[the proper-factor proof map](SCHOOF_PROPER_SPLIT_WORK.md).
**A6d.2c.2b closes another 80 endpoints:** the computed second gcd,
manual sign inverse, both quotient-ring roots, exact guards and both
constructors have complete bounds, derived acceptance and composed work.
See [the whole-norm proof map](SCHOOF_WHOLE_NORM_WORK.md).
This closes A6d.2c.2. Next is A6d.2c.3: complete generated retry work.

Earlier preparation details are in [the local arithmetic map](SCHOOF_DIVISION_NODE_WORK.md) and
[the memo proof map](SCHOOF_MEMO_SCHEDULE_WORK.md). See
[the Frobenius map](SCHOOF_FROBENIUS_WORK.md) and
[the complete construction map](SCHOOF_CONSTRUCTION_WORK.md).
The original twelve tasks and the follow-on affine
group-arithmetic gate and reduced projective M14 gate are closed. The M11/M12
gates add 177 exact endpoints for configured bounded tables, canonical
roots, coordinate scans and literal limb/carry arithmetic. Follow-on M13
adds 83 for affine formulas, manual inverse completeness, signed scalar
arithmetic, canonical coordinates and exact instrumented loop counts.
Another 68 extend M13 with sharp integer growth and complete signed
scalar arithmetic-core bit-work budgets in an explicit model; see
[the quantitative proof map](AFFINE_ARITHMETIC_WORK.md). Another 32 close
signed public-input rejection and complete API membership work; see
[the signed-input map](AFFINE_SIGNED_INPUTS.md). M14 adds 32 for manual
modular power and complete reduced integer projective state/width
refinement composed with base/twist geometry; see
[the projective map](PROJECTIVE_INTEGER_LADDER.md). Only the standard
axioms occur; all new targets and the family queries use 2 GiB, preserving
retained dependency settings. See [the exact receipt](benchmarks/mathematics-first-proofs.json)
and [the scoped mathematical queue](MATHEMATICAL_GAPS.md). M15a/b now add
46 exact endpoints for the computed batch inverse, integer/manual-Euclid
route and complete coordinate decoders. See [the batch map](JACOBIAN_BATCH_ARITHMETIC.md).
Another 24 close M15c's actual group law, reduced mixed updates and full
decoded group windows with exact raw chunk/cursor composition. See
[the group/window map](JACOBIAN_GROUP_ARITHMETIC.md). M16 adds 39
exact integer character/cubic-lift/finite-scan endpoints; see
[the coordinate map](INTEGER_CURVE_COORDINATES.md). A1 adds another 47
for the complete integer filter and exact published scan returns/counts;
see [the filter map](FILTERED_COORDINATE_SCANS.md). A2 adds 91 exact
endpoints composing canonical point signs, manual signed CRT and the
complete finite bounded fallback across the full published scalar
interval, including actual integer validation; see
[the A2 map](CANONICAL_RESIDUE_COMPLETION.md). A3a.1 adds 92 endpoints
for complete normalized manual word multiplication/reduction, concrete
fold carries, exact fifth-word selector, decoder and bounded raw
noncanonical counterexample. A3a.2 adds 84 endpoints for every literal
internal-multiplier instruction, complete manual word equality and every
prefix's word/flag bounds; see [the source map](P256_INTERNAL_MULTIPLIER.md).
A3a.3 adds another 120 endpoints for both complete optimized square
programs, exact manual equality and every prefix bound; see
[the square map](P256_SQUARE_ARITHMETIC.md). A3a.4 adds 128 endpoints for
the complete public multiplier and decoder, their interleaved recurrence,
manual equality, raw/canonical contracts and every prefix bound. All five
word schedules and 624 instructions are closed in 424 word-arithmetic
endpoints; see [the public word map](P256_PUBLIC_WORD_ARITHMETIC.md). A3b.1 adds **124 endpoints** for all
107 literal point-primitive instructions, exact raw semantics and
every-prefix bounds; see [the primitive map](P256_POINT_PRIMITIVES.md). A3b.2 adds **95 endpoints** closing
the complete point-double schedule, all raw/prefix bounds, the explicit
ten-gate group domain and actual-modulus primality; see
[the doubling map](P256_POINT_DOUBLING.md). A3b.3 adds **59 endpoints** for complete
full addition, both vector halves, raw/prefix bounds and an exact
geometric domain with all missing-branch failures; see
[the full-addition map](P256_POINT_ADDITION.md).
Mixed addition is also closed with
85 endpoints in A3b.4; see [its map](P256_MIXED_ADDITION.md).
A3c.1a also closes the complete computed table in 88 endpoints; see
[the table map](P256_WINDOW_TABLE.md).
A3c.1b adds 86 audited endpoints for literal lookup and word windows; see
[the selection map](P256_WINDOW_SELECTION.md).
A3c.2a adds 115 audited endpoints for standalone controls and the complete
raw scalar caller; see [the raw scalar map](P256_RAW_SCALAR.md).
A4 adds 99 audited mathematical endpoints for the actual standard curve's
order and every point's annihilator, removing the concrete public
scalar theorem's order premise; see [the map](P256_CURVE_ORDER.md).
The three original axiom families retain 2 GiB; a separate Hasse family
and its two legacy consumers use the documented 4 GiB exception.
The scoped computed-domain point/window composition is closed by
[A3c.2b](P256_SCALAR_GROUP.md); see
[the word map](P256_WORD_ARITHMETIC.md). The separate
`python scripts/check_proof_coverage.py --report` exits with an error because
the preserved `SubgroupHost57.lean` protocol draft is unregistered. Thus the
figures above are the earlier successful inventory, not refreshed totals.
That draft and the global audit remain separate open work; the focused
mathematical result does not imply repository-wide success.

Run `python scripts/check_proof_coverage.py --report` for the inventory,
`python scripts/check_proof_coverage.py` for its generated axiom checks,
and `python scripts/check_proofs.py` for the complete build, static-audit,
and generated-audit gate. `--start N` resumes generated batches after a
previous run has visibly passed batches below `N`; generated files alone
are not success receipts. The full corrected gate remains incomplete and
must not be reported as green until it exits successfully.

At the 2026-10-21 checkpoint, the resumed generated run had passed batches
33–42, and batch 32 had passed separately. Batch 43 has only a partial
dependency rebuild recorded (81 of 384 identified leaves); it has no passing
batch receipt. These are partial results, not a repository-wide pass.

Because the theorem inventory has grown, earlier numbered batch receipts
must be reconciled against the current generated contents before reuse.
Before checking a batch, the gate asks Lake to identify the smallest stale
dependencies, then builds each one in a separate invocation. This follows
Lake's content-aware build trace and avoids simultaneous large Lean jobs.
Every non-audit root Lean source has a registered Lake target. The gate uses a
2,048 MiB Lean limit for axiom queries and permits an explicit 4,096 MiB
retry for an individual theorem that exceeds it.

The inventory also scans 9,810 local Lean files, including the copied
`TauCeti` sources, for executable `sorry`, `admit`, and custom `axiom`
markers; none were present at this checkpoint. `#print axioms` checks
public theorem endpoints against the standard foundational axioms
`propext`, `Classical.choice`, and `Quot.sound`. Private lemmas used by
those endpoints are checked transitively. The lexical scan covers private
declarations that are otherwise not named in generated batches.

The latest Challenge 55 checkpoint closes the host-refinement and complete
retry gates with 53 endpoints in seven source/audit pairs, all at 2 GiB.
The [focused receipt](benchmarks/md4-host-refinement-audit.json) checks every
new public theorem and its transitive foundational-only dependencies.
Actual replay guards, derived source-cache validity, byte-level independent
verification and the counted deterministic completion are composed for
every finite valid starting-block prefix, with zero wrong-or-no-answer
probability. The [source/proof map](MD4_HOST_REFINEMENT.md) states the
algorithmic scope. The corrected C# 64-bit counter handles its maximum
random budget plus one. Complete-attempt parity (52 inputs), 33 focused
Python tests and C# Set 7 checks pass. The full generated repository gate
remains open.

Challenge 56 rows 09–10 are also closed under explicit `H_RC4` and the
agreed mathematical/algorithmic scope. Three new source/audit pairs add
21 endpoints, all compiled and directly axiom-checked at 2 GiB. The
[clean source baseline](benchmarks/rc4-host56-clean-build.json) passes
222 local modules, 4,009 freshness jobs and
[102 exact endpoints](benchmarks/rc4-host56-proofs.json), with only standard
axioms. All 222 current definition/proof bodies match that baseline after
import-only normalization; the actual host models match byte-for-byte.
The later parallel scheduling configuration has separate release validation
and is not claimed fresh. See [the receipt verification and scope](RC4_HOST_REFINEMENT.md).
The 15,100 generated repository endpoints remain their own open gate.

Challenge 57's first source checkpoint adds 32 statically audited endpoints
in three source/audit pairs. The
[focused gate](benchmarks/subgroup57-source-proofs.json) passes a 16-module
Lake freshness check and exact foundational-only axiom query at 2 GiB for
the new pairs. It certifies manual byte comparison, encoding injectivity,
incremental residue scans/cost, the computed factor/seed plan and general
manual gcd/inverse correctness. The complete manual CRT and total ideal-tag
failure composition remain open in [row 11](SUBGROUP_HOST_REFINEMENT.md).

The preceding final Challenge 59 controller checkpoint checks 68 endpoints in eleven
source/audit pairs: [27 arithmetic endpoints](benchmarks/sea-controller-core-audit.json)
at 2 GiB and [41 composed endpoints](benchmarks/sea-fast-controller-audit.json)
at 3 GiB inherited from their geometry imports. Every transitive dependency
is foundational only. These identify computed points and observations,
derive the full matching/CRT conditions, prove finite exact refinement,
and return actual curve cardinality with zero wrong-or-no-order probability.
All Challenge 59 rounds 13–19 are closed under the algorithmic scope;
[the source/proof map](SEA_CONTROLLER.md) states its limits. All source pins
and target caps across the final 429-endpoint focused receipt group match.
The full repository-generated gate is still incomplete. The historical
checkpoints below retain the open-gate wording from their dates; those
Challenge 59 obligations are superseded by the final endpoints.

The preceding Challenge 59 checkpoint checks 13 further endpoints in four
source/audit pairs. Checked rational-expression evaluation over a quotient
supplies every field inverse guard at every geometric root. Quotient units
are exactly polynomial coprimality; the completed eta splitting then proves
the exact denominator-norm domain. The final guarded-degree return uses
the actual generated rows and retains the original trace without a supplied
symbolic norm condition. Both hosts now enforce the check, sending rejected
fibers to exact fallback. See [the derivation](SEA_UNIT_DOMAIN.md) and
[13-endpoint receipt](benchmarks/sea-quotient-domain-source-audit.json).
Two pure pairs use 2 GiB; two composed pairs use 3 GiB after actual 2 GiB
exits. All transitive dependencies are foundational only. Native checks
cover 1,350 proposal programs, 96 quotient domains, 36 complete fast counts
and 364 kernel-scaling cases. Round 18 is closed; exceptional finite-field
Elkies targets and the complete fast controller remain open. This is not
a full repository build/audit gate.

The preceding Challenge 59 checkpoint checks 39 further endpoints in six
source/audit pairs. The manual Tonelli-Shanks initialization, inner squaring
search, invariant-preserving updates, strict exponent descent, bounded
nonresidue scan, Euler rejection, shortcut and canonical root are proved.
Every root is correct; nonsquare rejection is exact; the only possible
slow-branch error is bounded nonresidue exhaustion. Both target B signs
cover the true sixth weight under the target discriminant law. All six
pairs pass at 2 GiB with foundational-only dependencies:
[39-endpoint receipt](benchmarks/sea-manual-square-root-audit.json).
The actual hosts pass 17,398 exhaustive root/budget cases, including 3,952
exhaustions ([receipt](benchmarks/sea-square-root-host-routes.json)).
Finite-field exceptional target geometry and full fast-controller
integration remain open; this is not a full repository gate.

The preceding Challenge 59 checkpoint checks 44 further endpoints in seven
source/audit pairs. Both actual generator modes pass through complete
j extraction, all retained residuals, row reversal/trimming and modular
Horner serialization. The polynomial-first integer divisions and degree
windows are proved. The complete generated nested relation equals the
localized norm before specializing j, including arbitrary modular partials.
Linear/quadratic root selection preserves both signs and the repeated-root
case; selected source-gcd roots belong to that actual fiber. The composed
Atkin theorem consumes the generated cells without a denotation premise.
See the [29-endpoint generator receipt](benchmarks/sea-integer-generator-audit.json)
and [15-endpoint polynomial/root receipt](benchmarks/sea-generated-polynomial-root-audit.json).
Six pairs pass at 2 GiB; the composed Atkin pair needs 3 GiB after a measured
2 GiB exit. All audited transitive dependencies are foundational only.
The nonzero denominator norm, exceptional targets, square-root execution
and full fast controller remain open. This is not a full repository gate.

The preceding Challenge 59 checkpoint checks 48 further endpoints in eleven
source/audit pairs. The cyclic norm over integer power series supplies the
whole integral coefficient stream and its exact phase support. Newton's
identities then prove acceptance of every retained default weighted
integer division, with no supplied successful construction. The native
prefix theorem constructs its primitive complex root internally. All eleven
pairs pass at 2 GiB: [25-endpoint integral norm receipt](benchmarks/sea-integer-series-norm-audit.json),
[23-endpoint source receipt](benchmarks/sea-integer-newton-source-audit.json).
Every endpoint has foundational-only transitive dependencies. The 65 prior
eta/kernel/Frobenius/Atkin endpoints were freshly rebuilt and audited after
the resultant specialization was generalized to integral domains. Integer
j-extraction/residual/serialization and polynomial-first integration,
exceptional fibers and the full fast controller remain open. This is a
scoped pass, not a repository-wide green gate.

The preceding Challenge 59 checkpoint checks sixteen further endpoints in five
source/audit pairs. Actual finite-field eta Frobenius and the projective
norm are derived on the explicit all-root accepted domain. The literal and
cached source-order scans retain the original curve trace, with a proved
square/nonsquare canonical-scaling sign distinction. The final theorem has
no supplied norm, equivariance, basis, order-check or sign premise. The
[10-endpoint receipt](benchmarks/sea-actual-eta-frobenius-audit.json) and
[6-endpoint receipt](benchmarks/sea-original-atkin-sign-audit.json) pin all
ten files. Four composed pairs use 3 GiB after actual 2 GiB exits; sign
algebra uses 2 GiB. All transitive dependencies are foundational only.
The actual cell/fiber denotation and nonzero denominator norm remain
upstream inputs; exceptional fibers and the full native controller remain
open. This is not a full repository build/audit pass.

The preceding Challenge 59 checkpoint checks 49 further endpoints in fourteen
source/audit pairs. The unconditional localized guarded-kernel product
identity gives the actual finite-field cyclic-kernel bijection on the
explicit nonzero denominator-norm domain. Actual division-polynomial
squarefreeness supplies injectivity and rank-two torsion supplies
surjectivity; complete splitting and the complex root of unity are derived.
The [42-endpoint receipt](benchmarks/sea-kernel-norm-audit.json) and
[7-endpoint receipt](benchmarks/sea-complete-fiber-audit.json) pin all 28
source/audit files. Seven pairs use 2 GiB; seven use 3 GiB after actual
2 GiB memory-limit exits. All transitive endpoints use foundational axioms
only. Full Frobenius/Atkin integration, zero-denominator and exceptional
fibers, integer/root generation and the fast controller remain open.

The preceding Challenge 59 checkpoint checks 29 further endpoints in twelve
source/audit pairs. The literal accepted original-curve reconstruction now
derives a successful checked signed retry and true trace, within `4d-1`
component attempts. Kernel guards are proved from reached additions and
cyclic geometry; completed scans have a unique signed match and all split
leaves agree on the original subgroup's eigenvalue. No successful-run,
completed-scan, no-failure or caller-supplied callback receipt remains.
The [completion receipt](benchmarks/sea-retry-completion-audit.json) and
[budget receipt](benchmarks/sea-retry-budget-audit.json) pin all 24 files.
Seven pairs pass at 2 GiB; five use 3 GiB after actual 2 GiB memory-limit
exits. Every endpoint has foundational-only transitive dependencies.
Exceptional/rejected branches, eta bijection, integer divisions, Atkin and
full fast-controller integration remain open; this is not a full build gate.

The preceding Challenge 59 checkpoint checks seven further endpoints for the
actual reconstructed kernel's odd-division factor, squarefreeness, cubic
coprimality, both literal initial gcd outputs and derived valid/normalized
source context. The final endpoint requires neither successful gcd nor
inverse/array-encoding receipts. Its
[receipt](benchmarks/sea-initial-source-checks-audit.json) pins four files;
both modules pass at 3 GiB after measured 2 GiB memory-limit exits. All
endpoints use foundational axioms only. At that checkpoint, signed retry
completion/return, exceptional branches, eta bijection, integer divisions,
Atkin and controller integration remained open.

The preceding Challenge 59 checkpoint checks 29 endpoints for full
series/ODE/kernel weight covariance, equality of direct original-host and
unscaled canonical reconstruction, equivalence of native guards and
compiled inverse acceptance, and the actual original-source cyclic kernel
and signed trace. The final endpoint assumes an actual eta root and the
literal original proposal's acceptance, with no canonical-success,
supplied subgroup or analytic-identity premise. Its
[receipt](benchmarks/sea-direct-original-source-audit.json) pins sixteen
source/audit files. Three algebra modules use 2 GiB; five composed modules
use 3 GiB after actual 2 GiB failures. All endpoints use foundational
axioms only. The signed return loop, exceptional branches, eta bijection,
integer divisions, Atkin and controller integration remain open.

The preceding checkpoint checks 27 endpoints for the
actual subgroup Frobenius orbit, rational accepted kernels, signed trace
and separable quotient, and transport back to the original curve even for
a nonsquare canonical scale. The
[9-endpoint](benchmarks/sea-computed-subgroup-frobenius-audit.json),
[7-endpoint](benchmarks/sea-accepted-rational-kernel-audit.json) and
[11-endpoint](benchmarks/sea-original-curve-kernel-audit.json) receipts pin
eight files. Polynomial unscaling uses 2 GiB; combined geometry uses 3 GiB
after measured 2 GiB memory-limit exits. All endpoints use foundational
axioms only. At that checkpoint the root/kernel bijection, integer division
acceptance, direct original-host array/return refinement and exceptional/
Atkin/controller integration were open. The latest checkpoint closes the
array refinement; its remaining obligations are listed above.

The preceding 34 endpoints establish scalar closure, computed cyclicity,
source smoothness, exact subgroup roots, coefficient/acceptance Frobenius,
and equivalence of the full recovery witness to generic b-output acceptance:
[31-endpoint receipt](benchmarks/sea-compiled-cyclic-audit.json),
[3-endpoint receipt](benchmarks/sea-recovery-acceptance-audit.json).

The prior [40-endpoint receipt](benchmarks/sea-compiled-division-audit.json)
checks native/analytic guard identification, coefficient specialization and
concrete finite-field division-polynomial transfer. Its complete recovery
witness is now derived from native acceptance by the latest checkpoint.

The preceding checkpoint checks seven native-stage/guard
endpoints at 2 GiB, with foundational-only dependencies. Its
[receipt](benchmarks/sea-native-guard-audit.json) pins the source/audit pair.
It derives eleven native nonzeros from compiled b-output acceptance,
without claiming their remaining analytic specialization identification.

The preceding checkpoint checks 22 endpoints for the literal
generic proposal, field scaling and actual canonical kernel, plus 16
for direct-convolution/ODE agreement and complete kernel-coefficient
agreement. The [literal proposal receipt](benchmarks/sea-literal-proposal-audit.json)
pins six files; its combined geometry uses 3 GiB after an actual 2 GiB
memory-limit exit. The [convolution receipt](benchmarks/sea-weierstrass-convolution-audit.json)
pins two files and uses 2 GiB. Both list only foundational dependencies.
These do not close the remaining finite-field eta integration.

The preceding checkpoint checks eleven zero-j-partial
endpoints for the corrected actual analytic derivative and generated
quotient a4 at 2 GiB. Its
[scoped receipt](benchmarks/sea-zero-difference-source-audit.json) pins
the source/audit pair and lists only foundational dependencies. This
does not close finite-field eta or the full exceptional branch.

The preceding checkpoint checks all 58 endpoints in six
source/audit pairs for actual canonical point/kernel transport, indexed
complex host recovery and conditional rational transfer. Its
[scoped receipt](benchmarks/sea-canonical-recovery-audit.json) records 2 GiB
for point/transfer algebra and the actual 2 GiB failures followed by 3 GiB
checks for combined geometry. It pins all 12 files and lists only the
foundational axioms. The preceding
[66-endpoint actual recovery receipt](benchmarks/sea-field-recovery-audit.json)
and [94-endpoint rational-source receipt](benchmarks/sea-rational-source-audit.json)
remain current for their unchanged files. These are focused direct-compiler
results, not a full Lake/static/generated pass.

This gate establishes kernel proof and axiom coverage for the scanned Lean
declarations. It does **not** by itself prove that every Python or C# loop
refines its mathematical model, that every research-paper premise is
discharged, or that every challenge meets the `2^-128` total-failure target.
Those obligations remain tracked in [the ordered audit](ORDERED_AUDIT.md),
[the research-paper audit](RESEARCH_PAPERS.md), and
[the reliability analysis](RELIABILITY.md).
