> **Live verdict (2026-12-15)** · 64/66 scoped Lean results accepted. **F07-B1 accepted** for the [mathematical resource model](PADDING_47_48_SOURCE_MAP.md#arithmetic-interruptions-and-returns). **F07-B2 accepted** for the [47 and 48 Python experiments](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) at 95% simultaneous confidence. Host correspondence and separate receipts remain open. The full release is OPEN with 9 work units in 8 gates, none deferred. F22/F23/F27 cover papers, curves and hosts. Challenge 56 assumes `H_RC4`. Challenge 66 assumes uniform raw words and an ideal fault-output function. [Live status](CURRENT_STATUS.md#snapshot-what-remains) · [machine ledger](LIVE_CLOSURE_LEDGER.json) · registered proof cutoff `e03362f7`.
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

## Live worklist

**F07-B2 accepted for 47 and 48, 2026-12-14.** The [fixed-message validation](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) observed zero wrong or missing messages in 128 and 64 fresh-padding trials of the Python reference exercises. The upper confidence limits on failure are **2.8409% for 47** and **5.6010% for 48**. The 95% figure describes simultaneous coverage of both limits. Stronger population guarantees are optional research. Changes to the tested sources or trial law require revalidation.

The [secondary analysis](PADDING_47_48_SOURCE_MAP.md#the-19-in-20-benchmark) uses those same samples. If either exercise succeeds at most 95% of the time, the probability of zero failures in both samples is at most `(19/20)^64`, about 3.7524%. The [joint lower limits](PADDING_47_48_SOURCE_MAP.md#joint-lower-limits-after-two-clean-samples) are **97.6867% for 47** and **95.4270% for 48** at 95% simultaneous confidence. This rule reports zero for both after even one failure. It was evaluated after seeing the results. The original limits remain the primary analysis.

**Reading the 19-in-20 benchmark.** The primary success limits are **97.1591% for 47** and **94.3990% for 48**. Only the secondary analysis clears 95% for both exercises. Neither predicts a fixed number of failures in the next twenty runs. Run `python scripts/replay_fixed_validation.py` for the [cached evidence](PADDING_47_48_SOURCE_MAP.md#rechecking-the-accepted-reliability-evidence), or add `--lean` to recheck the 20 statistical proof declarations. Neither command generates new samples.

**F07-B1 accepted for the mathematical model, 2026-12-15.** The [two width theorems](PADDING_47_48_SOURCE_MAP.md#arithmetic-interruptions-and-returns) combine the two-million-call ceiling, caller arithmetic and live storage. The bounds are **1,194,310 bits for 47** and **6,752,070 bits for 48**. The [82 new declarations and 241 parent checks](benchmarks/return-space47-48.json) cover every permitted arithmetic interruption and return in the fixed layout, partial list and byte buffers, and early exits. The model excludes external function internals, diagnostic histories and physical allocation. F07-C1 must still match each host to this model.

**F07-C1 numerical checks.** Lean verified the [width and counter prerequisites](PADDING_47_48_SOURCE_MAP.md#numeric-checks-for-the-host-comparison). The two range ceilings are 486,000,000 and 1,510,000,000. Both fit signed 32-bit integers. The initial interval population exceeds that range. A byte count alone cannot establish full bit width. Matching the two implementations to these facts is still open.

**47–48 population bounds, 2026-12-14.** The [checked bounds](PADDING_47_48_SOURCE_MAP.md#what-failure-rate-follows-from-partial-outcomes) rule out `2^-128` for the current finite policies under the stated input laws. Uniform failure exceeds `2^-85` on 47’s single certified key and `1/294912049153` for 48 at the default budget with `B >= 2^72`. When both primes are at least `2^40`, the latter exceeds `1/196608032769`. Preserving correct returns on positive nonunits gives ceilings of `1 − G/255^28` for 47 and `((p−1)(q−1)+1)/(pq)` for 48 on all residues. Here `G = 163349757635100134273912116164`. On units alone this argument gives only 1. The broad populations still lack a rarity guarantee. Over unrestricted distributions the maximum is exactly 1 under the failure containment premise. The host correspondence remains open.

The [9 open work units](CURRENT_STATUS.md#work-units-inside-the-open-gates) include two for 47 and 48. F07-C1 covers host correspondence and F07-C2 covers paired checks and separate receipts. F22/F23/F27 cover papers, curves and native evidence. F24–F26 and F28 cover inventory, assumptions, the combined build and final reconciliation.

**Repository checks on 2026-12-22.** The [F27 lint report and F25 workspace comparison](REPOSITORY_HYGIENE.md) cover commit `175a76b2`. Ruff flagged 221 distinct files under the configured exclusions. All 25,293 tracked regular files matched the commit either directly or after newline conversion. The nine untracked Lean drafts were outside that snapshot. The final checkout and release checks remain open.

**F22 edition inventory on 2026-12-22.** The [six cached files](ERRATA_EVIDENCE.md#local-edition-files) include four PDFs with matching prior hashes and two HTML documents. The English Naito, ICISC and P18 primary PDFs remain unverified. The paper and challenge attributions remain open.

**Independent studio checks on 2026-12-22.** The [recording and publishing tests](STUDIO_VALIDATION.md) passed 91 Python tests and 29 JavaScript test entries. The standalone package built and its generic CLI worked from a separate workspace. This completes the independent studio check for the current snapshot. The challenge, paper and frozen release checks remain open.

**Repository handoff on 2026-12-22.** [The saved drafts and project boundaries](HANDOFF.md) are recorded separately. Nineteen Lean drafts were preserved without validation and remain outside the accepted proof inventory. `VideoPlan/` is retained. The generic studio and humanizer projects are ignored.

The [Challenge 66 dependency replay](benchmarks/fault66-supported-fresh-closure.json) passed on 325 rebuilt project modules. Its 1,657 queries cover 1,646 distinct names. The [scope and reproduction notes](FAULT66_FULL_WIDTH_MATH.md#dependency-replay) explain the assumptions and warnings. This adds evidence to the same accepted result and leaves the queue unchanged.

**F22 update.** All 94 affected paper modules compiled and 1,234 public names passed their axiom checks. The [paper comparison](PAPER_SCOPE_ALL_43.md#current-source-comparison) and [local qualifications](ERRATA_EVIDENCE.md#challenge-text-errata) now have [256 clause-specific scope notes](PAPER_DOMAIN_REVIEW.md). Primary-edition attribution, four Naito observations, public challenge wording and rechecking the interpretations on final sources remain open.

**F23/F24 update.** The [current curve snapshot](benchmarks/curve-scope-snapshot.json) checks 2,933 source pins, 421 recorded proof names and [eight Lean cardinalities](benchmarks/curve-edge-orders-proofs.json). Both hosts match in [144 paired cases](benchmarks/curve-edge-orders-native.json). The [tracked-source inventory](PROOF_COVERAGE.md#tracked-lean-inventory) covers all 15,264 committed Lean modules. The [current registration](PROOF_COVERAGE.md#current-claim-and-theorem-inventory) maps 64 scoped rows to 567 exact names. The ordered F15-F20 replay passed with prebuilt imports. The [paired reliability proof](benchmarks/curve-paired-admission59-proofs.json) and [capacity theorem](benchmarks/sea-cumulative-matching59-proofs.json) cover the stated domain. Recheck the paper and host comparison and refresh the projection on the final accepted inventory. The release still needs exact-name and axiom checks against a clean build.

**F07-B1 refinement.** [Three theorems](benchmarks/padding-early-plateau-discharge47-proofs.json) show that the early readout resolves the previous two-candidate example without further calls. The [interval budget](PADDING_47_48_SOURCE_MAP.md#interval-arithmetic-budget) covers larger states reached from the specified initial conditions, including an exhausted final visit.

**F07-B1 four-candidate boundary.** The [four-value example](benchmarks/padding-four-candidate-gap47-proofs.json) refutes a polynomial work bound based only on the old sequential scan's state invariant. Reachability from the initial state and semiprimality remain unproved for that example. The [paired check](benchmarks/padding-fast-quotient-current-hosts.json) covers the direct and large-gap cases. Lean now charges the interval phase including refinement. The completed mathematical resource result is listed above. Expanded diagnostic traces have separate fixture checks and fall outside this resource bound.

**Optional stronger population claims.** For the certified key, more than `2^-85` of uniform padding samples in 47 fail for all one-byte payloads and remaining budgets through `2^31` together. In 48, the common exhaustion event is exactly the event at the largest budget. Under the documented width and input laws its probability exceeds `1/294912049153` at the default cap with `B >= 2^72` and `2^-51` for any cap below `2^31`. Both bounds persist across finite retries on one unchanged sample. The [joint proof](PADDING_47_48_SOURCE_MAP.md#a-common-event-across-all-choices) and [sharper counts](benchmarks/failure-laws47-48.json) establish these limitations. These different populations lie outside the accepted validation.

The [isolated closure](benchmarks/common-failure47-48-fresh-closure.json) validates those counts from project sources. It covers 33 modules and 244 named declarations. The [new build and query checks](PROOF_COVERAGE.md#tracked-lean-inventory) also catch import-only audits, inaccessible static queries and lost trailing apostrophes. They do not establish the final combined release.

**F07 host alignment:** The Python/C# implementations now use that same at-most-three public-candidate check. The [paired host receipt](benchmarks/padding-public-early-host-alignment.json) records the 48 fixture returning after 124069 oracle queries, five fewer than its original 124074-query trace certificate. The [Lean prefix certificate](benchmarks/padding-oracle-early-fixture48-proofs.json) verifies the exact 124069-query state and first public match. The original trace certificate remains valid; the current host route still needs full correspondence and a practical whole-route proof. No gate count changes.

**F07-C1 source review:** The [current Python/C# to Lean branch map](PADDING_47_48_SOURCE_MAP.md) pins the six reviewed source files and identifies the still missing input, callback, blinding, search, refinement, public-finish and counter joins. This is review evidence, not a proof of literal host semantics or F07-C1 acceptance.

**Earlier evidence for F07-B2.** The [audited early-controller theorem](benchmarks/padding-public-early-exhaustion47-proofs.json) proves every honest reachable no-result consumes all query fuel, including the public three-candidate branch. This removes uncharged early exits from the modeled route; it does not prove a practical budget or bound the probability of exhausting it.

**F07-C1 full fixture traces:** The [current-source paired receipt](benchmarks/padding-public-transcript-current-hosts.json) checked four complete Python/C# routes per challenge and independently verified all search bands, quotient gaps, interval states, the first public terminal state and counters. The 48 trace ended with three candidates at 124,069 queries; the 47 trace ended with one at 81,474. These finite unit-ciphertext fixtures do not establish correspondence for arbitrary admitted inputs or close F07-C1.

**F07-C1 public nonunit branch:** [Current source and host evidence](benchmarks/padding-nonunit-public-factor-hosts.json) now aligns Python and C# with the existing Lean factor-recovery theorem. A nonzero nonunit ciphertext yields a public factor and is recovered with zero oracle queries; manual and reference paths pass their edge checks, and the C# Set 6 regression passes. The new complete four-route fixture transcript receipt pins the same current host bytes on the unit branch. Arbitrary-input correspondence and the unit-route general proof remain open. No gate count changes.

## Dated component evidence

**F21-A1 exact-fiber receipt (2026-12-11):** [Four exact-name Lean proofs](benchmarks/fault66-actual-prior-index-fiber-iff-proofs.json) show that equality of actual prior indices is equivalent to agreement on the reached raw prefix and the previously queried shared outputs. A nonempty reached cell is exactly that fixed fiber for any witness of its index. The conditional law of fresh outputs and the counted-child event are still open; this receipt does not accept Challenge 66.

**F21-A1 finite-cell receipt (2026-12-11):** [Four exact-name Lean proofs](benchmarks/fault66-actual-prior-cell-partition-proofs.json) partition the actual indexed reached event into disjoint finite prior-index cells and sum their measured masses exactly when cells are measurable. This prepares the cellwise source-law mixture. It does not prove a fresh-output law, counted-child inclusion or either literal host. Challenge 66 and all gate counts remain open.

**F21-A1 checked component (2026-12-11):** [Six exact-name Lean proofs](benchmarks/fault66-consumed-path-query-coverage-proofs.json) cover every fixed-path point by a strict prefix, include its proposed inputs in the path query set, identify the first-success consumed prefix, and derive its observations from that set. Equal full traces under fixed frames/keys then imply equal completed paths. The actual earlier raw/revealed-output fiber still must force trace-prefix agreement and cross-world completed-history equality; fresh-output mass, counted-child inclusion and both native hosts remain open. No result or gate closes.

**F21-A1 stronger checked component (2026-12-11):** [Three exact-name Lean proofs](benchmarks/fault66-completed-prefix-output-fiber-proofs.json) show that, for fixed stage frames and keys, agreement on the first run's consumed query pairs forces equal trace prefixes, first-success stopping points and completed paths. The unread trace suffix need not agree. The all-stage earlier raw/revealed-output fiber must still preserve selected keys and regenerated frames, then support the reached-history mass theorem and counted-child join. Challenge 66 and every F21 gate remain open.

**F21-A1 indexed-stage receipt (2026-12-11):** [One exact-name Lean theorem](benchmarks/fault66-indexed-completed-stage-fiber-proofs.json) proves a stage's completed path is fixed by the prior raw view and revealed outputs even when two worlds regenerate keys and global-prior frames separately, provided they share the supplied completed-history array. The remaining whole-run step must identify that supplied array with both actual arrays at every earlier stage and factor the reached event. F21-A1, fresh-output mass, counted-child inclusion and both native hosts remain open.

**F21-A1 actual-array receipt (2026-12-11):** [Two exact-name Lean proofs](benchmarks/fault66-actual-completed-array-fiber-proofs.json) identify actual completedHistory with its direct first-success trace and show that a stage-indexed family of equal prior raw views and revealed outputs on actual consumed prefixes forces equality of both actual 123-stage completed-history arrays. One reached-history prior projection must still imply that family; the whole reached-event factorization, fresh-output mass, counted-child inclusion and literal hosts remain open. No result or gate closes.

**F21-A1 reached-earlier-stage receipt (2026-12-11):** [Seven audited Lean names](benchmarks/fault66-reached-earlier-completed-fiber-proofs.json) prove that a single reached prior raw/output projection fixes every strictly earlier actual completed history across two source worlds. This discharges the earlier-stage part of the preceding note. Current-stage consumed-prefix causality at an arbitrary reached count, whole reached-event factorization, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**F21-A1 actual current-prefix receipt (2026-12-11):** [Three audited Lean names](benchmarks/fault66-actual-current-trace-prefix-proofs.json) make the current trace-prefix event equivalent across two raw/output source worlds using their separately regenerated keys, completed histories and global frames. Fixed-world reached predicates are invariant under global-prior frame installation. The cross-world stopping count and entire reached event, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**F21-A1 current stopping receipt (2026-12-11):** [Five audited Lean names](benchmarks/fault66-actual-current-stopping-fiber-proofs.json) prove prefix-local first-success reachability for the on-demand scan and equivalence of the combined current trace-prefix/consumed-count event under one reached raw/output projection. The generic list proofs pass at `-M 2048`; the actual source-world theorem passes at `-M 4096`. Cross-world earlier-stage success, the entire reached-event factor, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**Latest change:** [The paired original-entry Schoof/SEA cost proof](benchmarks/curve-counter-paired-original-complexity-proofs.json) passes on explicit matching-curve and family premises. F23 still needs paper/domain/edge/native-source/build forecast reconciliation. This component does not accept a new challenge result or close a gate. The 17-unit live table is [here](CURRENT_STATUS.md#work-units-inside-the-open-gates); the longer dated worklist below is historical.

**F23 follow-up:** [The original paired source contract](benchmarks/curve-entry-paired-complexity-family-proofs.json) now joins canonical default `O(n^58)` work and the finite joint `≤ 2^-128` bad-report count on the same input-and-draw family. F23 remains open for its paper/domain/edge/physical-source/native/build joins; the 63/3 and 11-gate totals do not change.

**F21-A1 follow-up:** [The indexed current-stage output-prefix theorem](benchmarks/fault66-indexed-output-prefix-causality-proofs.json) passes for equal earlier raw tables and agreement on the computed prior output query set, with supplied completed histories. Actual earlier-stage histories and the complete reached-history output fiber, fresh-output law and counted-child join remain open; Challenge 66 is not accepted.

**F21-A1 completed-history update:** [Ten further audited names](benchmarks/fault66-actual-completed-history-proofs.json) construct the bounded first-success consumed-prefix histories and prove self-consistency under global-prior frame installation. The current-prefix theorem now allows both raw sources to regenerate their own frames for one shared completed history. Equality of the actual completed histories across two source worlds, the whole reached-history output fiber and fresh-output mass remain open; no gate or challenge result closes.

**F21-A1 observation update:** [Ten audited names](benchmarks/fault66-proposed-observation-invariance-proofs.json) establish candidate classifier/victim invariance from proposed-pair agreement and stopping-point stability from consumed-point agreement, yielding a generic equal-completed-history interface. The actual earlier raw/revealed-output fiber must still imply its trace, point and consumed-observation hypotheses. No source-specific probability bound or Challenge 66 result follows yet.

## Historical closure snapshots (superseded)

The statements below preserve their original dated conclusions. They are **not a live worklist**. The [live snapshot](CURRENT_STATUS.md#snapshot-what-remains) and [machine ledger](LIVE_CLOSURE_LEDGER.json) supersede every count, gate state and “next” label below. In particular, Challenge 66 now has a scoped conditional acceptance; only 47 and 48 lack scoped challenge-result acceptance.

**Archived 2026-12-11 worklist:** At that date, the team tracked 17 units in 11 gates, including an open Challenge 66 result. Later [canonical proof](benchmarks/fault66-canonical-full-width-result-proofs.json) and [scoped acceptance](benchmarks/challenge66-scoped-result.json) superseded those Challenge 66 entries. The current queue has 11 units in 9 gates; its exact exits are [here](CURRENT_STATUS.md#work-units-inside-the-open-gates).

**2026-12-11 F21-A1 completed-stage component:** [Eight checked exact names](benchmarks/fault66-indexed-stage-causality-proofs.json) prove the all-stage-boundary deterministic fact: earlier selected slots fix every earlier stage's points and a common prefix of the full modeled visit schedule. The partial current-stage/full-event join, adaptive source-fiber law and counted-event inclusion remain open. This receipt does not accept F21-A1 or Challenge 66.

**2026-12-11 F21-A1 current-stage component:** [Nine checked exact names](benchmarks/fault66-indexed-current-prefix-causality-proofs.json) prove that first-`k` reserved keys fix the first `k` generated points, first-success consumed points and visit slots at the current stage. The whole-run reached-event composition and source-fiber/measurability law remain open. The 63/66 result and 11-gate counts do not change.

**2026-12-11 F21-A1 whole-run reached-event component:** [Eight audited exact names](benchmarks/fault66-native-reached-prefix-proofs.json) combine the earlier-stage and current-stage causal chains. The indexed modeled reached-history event and complete visit prefix are invariant under changes to raw tables at/after the reached cutoff, with the shared output function held fixed. The later prior-view theorem below factors this event; the product-counting/source-law join remains open.

**2026-12-11 F21-A1 prior-view factor:** [Four audited exact names](benchmarks/fault66-indexed-prior-source-fiber-proofs.json) factor the indexed reached-history event through earlier raw-table coordinates and the one shared output function for every stage, count and history. The existing counted-source reached-state interface and full prior/next/tail finite-product counting law have not been joined; F21-A1, 66 and all 11 gates remain open.

**2026-12-11 F21-A1 source-coordinate component:** [Ten audited names](benchmarks/fault66-indexed-source-coordinates-proofs.json) split the complete ideal source bijectively into prior tables/shared output, current table and tail; the actual indexed reached-history event uses only the prior projection. A generic theorem transports a uniform finite counting measure across such a bijection. The later ideal-source receipt below establishes marginal admitted-table conditioning; the counted-state joint interface, abort and zero-mass laws still need the join. F21-A1, 66 and all 11 gates remain open.

**2026-12-11 F21-A1 reached ideal-source component:** [Twelve audited names](benchmarks/fault66-indexed-ideal-source-law-proofs.json) identify the actual indexed reached-history predicate with a finite past-state set, prove its positive cardinality from a reached source, and show that a uniformly sampled complete finite ideal source leaves the current raw table uniform after conditioning on reached history and any admitted current-table set. This is marginal uniformity; the counted-source joint table/shared-output fiber, abort and zero-mass cases and exact good-child inclusion remain open. No gate or challenge count changes.

**2026-12-11 F21-A2 lower-mass route:** [Two audited names](benchmarks/fault66-state-dependent-lower-source-proofs.json) show that a `1/4097` good-child mass lower bound for each reached prefix suffices for the same whole `≤ 2^-128` wrong-or-missing theorem. This permits mixing fibers whose query pairs depend on earlier sampled keys. The actual prior-key/revealed-output fiber law, source-specific lower-mass inequality, abort/zero-mass handling and exact good-child inclusion remain open; **66 is not accepted**.

**2026-12-11 F21-A1 prior-query-set factor:** [Seven audited names](benchmarks/fault66-indexed-prior-query-set-proofs.json) prove that the indexed sampler keys, global prior pair set and installed frame prior are fixed by earlier raw tables for supplied completed histories. This closes the separate sampled-key function mismatch on each fixed-history slice. The actual completed-history/revealed-output fiber and its 1/4097 good-child mass remain open; the challenge and gate counts do not change.

**Archived status, 2026-12-11 (superseded):** [The exact 11-gate table](CURRENT_STATUS.md#read-this-first-exact-remaining-work) · [machine ledger](LIVE_CLOSURE_LEDGER.json). **63 scoped challenge results accepted; 47, 48 and 66 open, with no deferrals.** F07-B/C and F21-A/B are the four result gates; F22–F28 are seven additional research, source and release gates. F22, F23 and F27 still contain substantive work. The dated paragraphs below are evidence chronology; they are not extra open tasks or an alternative queue. Challenge 56 is conditional on unproved `H_RC4`; an unconditional RC4 population theorem would add a result gap under a stronger scope.

**2026-12-11 F21-A prior-event law:** [One audited Lean theorem](benchmarks/finite-adaptive-next-uniform-proofs.json) proves that a fresh independent coordinate stays uniform on its admitted set after conditioning a finite uniform product on any nonempty reached subset of prior states. Previous draws and the shared output function can be encoded in that prior state. The proof does not identify the actual 66 host history with such an event or establish the joint table/output-function law. The exact counted-event set bridge remains uncompiled after Lean recursion/heartbeat failures. F21-A, challenge 66 and all 11 gates remain open.

**2026-12-11 F21-A indexed prefix causality:** [Four audited Lean names](benchmarks/fault66-indexed-prefix-causality-proofs.json) prove that a stage trace's first `k` choices and reached-prefix membership of length `k` are unchanged by altering later reserved tables, so long as the earlier sampled keys and shared output function agree. This checks within-stage prior-only dependence. Across-stage history/source-fiber identification, the joint source law, sampler abort and the exact counted-event inclusion remain open. F21-A and 66 stay open.

**2026-12-11 F21-B visit/stream advance:** [Ten audited names](benchmarks/fault66-indexed-native-stream-coupling-proofs.json) prove modeled chronological reserved-slot visits, visit/candidate-count equality and sequential consumed-prefix supply with a finite raw-word cap. Actual Python/C# source-to-model and F21-A adaptive law remain open. No result or gate count changed.

**2026-12-11 F21-A/B index-freshness advance:** [Eight audited names](benchmarks/fault66-native-visit-freshness-proofs.json) prove that modeled visited slots strictly increase and never repeat across early stage stops. This is the deterministic prerequisite for an adaptive fresh-table law, not that law itself. The attempted counted-good-event set bridge exceeded Lean kernel memory; F21-A/B and 66 remain open.

**2026-12-11 F21-B all-branch sampler advance:** [Fifteen audited names](benchmarks/fault66-native-stream-windows-proofs.json) extract complete reserved tables from any sufficiently long sequential raw stream. Both completed requests and first reached exhaustion have exact first-good, scalar and consumed-word correspondence with a `256·requests` bound. Subsequent receipts prove frozen modeled-slot assignment and success-side modeled schedule preservation. Actual Python/C# control-flow mapping and F21-A source law remain open. No result or gate count changed.

**2026-12-11 F21-B frozen indexed assignment:** [Eight audited names](benchmarks/fault66-indexed-stream-assignment-proofs.json) place the extracted tables at a given modeled run's distinct chronological visit indexes on success and first reached exhaustion, with exact scalar labels, cost bound and unchanged unvisited fallback. The later [compatible schedule proof](benchmarks/fault66-indexed-stream-stability-proofs.json) shows that the nonexhausted modeled visit list survives replacement. Both native hosts and F21-A remain open. **63/66 results and 11 gates remain.**

**2026-12-11 F21-B modeled schedule stability:** [Twelve audited names](benchmarks/fault66-indexed-stream-stability-proofs.json) prove all-slot selected-key equality preserves traces, points and the complete 123-stage visit list. Common selected raw outputs at the original visited slots suffice, and every nonexhausted modeled run admits a finite sequential source witness plus assigned tables with the same resulting adaptive schedule and `≤256·visits` raw-word cost. The witness is existential, not an actual OS source law or a Python/C# host proof. F21-A source/event law and both host correspondences remain open. No result or gate count changed.

**2026-12-11 F21-B abort overapproximation:** [Three new and two rechecked names](benchmarks/fault66-abort-overapprox-proofs.json) prove represented reserved-slot exhaustion is inside the model's `samplerExhaustion` event and recheck the one-sided whole-result transfer. Exact first-abort adaptive prefix or native/synthetic abort-event equality is **not required** for 66's bound. The actual host must still map its sampler abort to an exhausted represented slot or charge another source failure, and it must agree with the model on clean runs. F21-A source law remains open; counts stay **63/66** and **11**.

**Latest F21-B component:** [The checked sequential raw-stream theorems](benchmarks/fault66-sequential-raw-coupling-proofs.json) match every finite successful list of reserved 256-word tables to a sequential stream of consumed prefixes with exact scalar and draw-count equality. A following reached exhausted table consumes all 256 words and aborts. Actual Python/C# visit order, observations and F21-A source law remain open; challenge and gate counts do not change.

**F21-B loop-control component:** [The seven-name tail-recursive bridge](benchmarks/fault66-native-loop-schedule-proofs.json) agrees with the 123-stage indexed counted model on result, final-bit readout and counters. A paired Python/C# two-stage fixture with one rejected raw word passes. Actual point/observation mapping, visited-slot order and source law remain open; the challenge and gate counts do not change.

**F21-B modeled-result join:** [Two checked Lean names](benchmarks/fault66-native-modeled-host-result-proofs.json) equate the source-shaped loop's optional scalar with the existing finite-source host result and inherit its indexed conditional `≤ 2^-128` wrong-or-missing bound. The actual Python/C# visit/point/observation mapping and F21-A source law remain open. No challenge or gate count changed.

**F21-A C# raw mask component:** [Eight checked names and paired native vectors](benchmarks/fault66-csharp-raw-mask-proofs.json) prove the exact 16-byte top-bit mask, big-endian reduction modulo `2^125`, generic sampler equality and eight-to-one finite fibers. They do not prove OS byte uniformity or the adaptive reached-history law. Challenge 66 and all gate counts remain open.

**F21-B observation semantics:** [Five checked names](benchmarks/fault66-native-observation-bridge-proofs.json) prove an early-return prefix walk equals the oracle, its classifier equals `classify`, and both stage functions equal those in the full 125-bit modeled theorem for arbitrary group points and bit lists. Native point construction and visited-slot/source joins remain open. No result or gate count changed.

**F21-B candidate-point component, 2026-12-11:** [Five checked names](benchmarks/fault66-native-scalar-point-proofs.json) prove the host-shaped scalar loop, exact sampled point and non-infinity on the certified base-point order domain. The native add/group-law mapping, sequential visited-slot order, F21-A source law and complete 66 result remain open. Counts stay **63/66** and **11 gates**.

**F21-B affine-coordinate refinement, 2026-12-11:** [Five checked names](benchmarks/fault66-native-affine-scalar-proofs.json) prove that the explicit all-branch raw affine-add program and source-shaped scalar loop return the encoded certified group point, never the infinity sentinel for an admitted sampled key. Native integer inversion/canonical-coordinate mapping, actual sequential slot visits and F21-A remain open; no acceptance count changed.

**F21-B manual-inverse refinement, 2026-12-11:** [Eight checked names](benchmarks/fault66-native-manual-affine-scale-proofs.json) connect the manual Euclidean inverse to all affine-add branches and prove an error-free raw-coordinate scalar loop for admitted points; the Challenge 66 candidate returns finite coordinates. The paired short-route Python/C# fixture passed after a task-local dotnet build. Native integer/field representation, actual sequential visits, F21-A and the full result remain open. Counts stay **63/66** and **11 gates**.

**Modeled F21-B whole-loop receipt, 2026-12-10:** [The indexed 123-stage cost proof](benchmarks/fault66-full-loop-counts-proofs.json) checks stop-on-missing-stage semantics, exact result agreement and ≤52,899,840 reached-stage candidates with queries ≤ candidates. Python/C# source/counter/terminal and sampler-abort mapping and F21-A reached-history source law remain open. Live totals are **63/66 accepted, 47/48/66 open, four challenge acceptance gates and seven release gates**.

**Conditional indexed host result:** [The checked F21-B theorem](benchmarks/fault66-indexed-modeled-host-result-proofs.json) now supplies the full 125-bit modeled wrong-or-missing bound with the indexed trace and point list; recorded realization and terminal prefix are discharged. The actual adaptive source law and Python/C# online-loop/observation/terminal correspondence remain open. No challenge or gate count changed.

**Indexed raw-trace refinement:** [The checked F21-B receipt](benchmarks/fault66-indexed-raw-trace-proofs.json) now joins stage/candidate raw tables to the constructed and sampled traces, exact accepted scalar and recorded realization. The Python/C# controlled bounded-sampler fixture passes. Full host observation/terminal inclusion and the F21-A adaptive source law remain open; the challenge and gate counts below are unchanged.

**Observed-state child refinement:** [The checked pointwise Lean receipt](benchmarks/fault66-observed-state-good-prefix-proofs.json) connects a counted good pair to the actual observed-state constructed trace. F21-A still needs an efficient set-level interface for this implication and the actual reached-history source certificate; F21-B still needs the 125-bit Python/C# join. The 63/66 and 11-gate counts below are unchanged.

**Earlier F21-A component:** [The constructed good-child proof](benchmarks/fault66-constructed-good-child-proofs.json) establishes the exact sampled index and successful next child at every strict prefix of the constructed bounded trace. The later observed-state proof above transports this pointwise implication; source identification, set-level event wiring and host inclusion remain open.

**Earlier acceptance snapshot, 2026-12-10:** [Current closure ledger](CURRENT_STATUS.md) · [machine ledger](LIVE_CLOSURE_LEDGER.json). **63/66** challenge results are accepted on stated domains; **47, 48 and 66** remain active and open. [F07-A's public-input join](benchmarks/padding-public-selected-route48-proofs.json), [F21-A's conditional composition](benchmarks/fault66-curve-conditional-source-law-proofs.json) and its new [fixed-prior finite-source law](benchmarks/fault66-fixed-prior-uniform-next-proofs.json) are checked components. **F07-B/C and F21-A/B are the four open challenge-result tests; F22–F28 are seven separate paper, source, build and release gates.** None is deferred. Challenge 57 is accepted under its explicit full-service pair law, with four paired host cases; fixed SHA/HMAC is not proved. Challenge 66's signed-source and 32-bit results are separate scoped routes, not acceptance of the 125-bit route. Its adaptive reached-history identification, host trace inclusion and complete bounded 125-bit receipt remain open. No marginal or fixed-frame law supplies the required conditional adaptive law.

## Historical checkpoints and component receipts

The dated paragraphs below describe their original checkpoints. Their old “next,” “current,” “open,” and “deferred” wording is **not live status**. The old 57-row JSON receipts are immutable evidence for their checkpoint. For today's exact task list, use [the four challenge gates](CURRENT_STATUS.md#exact-open-challenge-gates) and [the seven release gates](CURRENT_STATUS.md#remaining-cross-challenge-and-release-gates).

The challenge 60 whole mathematical theorem now joins the computed manual
client, its complete wrong-or-missing result event, a 2^-128 finite count and
all-outcomes source/fallback work. The exact-name Lean 4.35.0-rc3 audit passes
at `-M 3072` with standard axioms only. [Whole-result receipt](benchmarks/twist60-whole-math-proofs.json)
The deterministic Python/C# KDF/MAC source law and implementation mapping
remain final-audit obligations; the finite model does not certify SHA/HMAC.

F22-T3 reconciles the paper, challenge and probability ledgers. The research guide now shows the active figures and separates the proved curve-counter results from the full curve-family probability law. The current Wang and Naito record retains all 14 dispositions and four unresolved observations. The RC4 whole-cookie bound retains its explicit population and sampling premises. F22-T2 remains open. [Ledger reconciliation](benchmarks/research-ledger-reconciliation.json)

F22-T1 verifies that all 256 registered mathematical clauses have a stated domain, law, cost scope, boundary and exact local proof mapping. The 5,737 declaration references identify 5,507 distinct checked names. Eighty-two bundles use normalized cost scope text. Their work claims come from their exact mapped declarations. Nineteen P16–P18 bundles have reviewed edition sections, with exact per-clause primary attribution still open. [Complete paper map](PAPER_SCOPE_ALL_43.md) · [Clause coverage receipt](benchmarks/paper-clause-coverage.json)

F22-T2 now has a local edition comparison and five fresh arithmetic proofs. The challenge 61 erratum uses the exact local base order and states the full-group generator case separately. The audit retains the open public-edition attributions and exact mathematical matches. [Errata evidence review](ERRATA_EVIDENCE.md)

The mathematical correction for challenge 41 is now checked. For a positive modulus `N` and multiplier `S`, put `d = gcd(N,S)`. Multiplication on all canonical residues has an inverse exactly when `d=1`. Its image has `N/d` elements, the canonical multiples of `d`, and each has exactly `d` preimages. When `d>1`, the distinct inputs `0` and `N/d` have the same output. The proof applies to arbitrary positive moduli and includes the factor case in the erratum. Public-edition wording still needs pinned local evidence. Eleven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a Windows job peak of 2317.3 MiB. [Residue multiplication proof receipt](benchmarks/canonical-residue-multiplication-proofs.json)

The arithmetic behind the local challenge 60 sign correction is now checked. Modulo a period `n`, the reflection `c?x` belongs to the sign class of `x` exactly when `n ? c` or `2x ? c (mod n)`. For two positive periods let `P` be their least common multiple, and let `D` be the least common multiple after replacing each period that divides `c` by one. With `g = gcd(D,2)`, the number of inputs in `[0,P)` preserving both sign classes is `(P/D)?g` when `g ? c` and zero otherwise. The coordinate-specific join remains open. Eleven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a Windows job peak of 2342.8 MiB. Direct enumeration agreed in 8,688 finite cases. [Modular sign reflection proof receipt](benchmarks/modular-sign-reflections-proofs.json)

F23-T1 is checked for the actual original-entry Schoof and SEA work reports. Their full-radius degrees are 14 and 29. On canonical bounded-setting inputs, the field-width degrees are 14 for Schoof and 58 for default SEA. The supplied-limit SEA theorem keeps its explicit growth premises. The full A6e.2 join and final serial-build forecast remain open. [Curve complexity](CURVE_COUNTER_COMPLEXITY_WORK.md)

The ordinary Schoof auxiliary-prime product now has a checked compact cutoff. For a field characteristic p at least 3 and a scale s at least p with bit length n, the product at max(1024, 6n+12) exceeds 8s after excluding two and p. The standard Hasse and wide targets, both selector prefix invariants, and the existing 32-bit arithmetic domain have checked bounds. The cutoff for 256 bits is 1,548, compared with the earlier bound of 69,632. Eight declarations passed Lean 4.35.0-rc3 at -M 2048, with a Windows job peak of 3650.4 MiB under a 4 GiB cap. The full A6e.2 reconciliation remains open. [Compact auxiliary-prime proof receipt](benchmarks/schoof-compact-prime-bound-proofs.json)

Both original Lean selector programs now have completion and counted work proofs using the compact cutoff. Lean identifies the compact prime product with the existing product. Completion uses the signed-range premise for each host policy and the proved odd selector fuel bound. At 512 verification terms, the allocation formula fits signed 32-bit cell counts exactly through a 3,817-bit field width. Intermediate earlier bounds used 20,480 for 256-bit fields, while this proof uses 1,548. Eight declarations and the characteristic-skip probe passed Lean 4.35.0-rc3 at -M 2048. Three local modules were rebuilt with 41 source-pinned cached imports, including 15 previously pinned objects. The Windows job peaked at 4351.8 MiB. The mixed-cache times are recorded in the proof receipt. [Compact selector completion proof receipt](benchmarks/schoof-compact-selector-completion-proofs.json)

The generated SEA controller now has a checked typed prefix using the compact cutoff. Its actual selected list agrees with the successful conversion, and every selected generator meets the existing counted work bound at the compact level. For an admitted field of at most 3,817 bits and 512 verification terms, the allocation formula establishes the exact signed native input domain for every selected step. Seven declarations passed Lean 4.35.0-rc3. Four local modules were rebuilt against 1,971 source-pinned cached inputs, with 44 prior object hashes reproduced. The SEA check used -M 3072 and peaked at 5853.3 MiB in its Windows job. The broader F23 reconciliation and host validation remain open. [Compact SEA prefix and native-domain proof receipt](benchmarks/sea-compact-generated-auxiliary-proofs.json)

The compact budget now covers the original SEA entry on every outcome, including invalid and rejected inputs. It bounds counted work plus retained state under the sampler word-width and signed selector premises and is no larger than the published budget. The actual selected list has total generator work bounded by the selector fuel times the compact per-generator price. Accepted raw inputs return the exact point count under the compact selector range. With at most 3,817 field bits and 512 verification terms, the original report identifies the prefix whose selected steps all fit the signed native domain. Eight declarations passed Lean 4.35.0-rc3. The audit rebuilt 5 local modules against 1,973 source-pinned cached inputs and matched 46 prior objects. The Windows job peaked at 5865.0 MiB with -M 3072 for the SEA modules. The broader F23 reconciliation and host validation remain open. [Compact original SEA budget proof receipt](benchmarks/sea-compact-original-budget-proofs.json)

The original SEA field admission accepts every admissible prime below 2^64 without sampling. For larger primes, admission succeeds exactly when each capped row contains a draw that survives the original byte decode and mask. With independent uniform masked words, the finite count of wrong or missing point counts gives failure at most `2^-bits` when `rounds <= 2^slack` and `cap >= bits + slack`. For example, up to 256 rounds and at least 136 draws per row suffice for 128 failure bits. The theorem uses an actual prime, passing curve and matching guards, positive rounds and the compact signed-selector room. Each byte table must realize the prescribed masked words. The composite-input and host entropy checks remain separate. Fourteen declarations passed Lean 4.35.0-rc3. The Windows job peaked at 5869.4 MiB. [Original SEA prime admission and order proof receipt](benchmarks/sea-entry-admission-probability-proofs.json)

The original sampler's fixed-width byte decoder and mask now have an exact finite counting law. Every masked table has the same number of raw byte preimages, and the generated byte provider supplies the exact word width. The original SEA and classical Schoof reports inherit the wrong-or-missing order bound under uniform independent raw bytes, a prime modulus and each counter's deterministic input guards. Both always succeed below 2^64. At larger primes, when both counters share the same table, either fails on exactly the same exhaustion event. Up to 256 rounds and a cap of at least 136 draws per round give the shared 128-bit bound. The point-count bound assumes an actual prime and a uniform byte provider. Sixteen declarations passed Lean 4.35.0-rc3. The Windows job peaked at 5873.2 MiB. [Schoof and SEA raw-byte order proof receipt](benchmarks/curve-entry-raw-order-probability-proofs.json)

For field moduli at least 2^64, the actual bounded primality predicate now has a checked classification bound that includes wrong answers and exhaustion. The proof identifies each sampled witness with the first accepted byte word and applies the proved one-quarter strong-liar count on the exact interval 2 through n-2. For odd composites, false acceptance and exhaustion each receive half the failure allowance. Even moduli reject deterministically. With independent uniform raw bytes, 65 to 256 rounds and at least 137 permitted draws per round give total failure at most 2^-128. A correct composite rejection implies that both original admission reports reject. The seven-base composite branch below 2^64 and host entropy validation remain open. Sixteen declarations passed Lean 4.35.0-rc3. The Windows job peaked at 5904.4 MiB. [Large-field classification proof receipt](benchmarks/curve-entry-composite-soundness-proofs.json)

The optional exact field test now has a bounded Pratt certificate check and a complete manual trial-factorization fallback. For any supplied certificate and positive rounds, it returns the correct small-field verdict. A valid certificate uses zero fallback factor tests. The audit bounds the two work counts separately. At larger candidates the alternative uses the original field-test result. With independent uniform raw bytes, 65 to 256 witness rounds and at least 137 draws allowed per round give a wrong-or-missing verdict rate of at most 2^-128 for every candidate modulus. Accepted small primes discharge the field premise of both original order theorems under their input guards. Separately, the original trial screen rejects composites with a listed divisor, and the original field test is exact below 41^2. The remaining original seven-base composite cases, host integration of the alternative and host entropy validation remain open. Seventeen declarations passed Lean 4.35.0-rc3. The Windows job peaked at 5904.4 MiB. [Certified field decision and order proof receipt](benchmarks/curve-entry-certified-primality-proofs.json)

The original Schoof and SEA reports now have a joint finite contract for the same supported prime-field curve with independent raw byte tables. Their combined work and retained-state charge is bounded on every outcome by the sum of the checked signed-input budgets. The bounded-setting canonical case with default matching uses degree 58 in the field bit length. The exact failure count on the product space adds every left failure paired with any right draw, plus every successful left draw paired with a right failure. With 1 to 256 rounds and a cap of at least 137 draws per row, the chance of a wrong or missing curve order or excess modeled work is at most 2^-128. Two independently sampled certified field decisions also meet that target at 65 to 256 rounds and a cap of at least 138. The uniform raw byte and input-domain premises remain explicit. Ten declarations passed Lean 4.35.0-rc3. The Windows job peaked at 6190.3 MiB. [Paired Schoof and SEA order and work proof receipt](benchmarks/curve-entry-paired-contract-proofs.json)

A reversible layout moves each unused row suffix behind the words consumed by later rounds. It preserves both the answer and consumed-word count in every bounded-sampler report. The original field test's sampled branch produces the same verdict and draw count as the trace through the first exhausted sample or rejecting witness. For n at least 2^64, 65 to 256 rounds and a cap of at least 137 draws, the wrong-or-missing verdict density is at most 2^-128 under uniform finite raw byte words. Fourteen declarations passed Lean 4.35.0-rc3. The largest Windows job peak was 5902.4 MiB. Host entropy and the full F23 reconciliation remain open. [Sequential field-decision proof receipt](benchmarks/curve-field-sequential-probability-proofs.json)

After the first field decision stops, the next decision can start at its exact draw count on the same uniform stream. Changing any later words preserves the first report. Any two events on the verdicts and draw counts have the exact product of their separate window counts. With the same n at least 2^64, fixed configurations of 65 to 256 rounds and caps of at least 138 draws give a total probability of a wrong verdict or exhaustion of at most 2^-128. Eighteen declarations passed Lean 4.35.0-rc3. The Windows job peaked at 5911.0 MiB. Host entropy and the full F23 reconciliation remain open. [Shared-stream field-decision proof receipt](benchmarks/curve-field-shared-stream-proofs.json)

The original Schoof and SEA reports satisfy their combined arithmetic and retention bound on every input stream in the supported prime-field domain. Below 2^64 both counters return the exact order for every supplied table under the curve and matching guards. At larger prime moduli, exact order and bounded work are equivalent to both field decisions accepting. The second admission starts at the first admission's draw count. On a uniform byte stream, 1 to 256 rounds and at least 137 draws per round bound a wrong or missing order or excess modeled work by 2^-128. Seven declarations passed Lean 4.35.0-rc3. The Windows job peaked at 6184.0 MiB. [Shared-stream order and work proof receipt](benchmarks/curve-entry-shared-stream-contract-proofs.json)

The complexity checkpoint still matches its six pinned inputs. A6e.2 requires closure of the nine open challenge mathematics rows (47, 48 and 60?66) and the subsequent errata reconciliation. [Complexity checkpoint](benchmarks/curve-counter-complexity-source-checkpoint.json) [R10 acceptance criteria](PURE_MATH_EXECUTION.md)

The provisional F23-T3 forecast covers the verified 5,644-module candidate graph. Observed timings total 12.92 compiler-hours across 1,528 modules. 773 come from current source receipts and 755 come from the published baseline with matching target sources. The four fresh batches check every local Lean dependency as well as the target source. The 4,116 untimed modules are listed individually. Assigning each the observed median of 12.336 seconds gives an illustrative total of 27.02 compiler-hours. The audit records 303 Windows job peaks above 2 GiB by module, seven modules with recorded lower-cap failures, and a separately recorded 3 GiB failure followed by a successful 4 GiB retry for GF128Rabin. The combined declaration audit, aggregate retry duration and final registration remain open. [Provisional serial-build forecast](benchmarks/mathematics-release-build-forecast.json)

The F24 provisional inventory contains **17,687 distinct exact names**. The current receipt union contributes 12,003 audited names after deduplicating 8,949 repeated claims. All 8,691 names in the historical publication at `55872332` are listed in the current Lean audit files. The inventory carries forward the 5,684 historical names outside the current receipt union. Challenge 42 has five supplemental entries whose exact audits are recorded in the companion proof receipt. The initial draft order is available with the exact name inventory. Run `python scripts/inventory_mathematics_proofs.py export` for the exact name and source provenance and draft order. [Provisional name and source inventory](benchmarks/mathematics-candidate-inventory.json)

Lean 4.35.0-rc3 parsed the headers of all 5,644 current candidate modules and reproduced the draft order and all 10,644 project dependency edges. The 803 historical direct files match their published Git contents. 581 match byte for byte and 222 differ only in line endings. All 5,644 Lean sources and three build configuration files match the current Git blobs after line-ending normalization. The final registration and combined fresh proof build remain open. [Candidate source graph receipt](benchmarks/mathematics-candidate-source-graph.json)

The candidate-integrity preflight scanned all 5,644 Lean files for the configured proof markers, retaining string contents. The scan returned zero violations. The current receipts and the 8,691-name published axiom report give the expected axiom set for each of the 17,687 candidate declarations. Every retained set uses standard Lean axioms, and the 3,007 overlapping entries agree. All 3,531 pins from the published archive replay from Git. For 5 files, the receipt records their mixed LF and CRLF layouts so that the original SHA-256 values can be reconstructed from normalized source. The fresh combined exact-name audit and the statement-premise reconciliation are still open. [Candidate proof-integrity receipt](benchmarks/mathematics-candidate-integrity.json)

Every new run in a nested refinement has a distinct deleted predecessor. The total number of new runs across a finite chain is at most the number of points deleted. For original run lengths `n_i`, the exact worst-case component count over all retained subsets is `K = sum_i ceil(n_i/2)`. Keeping alternate points independently in each original run attains `K`. A sequence of `m` supplied normalized masks with component counts `b_j` uses at most `m*K + sum_j max(0,b_j-1)` endpoint-pair visits. Nine declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2131.8 MiB. F07 still requires the mask-generation and termination bounds and the joint failure law for its admitted recurrence. [Interval refinement work proof receipt](benchmarks/finite-interval-refinement-work-proofs.json)

A single sweep of supplied normalized interval lists now returns the exact common-point count and least common point. It keeps one current suffix per list and aggregates interval lengths as it runs. Given `k` lists with `N` total intervals, it drops exactly one head per successful round, takes at most `N` such rounds and uses at most `k*(N+1)` head visits including the terminal check. Ten declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2122.4 MiB. The admitted recurrence still needs bounds on input-list generation and a total failure bound under its sampling law. [Interval sweep proof receipt](benchmarks/finite-interval-sweep-proofs.json)

The generated-input sweep uses a cached head per source. A supplied natural-number quota that strictly decreases after each produced interval bounds that source's remaining length and sets the sweep fuel. Lean verifies the same exact count and least point as the finite-list sweep. The number of generator calls is exactly the number of sources plus the number of completed rounds, including requests that discover the end of a source. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2114.4 MiB. F07 still needs a generator and a per-call work bound on the admitted domain, along with termination and the total failure bound for its recurrence. [Generated interval sweep proof receipt](benchmarks/finite-interval-supply-proofs.json)

The generated-input sweep now tracks generator charges, head reads, and cursor-slot visits. If each pull spends at most its state's potential after accounting for the potential of its successor, the initial potential sum `P` bounds every generator charge in the run, including exhausted pulls. For `k` sources and `r` completed rounds, the sum of the three counted costs is at most `P + k*(2*r+1)`. A per-call cap `L` and decreasing quota `q` give valid potential `(q+1)*L`. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2121.2 MiB. F07 still needs an admitted generator with verified charges, termination of its full recurrence, and a joint failure bound. [Amortized interval sweep proof receipt](benchmarks/finite-interval-work-proofs.json)

A concrete generator now normalizes valid raw interval rows sorted by lower endpoint. It merges one overlapping or adjacent run per pull and preserves every covered point. The generator-backed sweep returns the exact count and least point for the original rows. For `k` rows containing `N` raw intervals and `r` completed rounds, generator inspections are bounded by `2*N+k` and the sum of counted generator and cursor work is bounded by `2*N+k+k*(2*r+1)`. Raw list lengths provide the initial fuel. Ten declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2120.0 MiB. F07 still needs to connect the production of its admitted input rows to this generator and prove termination and the joint failure bound for its full recurrence. [Sorted interval generator proof receipt](benchmarks/finite-interval-normalize-proofs.json)

Finite conditional first moments provide a progress route for the interval recurrence. Given live-rank contraction by `retain/scale < 1` in every observed finite history fiber, the moment bound uses horizon `(retain/(scale-retain)+1)*(bits+1+clog2(initialRankCap))` with integer division. A separate first-fault count charges each affected seed once. Per-history first-fault density at most `2^-(bits+1+clog2(horizon))` and the rank bound yield total failure density at most `2^-bits` when the fault event includes exhaustion. Ten declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2254.8 MiB. F07 still needs a live-rank contraction or other termination premise and the first-fault law for its admitted recurrence, together with the work bound for producing its sorted rows. [Conditional moment proof receipt](benchmarks/finite-conditional-moment-proofs.json)

F07 still needs a finite progress and work bound for the integer interval recurrence, the applicable dependent-sampling law and a joint failure bound at most `2^-128`. F15 and F16 retain their recorded curve and integer-arithmetic obligations. See the [mathematical round cards](MATHEMATICS_FINISH_ROUNDS.md#f07).

Lean has checked an exact count for a window selected by its preceding words. If a history event depends only on those words, the count of streams satisfying that history and a window event, multiplied by the number of possible windows, equals the history count times the count of windows in the event. This gives the uniform window law whenever the history has positive mass. The capped sampler determines its answer and consumption count from the words it consumes, so the law applies immediately after one request, including exhaustion. [One-request proof receipt](benchmarks/finite-stopped-window-proofs.json)

A second proof covers any fixed finite schedule of capped requests. Each request starts after the words actually consumed by the previous requests. When a uniform finite stream is long enough to cover the sum of the caps, the joint probability of per-request events is the product of their single-request probabilities. The events can specify accepted values, exhaustion or consumption counts. Eleven new declarations passed Lean 4.35.0-rc3 at `-M 2048`. Applying the sampler law to the admitted F07 process, proving its finite recovery cap and proving its whole failure bound remain open. [Schedule proof receipt](benchmarks/uniform-below-schedule-proofs.json)

The next finite window and its event can now depend on the observed prefix. For each state, Lean verifies the exact conditional count and weights the state bounds by their history counts. The proof combines any finite collection of such events on the same uniform stream. Bounds at each state and a sufficient sum of allocated budgets give a joint power-of-two bound, including `2^-128` when the allocation supports it. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048`. Proving the interval recurrence progress and its specific event bounds remains open. [Prefix-dependent budget proof receipt](benchmarks/finite-prefix-budget-proofs.json)

The finite count theorem now also gives a product bound for a streak of tests. At each step, the prefix state records membership in the prior history, and the next history intersects it with the new test. It suffices to bound the test in states belonging to the prior history. Over `n` such steps, a per-step bound of `2^-b` gives a total count at most `2^(-b*n)` times the starting count. The integer inequalities also cover empty histories. F07 still needs its recurrence-specific event and work bounds. Four declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2190.4 MiB. [Prefix product proof receipt](benchmarks/finite-prefix-product-budget-proofs.json)

For a finite prefix-free family, a prefix of length `d` in a word space of length `T` over an alphabet of size `q` contributes exactly `q^(T-d)` completions. If a subsequent window of length `w` permits `m` values, its count is `m*q^(T-d-w)`. Lean sums these contributions across the different prefix and window lengths and proves the exact unmatched count by subtracting the covered count from `q^T`. F07 still needs the corresponding prefix and event premises for its recurrence. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2197.2 MiB. [Finite prefix code proof receipt](benchmarks/finite-prefix-code-proofs.json)

The capped sampler now instantiates the exact prefix count. Every reached transcript records the result, the number of consumed words and those words. Agreement on that prefix forces the same transcript, so the reached prefixes are mutually exclusive. A following event may depend on the sampler result and choose its window width, provided that window fits the finite source. Summing its exact counts over the transcripts covers accepted and exhausted outcomes. F07 still needs its recurrence-specific stall counts and work bound. Six declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2340.7 MiB. [Capped sampler transcript proof receipt](benchmarks/finite-prefix-transcript-proofs.json)

The closed-form sampler count uses alphabet size `q`, `R` letters rejected by the bound and `A_v` letters encoding an accepted value `v`. In a source of length `T`, the report that returns `v` after `k+1` words occurs for exactly `R^k * A_v * q^(T-k-1)` streams, provided `k` is below both the attempt cap and `T`. Exhaustion consumes `m = min(cap, T)` words and occurs for exactly `R^m * q^(T-m)` streams. Every impossible report has count zero. This applies to the finite sampler itself, including short sources. F07 still needs the recurrence-specific stall counts and overall work and failure bounds. Five declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2368.6 MiB. [Capped sampler closed-form proof receipt](benchmarks/finite-capped-sampler-counts-proofs.json)

The upper-tail proof covers stalls at arbitrary positions. Give each step a positive scale `d_i` and an upper numerator `p_i <= d_i` for its conditional stall probability. The tail numerator at threshold `k > 0` updates as `(d_i - p_i) B_i(k) + p_i B_i(k - 1)`. The denominator is the product of the scales. A positive rank after `n` steps requires at least `n + 1 - r` stalls if the initial rank is bounded by `r` and each unmarked step strictly decreases a rank that remains positive. Lean also combines two risks with different denominators into one power-of-two budget, allowing their events to overlap. F07 still needs a concrete rank, local stall numerators and a total work and failure calculation. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2204.9 MiB. [Finite prefix tail proof receipt](benchmarks/finite-prefix-tail-budget-proofs.json)

For a uniform conditional stall bound `p/d < 1`, set `h = floor(p/(d-p)) + 1`. Lean proves `2*p^h <= d^h`, so each additional group of `h` consecutive stalls halves the count bound. For an initial rank bounded by `r`, `r*h*(b + ceil(log2 r))` steps suffice for an unfinished-rank probability at most `2^-b`, with the ceiling-log term defined to be zero for `r = 0`. The bound assumes nonincreasing rank, the checked prefix description of each stalled block and the conditional bound on its histories. F07 still needs the concrete recurrence rank and stall estimates, the cost per step, and the joint bound with sampling exhaustion. Five declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2235.0 MiB. [Finite rational progress proof receipt](benchmarks/finite-rational-progress-proofs.json)

The adaptive sampling proof allows the next bound and attempt cap to depend on all earlier reports. For `N` requests with caps at most `M`, a uniform source of length at least `N*M` supplies every requested window. Conditioned on a reached prefix state, a request with cap `a` exhausts on exactly `R^a` of its `q^a` next windows, where `R` letters are rejected and `q` is the alphabet size. The same conditional law gives exact counts for any report event, including an accepted value paired with its consumption length. A union bound covers the event that any recorded request exhausts. If at least half the alphabet is accepted at every reached state, caps of at least `b + ceil(log2 N)` bound whole-run exhaustion by `2^-b` for `N >= 1`. F07 still needs the concrete recurrence rank and stall estimates, its step costs, and an allocation that combines unfinished progress and exhaustion. Ten declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2378.7 MiB. [Adaptive capped sampling proof receipt](benchmarks/uniform-below-adaptive-proofs.json)

The shared-stream theorem combines unfinished progress and adaptive sampler exhaustion at `2^-(b+1)` each, so any event contained in their union has probability at most `2^-b`. The events may overlap. For every source stream, `N` requests of cap at most `M` consume at most `N*M` words. Each request is charged for its actual report, including exhaustion. With `S` progress steps costing at most `C` each, fixed request charge `F` and per-word charge `W`, the total charge is at most `S*C + N*(F + W*M)`. This includes exhausted runs and uses the explicit assumptions on each local charge. F07-T3 still requires the actual recurrence rank and conditional stall counts, the source failure-event inclusion and concrete local costs. Three declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2378.0 MiB. [Shared-stream work and risk proof receipt](benchmarks/finite-joint-work-budget-proofs.json)

A set of `k` points in a range of size `N` has at most `min(k, N - k + 1)` runs of consecutive points. Lean proves the number is exactly the length of any representation using nonempty, separated intervals, and constructs a set attaining the upper bound for every `k <= N`. A sequence of strict subset steps lasts at most the number of elements it loses. Six declarations passed Lean 4.35.0-rc3 at `-M 2048`. F07 still needs a domain-specific bound on steps that leave the set unchanged, and its concrete finite work and failure bounds. [Finite run bounds proof receipt](benchmarks/finite-run-bounds-proofs.json)

The explicit interval storage obstruction is now checked in Lean. For an integer `m >= 1`, the preimage of `[0, m)` under multiplication by `m+1` modulo `2m+1` is exactly the set of even integers in `[0, 2m)`. Any exact cover by ordinary integer intervals needs at least `m` intervals, even if overlap is allowed. Singletons attain the bound. Taking `m = 2^k` gives a modulus of at most `k+2` bits and an exact minimum of `2^k` intervals. The full residue range has one run, so when m is greater than one, this proper-subset step shows why component count cannot serve as a nonincreasing rank in general. Applying the bound to F07-T3 still requires a work proof on its actual recurrence domain and a whole failure bound. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2132.2 MiB. [Interval fragmentation proof receipt](benchmarks/modular-interval-fragmentation-proofs.json)

For two supplied lists of nonempty, sorted, separated closed intervals with lengths `n` and `m`, the intersection scan emits the exact intersection in the same normalized form. It examines at most `max(0, n+m-1)` pairs of heads and emits at most one interval per examined pair. Both bounds are attained when one list is a single interval covering every interval in the other list. This accounts for the scan after the normalized lists are supplied. F07-T3 still needs a size and cost bound for producing those lists on the admitted recurrence domain and its concrete failure-event inclusion. Four declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2110.2 MiB. [Interval intersection proof receipt](benchmarks/finite-interval-intersection-proofs.json)

The rank for exact interval refinement is the represented point count minus one. Lean computes the count by summing the inclusive lengths of the separated intervals. When a witness is retained, zero rank means that the represented set is exactly that singleton, and a refinement drops the rank by exactly the number of removed points. For the checked intersection operation, the rank stays unchanged exactly when the filter already contains the entire previous set. A nonempty strict-refinement sequence has length at most its initial rank, which is at most `N-1` in a range of size `N`. F07-T3 still needs the recurrence-specific witness and exact refinement obligations, a conditional count for stalls, its work bounds, and the concrete failure-event inclusion. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2115.6 MiB. [Interval rank proof receipt](benchmarks/finite-interval-rank-proofs.json)

For a supplied Boolean predicate on a range of `N` points, the checked encoder makes exactly `N` predicate evaluations and emits the maximal included runs as sorted, separated intervals. For `k` included points the list has at most `min(k, N-k+1)` intervals, and every occupancy `0 <= k <= N` admits a predicate attaining that bound. Joining the encoder to the verified intersection scan gives exact intersection semantics and at most `max(0, L+floor((N+1)/2)-1)` head comparisons for a normalized input list of length `L`. The bounds count evaluations and comparisons, and the `N`-point scan can be exponential in the bit length of the range size. F07-T3 still needs the actual recurrence work bound and its concrete failure law. Six declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2120.9 MiB. [Finite interval encoding proof receipt](benchmarks/finite-interval-encoding-proofs.json)

A nonincreasing natural rank starting at most `R` can remain positive after `R` blocks only if a block started with positive rank and made no progress. For blocks of `L` tests, if every prefix state in an active stall history has conditional stall probability at most `2^-b`, the terminal positive-rank probability is at most `R * 2^(-b*L)`. The proof combines finite products and a union bound and uses only the given conditional counts. F07 still needs a rank, its recurrence-specific stall counts and the complete work bound. Four declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2195.8 MiB. [Finite block progress proof receipt](benchmarks/finite-block-progress-proofs.json)

F07-T4 has a checked fixed-width byte codec. Encoding and decoding are inverse on their accepted domains. The encoder rejects overflow, and the decoder rejects lists of the wrong length or elements outside the byte range. Widening adds exactly the requested number of leading zero bytes. For every limit `L` that fits the width, exactly `L` valid blocks decode below `L`. The eleven declarations passed Lean 4.35.0-rc3 at `-M 2048`. [Byte proof receipt](benchmarks/fixed-width-unsigned-byte-proofs.json)

Lean also verifies modular multiplication on canonical fixed-width blocks for every positive modulus that fits the width. A multiplier that is a unit permutes all canonical blocks. Its image is the exact encoding of the reduced product, the inverse restores every block, and the permutation preserves unit status and finite event counts. The proof includes all represented residues, including zero and nonunits. The eight declarations passed Lean 4.35.0-rc3 at `-M 2048`. The complete F07 result and whole failure bound remain open. [Modular permutation proof receipt](benchmarks/fixed-width-modular-permutation-proofs.json)

The fixed-width codec now also composes with manual modular exponentiation. For distinct primes `p` and `q`, a width that fits `p*q`, and positive exponents `e` and `d`, the two powers restore every canonical block exactly when `e*d` is congruent to `1` modulo `lcm(p-1, q-1)`. This includes all nonunits and both directions of the inverse. For a repeated prime, the block representing `p` witnesses failure modulo `p*p` for every power above one. Six declarations passed Lean 4.35.0-rc3 at `-M 2048`. This supplies an arithmetic dependency for F07 and F16, whose complete mathematical results remain open. [Power round-trip proof receipt](benchmarks/fixed-width-power-roundtrip-proofs.json)

Lean now verifies that a product of canonical blocks encodes the reduced product, agrees with the existing unit multiplication, and commutes with exponentiation on all represented residues. Adding leading zero bytes preserves both operations. The two-prime power permutation preserves the exact cardinality of every block event. Twelve declarations passed Lean 4.35.0-rc3 at `-M 2048`. F07 and F16 still need their full mathematical joins. [Fixed-width residue arithmetic proof receipt](benchmarks/fixed-width-residue-arithmetic-proofs.json)

F07-T4 is checked. For any unit `u`, exponent `e` and canonical residue block `x`, the exact byte operations satisfy `power_e(multiply_u(x)) = multiply_(u^e)(power_e(x))`. Both operations commute with adding leading zero bytes. Under the checked distinct-prime and inverse-exponent conditions, the identities hold as equivalences and the composed map preserves the cardinality of every event on the widened blocks. The residue `x` may be zero or a nonunit. F07-T3 still needs the recurrence-specific work and joint failure bounds. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 3222.6 MiB. [Fixed-width composition proof receipt](benchmarks/fixed-width-power-composition-proofs.json)

F16-T2 is checked for supplied distinct primes. For positive exponents, each prime-field component has period one at zero and its multiplicative order elsewhere. Their least common multiple is the exact period of the residue modulo the product. Compatible local exponent classes have one positive representative up to and including that common period, and CRT identifies the unique reconstructed power below the product. An inverse certificate modulo the exact period gives a fixed-width round trip for that residue. The existing global certificate covers every canonical block. F16-T1 and F16-T3 still need the group and quantified completion results. Nine declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 3217.1 MiB. [Exact power-period proof receipt](benchmarks/fixed-width-power-periods-proofs.json)

For F16-T1, the affine scalar equation on a supplied point of exact order `N` is now checked. With offset `a`, coefficient `c` and target coordinate `t`, a canonical solution exists exactly when `gcd(N,c)` divides the signed difference `t-a`. The fiber has size `gcd(N,c)` in that case and size zero otherwise. A unit coefficient preserves the exact order and nonidentity of the point, and the affine map is injective on canonical coordinates exactly for unit coefficients. For coefficient zero, the constant target has `N` preimages and all other targets have zero. F16-T1 still needs the domain-specific geometric instantiation. F16-T3 still needs the quantified completion result. Eleven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2282.1 MiB. [Cyclic affine fibers proof receipt](benchmarks/cyclic-affine-fibers-proofs.json)

For a supplied cyclic orbit of order `N>0`, exactly `?(d)` canonical indices have order `d` when `d>0` divides `N`, and every other order has zero indices. For an admitted `d`, the indices are precisely `(N/d)u` with `0?u<d` and `gcd(u,d)=1`. An ordered scan returns the least index, zero for `d=1` and `N/d` otherwise, or exhausts the range on an inadmissible order. The scan uses at most `N` index tests and the proof gives its exact prefix length. For `k` independent uniform indices, the all-miss probability is `(N?s)^k/N^k`, where `s` is the admitted totient count or zero. This settles the finite cyclic subproblem of F16-T3. Challenge-specific admission, original-input completion and the whole failure law remain open. Twelve declarations passed Lean 4.35.0-rc3 at `-M 2048` with a Windows job peak of 2386.5 MiB. Direct enumeration agreed on 4,944 order and scan cases and 300 tuple-count cases. [Cyclic exact-order proof receipt](benchmarks/cyclic-exact-order-indices-proofs.json)

For every finite cyclic group of order `N`, each positive divisor `d` occurs as an element order exactly `phi(d)` times. This applies to all prime-field unit groups, including the trivial unit group at prime two. The totient bound `d <= (1+floor(log2(d)))*phi(d)` gives a sufficient cap of `(N/d)*(1+floor(log2(d)))*bits` independent uniform full-group draws for all-miss probability at most `2^-bits`. Eleven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2680.5 MiB. F16-T3 still needs its original-input arithmetic admission and completion theorem and the full input and failure law. [Cyclic-order draw proof receipt](benchmarks/cyclic-order-draw-budget-proofs.json)

The recursive Lucas-Pratt verifier gives a quantified arithmetic certificate result for F16. A natural number is prime exactly when it has an accepted tree whose root has that label. For prime `p`, each accepted tree has at most `(floor(log2(p-1))+1)*floor(log2(p))` nodes. A full walk of a tree with `V` nodes has `2*V-1` modular-power checks using the verified binary power routine. Nine declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2830.6 MiB. The certificate theorem verifies supplied factorizations and witnesses. F16 still needs to connect its original-input arithmetic to the admitted domain and prove the whole sampling and failure law. [Lucas-Pratt tree proof receipt](benchmarks/pratt-tree-proofs.json)

A deterministic reference constructor now starts from a natural input. Its standalone integer trial scan yields all prime factors of each predecessor, and a streaming scan returns the least canonical Lucas witness. Every prime yields an accepted certificate and all other inputs yield none. For prime `n` with Pratt node cap `B`, construction uses at most `n*B` factor candidate tests and reserves at most `n*(2*B-1)` modular-power checks. Rejection at `n >= 2` uses at most `n` factor candidate tests and reserves at most `n*(floor(log2(n-1))+1)` modular-power checks. The two smaller inputs return immediately. Six declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2833.2 MiB. F16 still needs the challenge's original-input arithmetic and the full sampling and failure law. [Lucas-Pratt construction proof receipt](benchmarks/pratt-construct-proofs.json)

The returned Lucas-Pratt witness now has proved order exactly p-1 for every prime p. Its modular powers at exponents from 0 through p-2 enumerate the nonzero residues with no repetition. Each affine exponent equation has an exact gcd-based count, including the zero-coefficient case. Six declarations passed Lean 4.35.0-rc3 at -M 2048 with a measured Windows job peak of 2783.0 MiB. The original geometric domain and joint failure law remain open in F16. [Primitive residue order proof receipt](benchmarks/pratt-residue-order-proofs.json)

Signed multiplication now has an exact fiber count on the actual points of a finite cyclic subgroup. For a generator of order m and signed coefficient a, a target has gcd(m,a) preimages when its difference from the offset lies in the subgroup generated by the scaled point. It has zero preimages otherwise. For offsets and targets given by signed coordinates, the criterion is exactly divisibility of the coordinate difference by gcd(m,a). The proof gives exact signed order, nonidentity for unit scaling and uniqueness on the translated orbit. A zero coefficient gives the entire subgroup for the offset target and an empty fiber for other targets. Thirteen declarations passed Lean 4.35.0-rc3. The Windows job peaked at 2242.2 MiB at -M 2048. The original geometric domain and joint failure law remain open. [Signed cyclic point-fiber proof receipt](benchmarks/signed-cyclic-point-fibers-proofs.json)

The ordinary GHASH frame now has a checked length block, coefficient order and fold. Each big-endian length field represents exactly eight times its byte length, and the encoder rejects either field at or above 2^64 bits. Given two padded block lists, the fold evaluates the field polynomial with one multiply and one XOR per block. The final length block occupies the degree-one coefficient. Eight declarations passed Lean 4.35.0-rc3 at -M 2048. The Windows job peaked at 3207.4 MiB on the successful 4 GiB retry. F18-T1 remains open for the challenge-level equality. [GHASH framing proof receipt](benchmarks/ghash-framing-proofs.json)

The raw-byte GHASH proof now verifies both input streams. A stream of length n uses the smallest number of 16-byte blocks that can hold its bytes, with each original bit in transmission order and zeros in every padding position. The two streams are padded independently, and the length footer uses the original byte counts. The checked fold performs ceil(a/16) + ceil(c/16) + 1 field multiplications for lengths a and c and agrees with the field polynomial. All seven declarations passed Lean 4.35.0-rc3 at -M 2048. The standalone packing proof peaked at 829.4 MiB, and the complete dependency audit peaked at 3213.3 MiB. F18-T1 remains open for the challenge-level equality. [Raw-byte GHASH proof receipt](benchmarks/ghash-byte-input-proofs.json)

F15 has a checked bounded trial factorizer for every positive input and every divisor limit. It tests 2 and successive odd candidates, returning exactly the primes at or below the limit with their full exponents in increasing order. Their product, with multiplicities, times the positive cofactor equals the original input. The cofactor has no prime divisor at or below the limit. The scan counts candidate tests and bounds that count by `max(0, limit - 1)`. The eleven declarations passed Lean 4.35.0-rc3 at `-M 2048`. [Bounded trial factorization proof receipt](benchmarks/bounded-trial-prime-powers-proofs.json)

An exact optional signed main count now gives a verified report for both curves. The discriminant identity proves the paired curve is nonsingular, and the paired cardinality identity computes its order by subtraction. The report rejects invalid signed counts, returns exact bounded prime powers for both orders and makes at most `2 * max(0, limit - 1)` candidate tests in total. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048`. [Paired curve order proof receipt](benchmarks/curve-order-factorization-proofs.json)

Both completed counter wrappers now feed this report directly. Under the certified prime-field and nonsingularity hypotheses, each route returns exact curve and twist orders, the bounded prime powers of both orders, and the bound on trial candidates. The two endpoints passed Lean 4.35.0-rc3 at `-M 3072` with a measured Windows job peak of 5905.8 MiB. The rest of F15 remains open. [Counter integration proof receipt](benchmarks/curve-count-factorization-proofs.json)

Schoof and SEA now start from the canonical integer representatives of the short-form coefficients computed from the Montgomery parameter. These fit the counted input height, and the integer guard accepts exactly when the original discriminant is nonzero for certified primes at least five. On this domain, with the counter support conditions and a nonsquare scale, both reports give the exact Montgomery and paired point-group orders, bounded prime powers and the trial-candidate bound. Eight declarations passed Lean 4.35.0-rc3 at `-M 3072` with a measured Windows job peak of 5917.0 MiB. [Montgomery order proof receipt](benchmarks/montgomery-order-reports-proofs.json)

The scaled Montgomery model and the corresponding short Weierstrass model now have a checked additive equivalence. On finite points the translation adds the horizontal shift and preserves the ordinate. It preserves the discriminant and fixes infinity, so the point counts agree. The general coordinate theorem covers natural and signed scalar multiples. The specialized theorem identifies the existing decoded Montgomery coordinate for every natural scalar. Fifteen declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 4053.4 MiB. [Group translation proof receipt](benchmarks/montgomery-short-group-proofs.json)

F15-T1 is checked. The complete reduced Montgomery affine sum agrees with the point-group operation and with translation to short Weierstrass coordinates. It covers either operand at infinity, inverse pairs, distinct-abscissa chords, and tangents with a proved nonzero denominator. The existing Schoof and SEA reports supply both exact point-group orders and their bounded prime powers on the recorded domains. The full readout still needs finite uniqueness, work, and failure proofs. Five declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 4057.0 MiB. [Affine addition proof receipt](benchmarks/montgomery-affine-addition-proofs.json)

The optional abscissa now has an exact fiber classification over any field. An empty fiber has no points, a point fixed by negation gives a singleton, and every other occupied fiber contains a point and its distinct negative. Infinity has its own singleton. For any finite point group, twice the number of occupied coordinates equals the point count plus the count fixed by negation. This optional coordinate agrees with the proved affine translation. Eight declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 2826.0 MiB. [Abscissa fiber proof receipt](benchmarks/affine-abscissa-fibers-proofs.json)

F15-T2 is checked. The reduced optional abscissa agrees with the decoded coordinate after translation. Each finite fiber is equivalent to the roots of its quadratic under the nonzero-scale and nonsingularity hypotheses. In odd characteristic it has zero, one or two points according to that quadratic. The finite coordinate zero and infinity have distinct singleton fibers. The existing signed CRT result gives exactly the compatible canonical representatives for any supplied nonempty system with positive moduli, including systems with several representatives. F15-T3 still needs the whole finite readout, its uniqueness conditions, work bound and failure law. Six declarations passed Lean 4.35.0-rc3 at `-M 2048` with a measured Windows job peak of 4053.2 MiB. [Reduced fiber proof receipt](benchmarks/montgomery-reduced-fibers-proofs.json) [Signed CRT proof receipt](benchmarks/paper-scope-p25-p36.json)

For a positive period `m`, a canonical residue `r` contributes zero indices to `[0,N)` when `N ? r` and `?(N?1?r)/m? + 1` otherwise. Distinct residues have disjoint fibers. For `s` supplied canonical residues the exact count is the sum of these counts and is at most `s ? ?N/m?`. The result is empty when all supplied residues are at least `N`. It is a singleton exactly when one supplied residue satisfies `r < N ? r+m` and every other supplied residue is at least `N`. The group-predicate join, full work bound and conditional failure law are still required for F15-T3. Eight declarations passed Lean 4.35.0-rc3 at `-M 2048`, with a Windows job peak of 2112.9 MiB. A retry at a 2048 MiB Windows job cap exhausted memory. [Bounded congruence count proof receipt](benchmarks/bounded-congruence-counts-proofs.json)

For positive moduli `m,n`, projecting a full `lcm(m,n)` period to the two canonical residues gives a bijection with the pairs that agree modulo `gcd(m,n)`. For supplied residue sets, the joint count sums the products of the two set counts in each gcd class. Under the uniform law on that period, conditioning on the first residue assigns mass `gcd(m,n)/n` to each compatible second residue and zero to each incompatible one. The joint counts factor for every pair of residue sets exactly when the moduli are coprime. F15-T3 still needs the concrete group-predicate join, the full work bound and the whole failure law. Eleven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a Windows job peak of 2167.5 MiB. [Joint residue count proof receipt](benchmarks/crt-joint-residue-counts-proofs.json)

| Requirement | Checked evidence | Remaining gate |
| --- | --- | --- |
| F17-T1 | The scoped paper audit checks the mathematical embedding and witness equations on their stated domains. [Paper scope](LATTICE_SIGNATURE_PAPER_ACCEPTANCE.md) | Match those domains and equations to the complete admitted challenge inputs. |
| F17-T2 | Lean checks initialization, lattice preservation, reducedness, and finite work for the default reducer. The compact verifier checks the exact basis and iteration count, and its structural work theorem counts operations on parsed traces. The four Python and C# routes matched on 13,929 bounded inputs. [Reducer proofs](benchmarks/lll-source-quality62-proofs.json) [Compact verifier](benchmarks/lll-compact-trace62-proofs.json) [Work bound](benchmarks/lll-compact-trace-work62-proofs.json) [Host checks](benchmarks/lll-host-quality.json) | Connect the verified reduction to a complete challenge-specific readout proof. The fixed fixture establishes its own result. |
| F17-T3 | The paper audit records a result under explicit separation premises and a counterexample to the fixed-first-vector premise. [Paper scope](LATTICE_SIGNATURE_PAPER_ACCEPTANCE.md) | Establish a sufficient readout condition on the promised challenge domain. |
| F17-T4 | The probability audit checks the arithmetic of the literature's comparison term under its stated premises. [Paper scope](LATTICE_SIGNATURE_PAPER_ACCEPTANCE.md) | Establish the applicable sampling and dependence law, then bound wrong output, absence of output, rejection, and exhaustion together by 2^-128. |

For a supplied integer lattice, a divisor of every mixed basis minor bounds each nonzero mixed minor below in absolute value. Lean proves that all vectors with squared norm at most B have vanishing minors if the direction's squared norm times B is strictly below the divisor squared. A rational functional that takes value one on the direction and integer values on the basis then forces those vectors to be integer multiples. The conditions apply to arbitrary supplied bases. Their verification on the full challenge domain remains open. Eight declarations passed Lean 4.35.0-rc3. The Windows job peaked at 2742.4 MiB at -M 2048. [Integer lattice separation proof receipt](benchmarks/integer-lattice-minor-gap-proofs.json)

On a nonzero lattice line, dividing a direction's basis coordinates by their gcd gives a generator whose unique integer multiples are precisely the lattice points on that line. Lean verifies this for any supplied rationally independent integer basis, including directions with coordinate gcd greater than one. The earlier minor divisibility and squared-norm condition now imply the same description for every sufficiently short vector. The lattice conditions on the full challenge domain, the readout join and the total failure probability remain open. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a peak Windows job memory of 2743.8 MiB. [Lattice line proof receipt](benchmarks/integer-lattice-line-proofs.json)

For each mixed minor, the gcd of the values on the generating rows generates the exact subgroup of integer values over the lattice. It is independent of the choice of rows. Lean verifies Lagrange's identity and bounds each squared minor by the two-vector Gram determinant. A lattice vector whose determinant is below every positive squared gcd must belong to the primitive line. Seven declarations passed Lean 4.35.0-rc3 at `-M 2048` with a peak Windows job memory of 2743.7 MiB. [Mixed-minor content proof receipt](benchmarks/integer-lattice-minor-content-proofs.json)

A combined Lake recheck found all seven LLL audits current and verified 118 distinct theorem names with standard axioms across 108 local modules.

F17 and all four requirements remain pending. [Formal round card](MATHEMATICS_FINISH_ROUNDS.md#f17)

### Reproduce the source-pinned F07 proofs

```text
python -X utf8 scripts/check_f07_math.py
```

The checker reads F07's source-pinned mathematics receipts from the round ledger, checks their hashes, compiles the listed sources serially with Lean 4.35.0-rc3 at `-M 2048`, and compares the exact theorem names and axiom sets. It uses a temporary build directory and the installed Lean package artifacts. Pass `--scope finite` to replay the finite counting and interval proofs using only package artifacts, or `--scope fixed-width` to replay the arithmetic proofs using the pinned project imports `FixedWidthRadixOrder63` and `ModularArithmetic`. [Replay script](../scripts/check_f07_math.py)

The full local replay checked 21 receipts, 46 source modules and 148 distinct theorem names. A separate fixed-width replay peaked at 3.19 GiB under a 4 GiB Windows job cap. F07-T3 remains open for the recurrence-specific proofs and the whole failure bound.

## Checked foundations and open gates for challenges 63 through 66

| Challenge | Checked mathematical foundation | Remaining acceptance gate |
| --- | --- | --- |
| 63 | The computed factorizer covers normalization, square-free layers, cached distinct-degree splitting, complete deterministic equal-degree splitting, irreducibility, and exact factor exponents. The computed root readout returns every field root and its exact multiplicity on nonzero inputs, rejects zero, and returns an empty list for nonzero constants. F18-T2 is checked. [Factorization receipt](benchmarks/paper-scope-p40-p40a.json) [Computed root receipt](benchmarks/polynomial-computed-root-proofs.json) F18-T3 is checked for arbitrary supplied finite polynomial systems. The number of distinct common roots equals the degree of the monic gcd with `X^q-X`, where `q` is the field cardinality. An empty or all-zero system admits the whole field, and intersecting exact root reports gives the same set. [Common-root receipt](benchmarks/finite-polynomial-common-roots-proofs.json) The public factor output equals the checked cached-DDF/EDF route, has at most `D` entries, and has separate proved caps for outer and recursive output-list work and terminal singleton work. [Output-length receipt](benchmarks/polynomial-factor-output-length63-proofs.json) [Recursive append receipt](benchmarks/polynomial-edf-split-append63-proofs.json) [Terminal singleton receipt](benchmarks/polynomial-edf-terminal-cells63-proofs.json) [Combined output-list cap](benchmarks/polynomial-factor-output-total-cells63-proofs.json) [Bucket-list construction cap](benchmarks/polynomial-factor-bucket-build-cells63-proofs.json) [Framing conversion receipt](benchmarks/gf128-host-conversion-work63-proofs.json) [Root host encoding receipt](benchmarks/polynomial-root-host-encoding63-proofs.json) [Canonical-coordinate receipt](benchmarks/gf128-canonical-coordinates63-proofs.json) [Polynomial-word encoder receipt](benchmarks/gf128-polynomial-word-encoder63-proofs.json) [Direct word-root readout receipt](benchmarks/polynomial-word-root-readout63-proofs.json) [Public DDF square-step receipt](benchmarks/polynomial-public-ddf-square-steps63-proofs.json) [Public DDF square-work receipt](benchmarks/polynomial-public-ddf-square-work63-proofs.json) [Public DDF bucket-work receipt](benchmarks/polynomial-public-ddf-bucket-work63-proofs.json) [Public DDF addition-work receipt](benchmarks/polynomial-public-ddf-addition-work63-proofs.json) [Public DDF controller-work receipt](benchmarks/polynomial-public-ddf-controller-work63-proofs.json) [Combined factorization-work receipt](benchmarks/polynomial-public-factor-combined-work63-proofs.json) [Factorization and final-sort receipt](benchmarks/polynomial-public-factor-sorted-work63-proofs.json) [Accepted host-conversion receipt](benchmarks/polynomial-public-factor-host-work63-proofs.json) [Word-root work receipt](benchmarks/polynomial-word-root-readout-work63-proofs.json) [Accepted postcondition account receipt](benchmarks/polynomial-public-certificate-account63-proofs.json) [Division-free certificate receipt](benchmarks/polynomial-certificate-no-division63-proofs.json) [Manual equality receipt](benchmarks/polynomial-certificate-equality-work63-proofs.json) [Outer certificate-work receipt](benchmarks/polynomial-certificate-outer-work63-proofs.json) [Checked-route audit receipt](benchmarks/polynomial-checked-route-audit63-proofs.json) [Checked cached-DDF account receipt](benchmarks/polynomial-checked-cached-ddf-account63-proofs.json) [Checked source-EDF list-work receipt](benchmarks/polynomial-checked-source-edf-append-work63-proofs.json) [Checked source-EDF quotient bit-work receipt](benchmarks/polynomial-checked-source-edf-quotient-bit-work63-proofs.json) [Final sort work receipt](benchmarks/polynomial-final-sort-work63-proofs.json) [Manual lex sort scan receipt](benchmarks/polynomial-manual-lex-work63-proofs.json) | F18-T1 retains explicit equal-length and authentic-tag premises. F18-T16 proves a checked cached-DDF/output subtotal but still requires source-EDF and complete checked-pipeline costs; executable word-root and host-block readout now bypasses the noncomputable abstract quotient route, proves exact roots with multiplicities and distinct candidate blocks for accepted factorizations, and retains the 144D conversion bound; the manual two-input framing conversion has a checked loop-step bound; the final insertion sort has a checked D^2 comparison and D^2+D cons-cell cap, and its manual lex comparator gives a (D+2)*D^2 total scan cap and a 5(D+2)D^2 combined key-build/scan cap under the stated list-operation model; the public DDF route now has a checked square/gcd/quotient subtotal publicDdfBitCellCap(D) = 384(D^2+D)*squareBitCellCap(D+2) + D*roundBitCellCap(D+2), and a checked Frobenius-difference addition charge of 780D, giving publicDdfCoreBitCellCap(D) = publicDdfBitCellCap(D) + 780D; the outer DDF branch/append adds D*(D+3), giving publicDdfChargedCap(D) = publicDdfCoreBitCellCap(D) + D*(D+3); the checked source-shaped factorization subtotal is combinedCap(L,D) = coveredFactorComponentsCap(L,D) + publicDdfChargedCap(D), and the final sort adds finalSortCap(D) = D^2+(D^2+D)+5(D+2)D^2, giving factorAndSortCap(L,D) = combinedCap(L,D)+finalSortCap(D); host conversion adds 144D, giving factorSortHostCap(L,D) = factorAndSortCap(L,D)+144D; word-root extraction adds D(D+4), giving factorSortHostRootCap(L,D) = factorSortHostCap(L,D)+D(D+4); the accepted postcondition adds postconditionCap(D), giving publicAccountedCap(L,D) = factorSortHostRootCap(L,D)+postconditionCap(D); the division-free postcondition alternative equals the public result and adds a checked 3D(D+1) arithmetic charge, giving publicNoDivCap(L,D) = publicAccountedCap(L,D)+3D(D+1); the efficient division route still lacks a library division-bit bound, and manual final list equality adds 130(D+1)+1, giving publicManualEqCap(L,D) = publicNoDivCap(L,D)+130(D+1)+1; outer input trim/last-word/leading comparison add 131L+130, giving publicManualOuterCap(L,D) = publicManualEqCap(L,D)+131L+130; the efficient division-library bit cost and complete end-to-end operational coverage of other list/library operations remain open. Route audit: `PolynomialPostcondition63.factor` uses `PolynomialFactorPipeline63.monicRun` (cached DDF/source EDF), whereas the combined factorization charge includes the distinct `GF128WordFullFactorization.factorWords` reference route. The summed cap is not a checked-route factorization runtime certificate; the actual cached-DDF cells/listed XORs/output maps now have checkedSourceAndOutputCap(D), while F18-T17 counts source-EDF tests, splits and list appends and F18-T18 prices source quotient divisions; remaining source tests/field/bit primitives and an explicit end-to-end bridge remain open. Historical component costs above are superseded by the admitted-source GCM63WholeRunWork63 zero-failure and 2,544,560,049,883,407 bit-position whole-run theorem; the ordered F18 receipt and release/build validation remain open. |
| 64 | The packed controller computes pivots, preserves the original row space and kernel, and returns a complete independent basis with bounded provenance and counted work. [Binary elimination receipt](benchmarks/binary-elimination-proofs.json) F19-T2 is checked. On a nonempty affine solution space, an informative row retains exactly its solutions, drops dimension by one, and over the binary field leaves exactly half the points. A dependent row keeps the space or makes it empty according to its right-hand side. [Affine row proof receipt](benchmarks/affine-row-refinement-proofs.json) F19-T3 is checked for a supplied finite list of rows. The terminal solutions agree with the entire list. A consistent scan loses one dimension per informative row and becomes a singleton exactly when that count reaches the initial dimension. An inconsistent scan stops at the first inconsistent prefix and charges the conflicting row. The total charge is at most the list length times the largest of the informative, redundant, and inconsistent row charges. [Affine recurrence proof receipt](benchmarks/affine-row-scan-proofs.json) Six declarations prove that entry agreement on source basis vectors is necessary and sufficient for supplied binary rows to represent the linear map in the given bases. Under that premise every right-hand side has the same solutions, the full kernels are linearly equivalent, and a transported kernel basis has exactly its supplied coordinates. Lean 4.35.0-rc3 checked the proof at `-M 2048` with a Windows job peak of 2394.3 MiB. [Binary basis and row proof receipt](benchmarks/binary-basis-rows-proofs.json) Nine declarations also give the exact full-rank product law over a finite field. For a uniform binary matrix with `n` columns and `m >= n + b` independently uniform rows, the chance of a nonunique consistent fiber is strictly below `2^-b`. Distributions supported on a different family of matrices still require their own law. Lean 4.35.0-rc3 checked the declarations with a peak Windows job memory of 2824.7 MiB. [Uniform finite-field rank proof receipt](benchmarks/finite-field-matrix-rank-proofs.json) | Verify the concrete entry identities and the full-round work and failure bounds. |
| 65 | The packed affine solver rejects exactly inconsistent systems and characterizes all bounded solutions by its particular solution and computed binary basis. [Affine solver receipt](benchmarks/affine-solver-proofs.json) F20-T3 is checked for two supplied finite attempts. Every terminal event is counted by the attempt that reported it, and the first charge and the charge on reaching the alternative are both included. A first-attempt wrong-output bound of 2^-129 and an alternative-reach bound of 2^-r with conditional alternative failure at most 2^-c give total failure at most 2^-128 when r+c is at least 129. In the finite count formulation the same inequalities apply when the alternative is never reached. The alternative may depend on the first report. [Finite alternative proof receipt](benchmarks/finite-alternative-budget-proofs.json) Seven declarations count finite affine fibers. Each attained output has one kernel's worth of inputs, and an arbitrary event counts its attained outputs with that multiplicity. After conditioning on an attained first output, the second map is restricted to the first kernel. Its rank determines the next fiber size and bounds the conditional chance of one outcome under the uniform law. Lean 4.35.0-rc3 checked the declarations with a peak Windows job memory of 2686.0 MiB. [Finite affine fiber receipt](benchmarks/finite-affine-fiber-counts-proofs.json) | Mathematical whole result checked: exact source byte observations have an empty wrong-or-missing event; a joint rc3 audit checks the complete specified work cap of 2,300,000,000,000,000 bit positions. [Whole-result receipt](benchmarks/gcm65-whole-bit-work65-proofs.json) Ordered release still depends on F19. |
| 66 | The acceptance card separates the two source routes and the conditional probability obligation. [Formal round card](MATHEMATICS_FINISH_ROUNDS.md#f21) F21-T3 is checked for supplied finite signed sets and prefix predicates. Filtering retains exactly the admissible values and distinguishes no value, one value and multiple values. Sign-invariant predicates allow canonical orbit compression. In a sign-closed surviving set, a single orbit gives a unique value exactly when its two signs coincide. [Signed selection receipt](benchmarks/finite-signed-selection-proofs.json) Ten declarations count each fixed orbit once and each two-element orbit twice. Adding the fixed-point count to the point count gives twice the orbit count. These weights preserve counts conditioned on invariant predicates and give the exact number of survivors of the compressed signed scan. Equal orbit probabilities for a uniformly sampled point require all nonempty fibers to have equal sizes. Lean 4.35.0-rc3 checked the declarations with a peak Windows job memory of 1997.4 MiB. [Finite orbit count receipt](benchmarks/finite-involution-orbit-counts-proofs.json) | Verify the two arithmetic domains and their prefix predicates, the counted work and the joint conditional failure bound. |

Lean 4.35.0-rc3 checked ten generic root declarations and eleven computed factorizer bridge declarations at `-M 2048` with standard axioms. The factorization receipt recheck verified 387 declarations across 11 result bundles. The binary and affine receipt rechecks verified 371 and 115 axiom reports respectively. Their pinned Lean sources matched the working tree after checkout line-ending normalization. Three shared build and test pins matched historical Git blobs. These are evidence rechecks of the recorded builds.

## Historical challenge 61 checkpoint

The user has explicitly deferred challenges 47, 48 and 60, without accepting them. The accepted ledger still has 57 rows; the active next challenge is 61. Challenge 60's eight later passing source checks are saved in `outputs/research/mathematics/twist-client60-wip.json`; its final audit/publication was deferred. Challenge 61 now has checked generator-selection geometry and a deterministic four-candidate selection theorem for the nonzero message coefficient, with 12 literal standard-axiom endpoints. The signed zero-coefficient/manual-arithmetic join and RSA search/composition remain pending. See [the current work order](KEY_SELECTION61_MATH_WORK.md). Earlier notices below are historical.


## Historical checkpoint: F14 accepted - 2026-11-17

57 mathematical challenge rows are accepted; 9 remain. Challenges 47-48 remain deferred; next active work is F15, challenge 60. The plan has 15 pending execution rounds and 46 pending theorem/release obligations. See [the accepted result](CURVE_FAMILY59_MATHEMATICS.md). The goal is active; no native source was read or executed. Earlier notices below are historical.


> **Historical F14 checkpoint (2026-11-17):** Challenge 58 is accepted and committed. F14 now has a checked original-counter completion component: fourteen new exact names, three fresh source/query checks, and an empty wrong-or-absent count event for both completed counters on the certified prime-field/nonsingular domain. All first-attempt and generated-fallback work is charged. This does **not** accept challenge 59 or F14. Continue F14-R1/R2/R3: actual observation/sign semantics, computed point/order admissions and coverage, then full candidate/CRT readout and its whole failure/work law. There remain 56 accepted rows, 10 open rows, 16 pending rounds and 49 pending parent obligations. Challenges 47-48 remain deferred. See [the checked counter component](CURVE_COUNT59_COMPLETION_WORK.md) and [the detailed F14 card](MATHEMATICS_FINISH_ROUNDS.md#f14).

# Remaining work, in challenge order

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


## Historical: complete remaining execution schedule - 2026-11-16

The authoritative [round-by-round finish plan](MATHEMATICS_FINISH_ROUNDS.md)
now numbers **22 full-result execution rounds**, with 67 pending theorem or
release obligations, exact reuse anchors, domains, prerequisites, acceptance
tests and planned evidence. These cover all remaining mathematical work:
ordered challenges 47–66, every required paper subset and bonus, whole failure
probabilities, supported complexity, errata and the final fresh verification.
The seven parent gates/twenty units are the same work, not an additional queue.

The current frontier is **execution 1 / F07 / R47-C2-SOURCE**. The four F07
packages are actual controller/work, the remaining joint sampler law, complete
failure-event composition and original RSA/byte input. The next rounds cover
49–54; each challenge 55–66 then has its own full-result round. Commit each
accepted result and continue; individual lemmas and waits do not end rounds.

The [single-request sampler dependency](PADDING47_SAMPLER_WORK.md) remains
accepted in `dcc80d4f`. The new [complete joint sampler checkpoint](PADDING47_JOINT_SAMPLER_WORK.md),
committed in `f7f4d477`, adds **41 checked declarations in five fresh
source/audit checks**. It proves the actual disjoint fixed-block word layout,
joint accepted-tuple uniformity, all sampler exhaustion and reserved-word
bounds, and the exact <=2^-128 sampler/separation source-event probability.
**C2-SAMPLER is checked for that explicit fixed-block mathematical route.**
The variable-consumed-offset alternative is not certified. Efficient controller
readout/work, actual source-event containment and RSA/blinding/bytes remain
open; no new challenge row is accepted: **46 accepted, 20 remain**. Largest
final Job peak is 2358.629 MiB under the justified 3072 MiB envelope, with
internal caps 2048 MiB and every failure retained.

Four explicit risk cards retain the real mathematical uncertainty: MR47
convergence/work, MR61 general parameter generation, MR62 lattice extraction
and MR66 adaptive fault-law composition. The 19.75–55.5-hour conditional
reuse/review allowance is not an unconditional completion estimate. Establish
and reforecast any missing route at its owning round before accepting it.
The published combined baseline remains 8691. Native/protected work is untouched.

## Historical: checked C2 quantitative mathematics; source/work bridge open - 2026-11-16

[The quantitative checkpoint](PADDING47_QUANTITATIVE_WORK.md) adds 55 checked
Lean declarations: complete finite next-source searches, wide-domain oracle
identifiability, exact three-quarter prefix overlap and uniform separation,
plus all-rival and sampler-exhaustion 129-bit finite-source count allocations.
The source/audit checks are committed in `46ff1a43`; exact failures, snapshots
and memory evidence are retained. Four Std roots fit 2048 MiB Jobs; Mathlib
budget/audit roots use internal 2048 MiB and justified 3072 MiB Jobs, largest
final peak 2357.418 MiB.

First **46 mathematical rows remain accepted; 20 remain**. C1 is checked;
C2 and C3 remain open. C2 now has three precise remaining tasks: the actual
bounded controller/readout and full computation cost, the accepted bounded
sampler law, then whole-event composition. Uniform-multiplier query counts
do not price potentially enormous interval fragmentation. No practical
fallback or whole-challenge 2^-128 guarantee is accepted by this checkpoint.

The [finish schedule](MATHEMATICS_FINISH_ROUNDS.md) still has 22 substantive
rounds and 67 pending obligations out of 69. Native protocol and protected
files are unchanged. Earlier notices below are historical.

## Historical: complete C1 source controller; next convergence - 2026-11-16

[R47-C1 is checked](PADDING47_SOURCE_CONTROLLER_WORK.md): the public-input
callback controller constructs its own execution and interval updates, counts
every rejected/accepted/unfinished and initial query, and returns only the
correct value under the honest-oracle contract. Admitted reachable states
cannot hit the geometry safeguards; every conforming no-result run exhausts
its whole query budget. The fresh audit checks 57 names and 40 new declarations
under both 2048 MiB caps, largest final Job peak 929.621 MiB. Proofs, failed
checks and exact source snapshots are committed in `8cefd11b`.

First **46 mathematical rows remain accepted; 20 remain; next R47-C2**.
C2 must prove actual convergence/full exhaustion on the selected byte-width
and budget; C3 then composes RSA/blinding/bytes. Neither challenge 47 nor 48
is accepted by C1. The combined published baseline remains 8691.

The [finish schedule](MATHEMATICS_FINISH_ROUNDS.md) retains 22 substantive
rounds and 69 explicit obligations: two checked, 67 pending. The C1 extra
0.75-2-hour allowance is retired; remaining conditional working budgets are
19.75-55.5 focused hours plus builds, including F07 2.25-6. Unknown residual
convergence mathematics is unestimated until its proved route is established.
No native protocol source changed or ran; all six protected hashes match.

Earlier notices below are historical.

## Historical first-46 acceptance and precise padding completion repair - 2026-11-16

[Complete challenge 46 mathematics](CHALLENGE_SET6_PARITY_MATHEMATICS.md) is
accepted: public-input parity loop, derived ceiling and re-encryption,
bit-length query count and known-width byte readout. The 32-name query adds
eight theorems; accepted challenge-entry union is 1859 names / 279 sources.
First **46 rows accepted; 20 remain; next 47**. F07 and its 47-48 rows remain open.

The [R47-C repair](PADDING47_COMPLETION_WORK.md) gives three precise
checkpoints: actual callback source controller, real convergence and full
wrong-or-none/exhaustion bound, then complete RSA/blinding/byte composition.
Nine verified boundary theorems show why coarse interval assumptions cannot
supply the missing convergence result; they do not refute the actual byte
configuration or assert a paper erratum. Completed fixtures remain accepted
but cannot substitute for the general required theorem.

The full plan retains 22 finish rounds, seven acceptance gates and twenty
parent units. Working budgets are 20.5-57.5 conditional focused hours plus
builds, including F07's 3-8-hour reserve; residual unknown convergence theory
is explicitly unestimated. Internal caps stay 2048 MiB, largest final parity
Job peak 3147.105 MiB. The nine-name boundary query passes with a 2048 MiB Job
cap, peak 866.215 MiB. No native protocol source changed or ran; published
combined baseline 8691 and the full mathematical release remain open.
The [empty-band progress dependency](PADDING47_BAND_PROGRESS.md) adds eight
verified theorems at 2048 MiB: every 3B consecutive quotient windows contain
a nonempty band. This bounds empty-window progress, not oracle acceptance.
The [scan/empty-window dependency](PADDING47_SEARCH_PRIMITIVES.md) adds
17 checked declarations in three fresh source/query checks, peak 893.695 MiB.
R47-C1 must compose these into the complete public-input source controller;
it remains pending before convergence/full exhaustion and RSA/blinding/bytes.

The [complete finish schedule](MATHEMATICS_FINISH_ROUNDS.md) now contains
69 numbered pending theorem/release obligations across the same 22 rounds.
Every round has a concrete first action, exact input domain, accepted paper
bundles/reuse declarations and a specific false-closure check. High-risk
mathematical route discovery is explicitly identified for padding convergence,
lattice extraction and the signed-fault conditional-law composition.

Earlier notices below are historical.

## Historical first-45 mathematical acceptance - 2026-11-16

[F06 is accepted](CHALLENGE_SET6_SIGNATURE_MATHEMATICS.md): complete manual
RSA observation/readout, computed Newton prefix construction, actual 128-byte
prefix decoding, full bounded nonce and ordered-pair enumeration, and both
parameter cases. The exact-name queries check 156 names and 52 new theorems.
The accepted entry union is 1827 distinct names / 274 sources, with 42 empty
whole events and three explicit allocations under their stated laws.

**First 45 rows accepted; 21 remain. Next F07 / Challenge 46.** The
[detailed plan](MATHEMATICS_FINISH_ROUNDS.md) has 22 pending substantive rounds,
inside seven acceptance gates/twenty parent units. Remaining working budgets
sum to 18.5-52.5 conditional focused hours plus measured build waits. Exact
fingerprint separation, generator order and other displayed domain premises
are retained. Missing pure mathematics is repaired before advancement.
All internal caps remain 2048 MiB; largest final F06 Job peak 3543.730 MiB,
with justified 4096 MiB envelope/failure evidence. No native protocol source
changed or ran. The combined baseline 8691 and full release remain open.
Earlier notices below are historical.

## Historical first-40 mathematical acceptance and detailed finish plan - 2026-11-16

[F05 is accepted](CHALLENGE_SET5_RSA_MATHEMATICS.md): complete all-residue
manual RSA, fixed-width byte readout, reduced-CRT/actual-Newton broadcast
reconstruction and the complete fresh-key wrong-or-none allocation. Its
989-name query includes 20 new theorems; 119 fresh source/query checks
recover exact provenance for all 115 previously unreceipted old modules.
The accepted entry union is 1676 distinct names / 255 sources.

**First 40 rows accepted; 26 challenge rows remain. Next F06 / Challenge 41.**
The [detailed finish plan](MATHEMATICS_FINISH_ROUNDS.md) assigns all remaining
mathematics, errata, complexity and publication to **23 numbered rounds**,
with concrete checkpoint IDs, dependencies, accepted evidence, rejection
conditions, per-round working budgets and five sustained execution batches.
Every advanced challenge 55-66 retains its own round. Pending planning rows
are not proof acceptances. Missing required pure mathematics is repaired at
its current frontier rather than delegated as native interpretation.

Budgets sum to 19.5-54.5 focused hours plus separately measured build waits,
conditional on accepted theory reuse; the old 5-10-hour blanket allowance is
superseded. All internal Lean caps remain 2048 MiB. Largest final F05 Job peak
4670.648 MiB; justified 6144 MiB envelope and failures are retained. Explicit
source/prime-distribution premises remain visible. No native protocol source
changed or ran; the full release and combined baseline 8691 remain open.
Earlier notices below are historical.

## Historical first-38 mathematical acceptance - 2026-11-16

[F04 is accepted](CHALLENGE_SET5_SRP_MATHEMATICS.md): exact constructed proof
agreement and acceptance, consumed attempts, replay rejection, zero-value
proofs and complete dictionary matching with finite work bounds. The fresh
54-name query adds 11 theorems. Both source checks pass at 2048 MiB caps,
with largest final Job peak 867.586 MiB. Collision/equivalent candidates
remain visible; unique password readout requires its displayed uniqueness
premise. No native protocol source changed or ran.

First **38 ordered rows accepted; 28 remain**. Entry receipt union: 747 names
and 121 sources, with 36 empty whole events and two explicit nonempty
allocations on their stated laws. The [finish plan](MATHEMATICS_FINISH_ROUNDS.md)
has **24 pending execution rounds** inside seven acceptance gates/twenty units.
Next F05 at Challenge 39. All reserves are retired; conditional allowance
5-10 focused hours plus build waits. Full 66-row, complexity, errata and
fresh-release gates remain open; published combined baseline stays 8691.
Earlier notices below are historical.

## Historical first-35 mathematical acceptance - 2026-11-16

[F03/G33 is accepted](CHALLENGE_SET5_GROUP_MATHEMATICS.md): complete counted
halving, honest agreement, zero-value cases, exact candidate sets and public
readout across all generator/parity/zero-exponent cases. The 63-name query
adds 34 theorems, with three empty whole events on the displayed domains.
First **35 ordered rows accepted; 31 remain**. Entry receipt union: 708
names and 116 sources. All three checks pass at 2048 MiB; largest final
Job peak 887.203 MiB. One-sided candidate completeness is not promoted to
unique plaintext selection. No native protocol source changed or ran.

The [finish schedule](MATHEMATICS_FINISH_ROUNDS.md) has **25 pending execution
rounds**, nested inside seven acceptance gates and twenty parent units.
Next F04/36. All registered reserves are retired; conditional allowance
5-10 focused hours plus build waits. Full 66-row, complexity, errata and
fresh-release gates remain open; published combined baseline stays 8691.
Earlier notices below are historical.

## Historical first-32 mathematical acceptance - 2026-11-16

[Set 4 is accepted](CHALLENGE_SET4_MATHEMATICS.md): complete callback-only
stream/leak recovery, actual public-state hash-extension search and public-length
timing composition. Its query checks 159 names, including 65 new theorems.
The accepted entry receipt union has 645 distinct names and 109 sources.
Ordered rows **1-32 are accepted; 34 remain**, with thirty empty whole events,
one finite-uniform token allocation and one complete measure-valued timing
allocation under its displayed source-word/verifier law. Native/physical-law
follow-ups remain explicit; no native protocol source changed or ran.

The [finish plan](MATHEMATICS_FINISH_ROUNDS.md) has **26 pending substantive
execution rounds** inside seven acceptance gates/twenty parent units. Next
F03, Challenge 33. All entry-proof reserves are retired. Remaining allowance:
**5-10 focused hours plus build waits**, conditional on reuse and low confidence.
All internal caps remain 2048 MiB; D31 uses justified 3072/4096 MiB Job envelopes
after retained lower-cap failures (largest final peak 4081.750 MiB).
The all-43 paper scope stays accepted. Full 66-row, complexity, errata and
fresh-release gates remain open; published combined baseline stays 8691.

Earlier notices below are historical.

## Historical finish campaign - 2026-11-16

[The full mathematical finish plan](MATHEMATICS_FINISH_ROUNDS.md) now has
**27 pending substantive execution rounds**, nested within seven acceptance
gates and twenty parent units. It covers every remaining challenge/domain/
failure/work review and final release, with a dedicated round for each of
55-66. Cards define exact exits, dependencies, actions, rejection checks,
evidence and commits; planning accepts no pending mathematical obligation.

[D25 is checked](CHALLENGE_SET4_D25_ACCEPTANCE.md): 29 queried theorem names,
17 new proofs, complete chunked stream recovery, full same-position changes
and derived two-observation key recovery. All six checks use 2048 MiB caps;
largest final Job peak 887.473 MiB. [D29/F01 is checked](CHALLENGE_SET4_D29_ACCEPTANCE.md), adding 20 new
theorems in a 51-name query, including actual candidate construction, full
finite search and continuation-work bounds. Next F02/D31 and full Set 4
acceptance. Ordered accepted challenge rows remain **1-24; 42 remain**.
The S4 reserve remains open; the parent allowance is **6.5-13 focused hours
plus build waits**, conditional on reuse and low confidence. New required
mathematics receives a bounded repair and reforecast, not false closure.
Published combined baseline stays 8691 until the final fresh build passes.

Earlier notices below are historical.

## Historical first-24 mathematical disposition acceptance - 2026-11-16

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

## Historical R10.4d exit - 2026-11-16

[The six-paper scope is accepted](FIELD_FAULT_SCOPE_ACCEPTANCE.md):
**P37-P41/P40a, 47 bundles, 2877 distinct mapped names and an 818-source
closure**. The P41 result map closes F1-F5 with fifteen bundles and 1691
exact names, including every registered signed observation/recovery,
finite source/work and conditional whole-failure proof. No required
arithmetic is relabelled as native interpretation; physical adaptive laws
and concrete protocol/runtime realization remain explicit boundaries.

**Next: R10.4e.1/U1**, the exact 43-paper union, then exactly 66 whole-failure/
domain rows and errata, complexity/A6e.2, and the five R11 verification/release
rounds. The [complete plan](PURE_MATH_EXECUTION.md) has **7 acceptance
rounds / 21 pending units / 63 ordered actions**. The remaining allowance
is **3.75-7.5 focused hours plus build waits**, low confidence and conditional
on reuse. Every unit has dependencies, exact exit, ordered actions,
validation/rejection criteria, evidence and a commit boundary.

No native/protocol runner was executed and no physical population theorem
is inferred. This is exact-source receipt reuse, not R11's fresh combined
publication; the combined baseline stays 8691. Earlier notices are historical.

## Historical P41-R3 acceptance and schedule - 2026-11-16

[The complete R3 component](P256_SIGNED_PRODUCER_WORK.md) accepts **193 exact
names**, including **142 new producer/work results** and the 51 previously
accepted probability names. Its 592-source closure, all fourteen source/query
checks and the standard-axiom audit pass. The signed-boundary correction,
proper-prefix pool, streaming report, complete actual work and finite
arithmetic/storage domains are checked. The 3-6-hour reserve is retired.

**Next: R10.4d.2/P3/P41-result-map**, F1-F5, then the six-paper join.
The [complete schedule](PURE_MATH_EXECUTION.md) has **8 acceptance rounds,
23 pending units and 69 primary actions**: three scope/complexity rounds,
then five registration/build/release rounds. The allowance is **4.25-8.5
focused hours plus build waits**, low confidence and conditional on reuse.
Every unit has exact dependencies, ordered actions, acceptance/rejection
criteria, evidence and a commit boundary. No new required proof is silently
included; an evidenced omission gets a bounded repair and revised forecast.

The whole-failure guarantee retains explicit adaptive population premises;
no unconditional physical law, native implementation check or fresh combined
publication is claimed. Earlier notices below describe prior checkpoints.

## Historical coverage-repair registration - 2026-11-16

The unaccepted producer draft has a representative-coverage defect at +16:
`visible(511)=[16,-1]`, while zero-padded numeric prefixes do not represent
that first source label. [P41-R3.4C](P256_SIGNED_PRODUCER_WORK.md#coverage-repair-p41-r34c)
registers three precise mathematical steps: path-value uniqueness, canonical
minimum completion, and corrected source/work caps with true-prefix coverage.
The prior conditional 51-name probability theorem remains valid, but does
not establish its hypotheses for an inadequate producer.

At registration the next step was C1, then C2/C3 and the producer/work join. The
repair adds 1-2 focused hours; the complete allowance is 7.25-14.5 hours plus
builds, low confidence. Eight rounds and 23 units remain. No paper erratum
or native implementation change is claimed. Earlier notices are historical
where superseded by this repair.

## Historical P41-R3 probability acceptance - 2026-11-16

[The actual-output probability component passes](P256_SIGNED_RELIABILITY_EVENTS_WORK.md):
**51 new declarations** in six modules, seven fresh source/query checks,
and an exact 574-source closure. True-label elimination and rival exhaustion
are counted at actual adaptive calls; canonical digit inclusion is derived.
The actual manual controller has whole wrong-or-no-answer probability at
most `2^-128` under explicit per-call laws. No IID, primitive-pair rate or
empirical point yield supplies those hypotheses.

**Next: P41-R3.4**, the complete bounded producer arithmetic/storage/work
composition. Price rejected proposals, prediction bits and the manual public
verifier; arbitrary callback state has no automatic storage bound. This is
required pure mathematics. R3 steps 1-3 are checked; two detailed actions
remain inside the unchanged eight rounds and 23 units. The 6.25-12.5-hour
low-confidence allowance is retained, including R3's 2-4-hour reserve until
its complete gate closes. P41, A6e.2 and the full goal remain open.
Published combined baseline: 8,691. Older notices below are historical.

## Historical P41-R2 acceptance - 2026-11-16

[P41-R2 passes](P256_SIGNED_RECOVERY_WORK.md): **124 new declarations** in
eight modules and a joined standard-axiom audit. The actual signed controller
starts without a known prefix, covers leading/internal zeros and both signs,
uses the exact two-state overlap guard, and tests bounded completions before
point production. Its independent manual full-point verifier proves no
wrong returned scalar for arbitrary observations. Completeness follows from
an explicit recorded-data event; no successful scan is assumed.

The whole counts are 52 stages, at most 33 candidates, 52*m producer
attempts, no more oracle queries than attempts, and 1,717 public tests.
Failed clear-only replies preserve candidates and still count as queries.
All 569 project sources, including public-import Hasse dependencies, are
pinned. One concrete group join needs -M3072 after its retained identical-
source -M2048 memory failure; the others and the joined query use -M2048.

**Next: P41-R3**, the actual whole no-answer event, adaptive quantitative
laws, exact integer allocation and producer arithmetic/work. This remains
mathematics in this lane. Native producer/controller adapters are separate.
The [complete plan](PURE_MATH_ROUNDS.md) has eight outer acceptance rounds,
23 pending units and **one internal proof round / five detailed repair
actions** remaining. The allowance is **6.25-12.5 focused hours plus build
waits**, low confidence, including the remaining 2-4-hour R3 reserve.
P41, A6e.2 and the full goal stay open; the combined baseline stays 8,691.
Older notices below are historical where superseded by this acceptance.

## Historical P41-R1 acceptance - 2026-11-16

[P41-R1 passes](P256_OBSERVATION_MATH_WORK.md): **50 new declarations**,
three source checks without diagnostics, and a joined standard-axiom audit
cover the actual raw API normalization, full/x-only comparison, exact sign
ambiguity, known-log response equality, signed transitions and finite
certificate checks. Rejection and infinity stay distinct; flags and local
field errors do not imply observable failure. A finite certificate retains
its exact scalar-family coverage guard.

**Next: P41-R2**, the actual signed candidate controller, initial/leading-zero
alternatives and derived region coverage; then P41-R3, whole failure/work.
Eight outer acceptance rounds and 23 pending units remain, including **two
internal proof rounds / ten detailed repair actions**. The remaining reserve
is 5-10 focused hours; total allowance is **9.25-18.5 focused hours plus build
waits**, low confidence. The [complete plan](PURE_MATH_ROUNDS.md) and generated
[agent instructions](PURE_MATH_EXECUTION.md) agree. P41, A6e.2 and the full
goal remain open; published combined baseline stays 8,691. Older notices
below are historical where superseded by this acceptance.

## Historical P41 review and complete execution plan - 2026-11-16

The [233-name P41 legacy component](P41_LEGACY_MATH_WORK.md) passes four
fresh source checks and an exact standard-axiom query. The existing binary
partial/empty-prefix theorem already supplies complete 32-bit manual
fallback; no useful-point hazard or successful full scan is needed there.
This does not prove the historical signed-digit recovery extension.

That required mathematics now has **three ordered proof rounds** inside
R10.4d.2: P41-R1 observable raw/group arithmetic (2-6 focused hours),
P41-R2 complete signed candidate/prefix/readout mathematics (3-6), and
P41-R3 whole wrong-or-no-answer probability and work (2-4). Each has five
concrete actions, quantified domains, exact dependencies, checked evidence
and a commit exit in the [P41 worksheet](P41_PAPER_SCOPE_WORK.md).
A binary classifier or signed representation is not a substitute for them.

The [complete plan](PURE_MATH_ROUNDS.md) and [agent instructions](PURE_MATH_EXECUTION.md)
cover **eight outer acceptance rounds / 23 pending units / 69 primary
plus fifteen repair actions**. The revised allowance is **11.25-24.5
focused hours plus separately forecast build waits**, low confidence:
7-16 for required new proofs, 4.25-8.5 for remaining reuse-based work.
Reforecast at P41-R1 acceptance. Conditional population/observation laws
remain explicit; no new law is inferred from the primitive-pair count.
Native protocol interpretation is separately delegated, while all required
observation algebra and signed recovery mathematics stays in this lane.
P41, A6e.2 and the full goal remain open; the published baseline stays
8,691 until the fresh combined R11 build. Older notices are historical.

## Historical GCM and primitive-count checkpoint - 2026-11-16

**R10.4d.1 passes:** the [P37-P39 scope](GCM_PAPER_SCOPE_WORK.md) accepts
21 result bundles, 801 distinct checked declarations and a 127-source
closure. Five missing legacy source checks and a fresh 155-name query pass
with standard axioms only. The earlier thirteen-paper group/curve/lattice
scope and complete GCM controller/affine repairs remain accepted.

P40/P40a are also accepted: eleven bundles and 387 checked names cover
complete deterministic factorization and both Rabin directions. P41-C1
adds seventeen new checked declarations for the exact uniform primitive
pair count and rational correction, without field enumeration. Its proof
reserve is retired; actual point/search laws remain separate.

**Next: R10.4d.2/P3**, remaining P41 arithmetic, signed-window, negative
observations and complete prefix/readout scope in the
[precise worksheet](P41_PAPER_SCOPE_WORK.md). The [round plan](PURE_MATH_ROUNDS.md) and
[detailed instructions](PURE_MATH_EXECUTION.md) cover **8 acceptance rounds,
23 pending units and 69 ordered actions**, from 34 registered units with
eleven checked. The low-confidence reuse allowance is **4.25-8.5 focused
hours plus build waits**, with completed proof reserves and the first
unit's base allowance retired. Reprice any required new mathematics.

The 148-name fixed/optimized controller and 29-name affine completion
prove finite query/readout and empty whole bad events under explicit
observation meanings, including zero words and affine rejection. The
P37-P39 scope retains passive ambiguity, computed inverse guards and
native packet/oracle handoffs. No new population law or paper erratum is
claimed. All final Lean checks use -M2048; larger OS envelopes retain exact
evidence. Protected delegated drafts are unchanged; no native protocol
runner was executed. The published combined baseline stays 8,691 until
R11's fresh global build. The six-paper gate, A6e.2 and full goal remain open.
Earlier notices below are historical.

## Historical mathematical probability, errata and shared-tree checkpoint - 2026-11-15

The [32-name whole-event checkpoint](COLLISION_PROBABILITY_WORK.md) closes
E4 and step E under explicit fresh-coordinate laws, committed in `2764dad4`.
It joins actual generated solver correctness, all offline/online failures
and final guards to the complete `2^-128` bound. Eleven further
[paper-errata results](HASH_CONSTRUCTION_ERRATA.md) pass in `bb5e594a`, and
the [22-name shared-tree cascade route](COLLISION_CASCADE_TREE_WORK.md)
passes in `58a1ac97`. **65 new names are checked in these three disjoint
components**, without claiming a new combined publication count.
Next is **R10.4b.3/F-D1**, the actual dynamic diamond matching variant;
follow its [four bounded tasks](COLLISION_DYNAMIC_DIAMOND_PLAN.md) and
[result worksheet](PAPER_SCOPE_P16_P18_WORK.md). F and the parent paper
gate remain open. Existing native implementations are not claimed changed.

The [authoritative round plan](PURE_MATH_ROUNDS.md) now has mechanically
checked [execution contracts](benchmarks/pure-math-execution-contracts.json)
for **all 32 pending units in ten acceptance rounds**. Each has exact
statements, dependencies, existing inputs, planned evidence, validation,
closure rejection conditions and an allowance. Five bounded steps finish
the current .3 gate. The low-confidence envelope remains **12-26 focused
hours plus separately unmeasured build waits**. Reforecast at P16-P18
acceptance and each later round exit. Planning is not proof acceptance;
A6e.2 and the whole 1-66 goal stay open. Earlier notices are historical.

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

## Historical detailed remaining-work plan - 2026-11-14

**12 acceptance rounds remain, containing 40 ordered work units.** The
[authoritative plan](PURE_MATH_ROUNDS.md) gives every round its exact inputs,
ordered actions, required stop evidence, resume/commit boundary and exit.
The current task is **R10.4a2.1**: finish suffix-admission stages 02-44,
then derive actual scores, singleton evolution and the full recovery
certificate before closing that round. Its [110-name source-derived
checkpoint](COMPRESSION_SUFFIX_WORK.md) is checked; the 43 prepared stages
are explicitly unchecked. This planning update closes no proof gate.

The remaining provisional allowance is **9.25-20 focused hours plus build
waits**. It replaces the previous 8.75-19-hour estimate by repricing only
the current composition at 2-4 remaining hours. The 43-stage equal-cost
serial projection is about 99 minutes, based on one measured stage;
depth-dependent costs and final combined-build duration remain unmeasured.
Reforecast after three further stage completions, R10.4a2 and R10.5.
Required newly found mathematics gets a named bounded repair and revised
count/forecast. Existing closed mathematics is reused by exact receipt.

R0-R9/A6e.1, R10.1-R10.3 and R10.4a1 remain closed on their stated domains.
R10.4a2, the 43-paper/66-challenge reconciliation, A6e.2, final publication
and the full 1-66 goal remain open. Pure mathematics only; preserve the
six delegated drafts and explicit conditional probability laws. Published
combined baseline stays 8,691 until R11's fresh combined audit. Earlier
notices below are historical.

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

## Historical complete R10.1 arithmetic model and plan - 2026-11-14

**R0-R9 / A6e.1 and R10.1 are source-closed on their stated mathematical domains.**
The [full arithmetic model](CURVE_ARITHMETIC_MODEL_WORK.md) passes a fresh
**304-name standard-axiom query in 25 mathematical modules**, plus two
definition-only modules and 2,698 unchanged prerequisites. All four public
original-input prices have uniform bounds with checked closed witnesses:
classical degree 14, SEA degree 29. The complete map covers the original
143 candidates and their actual producers; no observed fee supplies a bound.

Source endpoints: 147 at 2048 MiB, 153 at 3072 MiB, four at 4096 MiB. The
SEA source passes at 4096 MiB after the retained exact-source 3072 MiB
memory failure. The full fresh query passes at 3072 MiB in 11.132 seconds.
Source checks and unchanged R9 native receipts are reused by exact hash;
this is not R11's fresh combined source build. No native code changed or
ran, all six delegated hashes match and no owned compiler is live.
Published combined baseline stays 8,691.

**13 acceptance rounds remain: eight R10 and five R11. Next: R10.2.**
The [detailed plan](PURE_MATH_ROUNDS.md) gives every round existing inputs,
ordered work, deliverables, exact checks, evidence and its next ID.
R10.2-R10.3 export the actual asymptotic/cardinality compositions and the
precise implementation-versus-literature comparison. R10.4-R10.5 audit all
43 required paper scopes, probability events and errata. R11 registers,
freshly builds and publishes the combined mathematics and delegated handoff.

The remaining allowance is **9.25-20 provisional focused hours plus builds**;
closing R10.1 retires its last 2-4 hours. Review at R10.3 and R10.5. C2 is
inactive. A6e.2, publication and the whole 1-66 goal remain open. Conditional
distribution laws and mixed host/protocol recovery claims remain explicit;
mathematical arithmetic bounds do not certify a physical allocator/runtime.
Older dated notices below retain their historical scope.

## Historical complete R9 parameter graph and remaining plan - 2026-11-14

**R0-R9 / A6e.1 are source-closed on their stated mathematical domains.**
The [complete parameter graph](CURVE_COUNTER_PARAMETERS_WORK.md) passes
**711 exact-name endpoints across 70 modules**, with a fresh full
standard-axiom query and 2,630 unchanged prerequisites. Both actual
original-entry reports have complete finite prices and general signed/
canonical cardinality results. No observed array, successful transcript,
free predicate/callback or unpaid selector supplies a price.

The fresh query passed at 3072 MiB in 30.474 seconds after a retained
358.999-second 2048 MiB memory failure. Component source checks are reused
by exact hash: 270 endpoints at 2048 MiB, 434 at 3072 MiB and seven at
4096 MiB, with lower-cap evidence retained. Seven native receipt/source/
checker closures were freshly hash-verified and reused, not rerun. No
native code changed, no compiler is live and the six delegated files
remain untouched. This is not R11's fresh combined source build;
published combined baseline remains 8,691.

**14 acceptance rounds remain: nine R10 and five R11. Next: R10.1.**
The [detailed plan](PURE_MATH_ROUNDS.md) gives every round existing source
anchors, four steps, deliverables, exact checks, evidence and its next ID.
R10 must prove the supported cost model/asymptotics, every required subset
of all 43 papers, probability composition and errata. R11 registers and
freshly builds the combined mathematics, then publishes an exact handoff.

The current [R10.1 batches](PURE_MATH_ROUNDS.md#r101-implementation-batches-and-exact-stopping-points)
cover primitive conversions, elementary controls, non-elementary producers
and complete original-input model coverage before full acceptance.
**11.25-24 provisional focused hours plus build waits** remain. R10.1's
remaining allowance is now 2-4 hours after the checked complete
classical bound; the initial 143 leaves were a planning inventory, not
143 missing proofs.
Review after R10.1, R10.3 and R10.5. C2 is inactive. A6e.2, mixed host/protocol/distribution and
whole 1-66 acceptance remain open. Mathematical entry/selector and listed
generator domains do not certify a physical allocator/runtime. Older
dated notices below are historical.

R10.1 E1-E2 now have a [47-name checked profile/classical component](CURVE_ARITHMETIC_PROFILE_WORK.md).
The complete uniform classical/signed bound has a checked closed coefficient
and degree 14. The [remaining tasks](PURE_MATH_ROUNDS.md#r101-e-f-ordered-remaining-proof-tasks)
are E3 complete SEA price, E4 semantic coverage, then F full model acceptance.
The SEA application is an excluded draft; classical asymptotic/cardinality
composition remains R10.2. The schedule still has 14 acceptance rounds,
exact paper-ID partitions and a mandatory 66-challenge crosswalk.

## Historical auxiliary-price substitution exit - 2026-11-14

**R0-R8 and R9.1 are source-closed. Next: R9.2a.** The
[complete substitution map](CURVE_AUXILIARY_SUBSTITUTION_WORK.md) has
90 endpoints across nine modules, both actual generated complete prices
and both original-input entry joins. A fresh full exact-name standard-axiom
query passes. See the [receipt](benchmarks/curve-auxiliary-substitution-source-checkpoint.json).
Source caps: 15 endpoints at 2048 MiB; 75 at 3072 MiB, each with its
retained exact-source 2048 MiB memory failure. The closed R8 milestone
and unchanged native receipts remain pinned; no protected source changed.

The [detailed remaining plan](PURE_MATH_ROUNDS.md) has **19 execution
rounds in three milestones**: five R9, nine R10 and five R11. Each card
has dependencies, four ordered steps, deliverables, validation, retained
evidence paths and a next round. Provisional focused work is **16.75-36
hours plus build waits**; reforecast at R9.5 or a precisely evidenced new
obligation. A helper or short agent turn does not close a round.

R9.2a-b must replace the actual generated relation/residue leaf prices
with original-input degree, precision and unreduced-height bounds. R9.3
handles retained global state; R9.4-5 finish both explicit finite budgets
and A6e.1. R10 covers complexity and all 43 paper scopes, including exact
probability laws/event splits and errata. R11 is the fresh combined build.
The published baseline stays 8,691; A6e.1/A6e.2, whole SEA/1-66 acceptance
and separately delegated host/protocol/distribution obligations remain open.
Pure mathematics only; no new exhaustive RC4 or global challenge run.

Older dated checkpoint notices below are historical.

## Historical auxiliary-prime/original-entry milestone — 2026-11-14

**R0–R8 are source-closed. Next: R9.1.** The
[complete R8 milestone](CURVE_AUXILIARY_PARAMETERS_WORK.md) has 236
distinct endpoints in 46 modules, a fresh full standard-axiom query and
2,587 unchanged prerequisite source pins. Both actual selectors, original
entries, complete selection/admission/core work and strict-kernel/
small-field/large-auxiliary fallback domains are joined. See the
[receipt](benchmarks/curve-auxiliary-parameters-source-checkpoint.json).

Component source records cover 179 endpoints at 2048 MiB and 57 at
3072 MiB. The fresh 236-name query passed at 3072 MiB after its retained
exact-source 2048 MiB memory failure. This reuses checked source records;
R11 remains the fresh combined source build. Published baseline stays
8,691. All six delegated hashes match; no owned compiler is live.

Historical native receipts remain intact. Separate current-source checks
pass 432 C# / 864 Python controller cases, 186 residue comparisons,
36 further controller cases per host and five standalone rejections.
They cover both coefficient/verification/ordering/table/group routes,
exact progress/counters and independent exhaustive small-curve orders.
Earlier current-source trial/search/manual/admission evidence is reused.
No protected source or global challenge runner was compiled/imported.

R8 does not close A6e.1: R9 must derive every original-input degree,
precision, raw height, retained state and both complete finite budgets.
The [detailed plan](PURE_MATH_ROUNDS.md) has **20 execution rounds in
three milestones**: R9 six, R10 nine, R11 five. The R8.5 reforecast gives
18.75–40 provisional focused hours plus build waits, reviewed after
R9.1 and R9.5. All 43 paper scopes, probability amplification and errata
remain assigned. Conditional RC4 and mixed-parent distribution/recovery/
host obligations remain delegated; whole SEA/1–66 acceptance stays open.
Older dated notices below are historical.

## Historical R2 checkpoint

Complete Atkin parent **R2 / A6d.2e.4f is source-closed**: 155
exact-name standard-axiom endpoints across 38 modules. Original-input
all-outcome cost, executed whole-fiber unit/norm domain, original-curve
trace retention, complete signed candidates and literal host/route output
agreement pass. See [the proof map](SEA_ATKIN_PARENT_WORK.md) and
[receipt](benchmarks/sea-atkin-parent-source-checkpoint.json).

**Next: R3, actual observation collection and controller entry.** Follow
the [nine remaining rounds R3-R11](PURE_MATH_ROUNDS.md). Three coarse
mathematical source gates plus combined publication remain. The published
combined baseline stays 8,691; complete SEA/whole-challenge closure is
still pending. Older checkpoint notices below are historical. Delegated
protocol/distribution sources were preserved.

## Complete signed Atkin candidate source checkpoint — 2026-11-05

Pure mathematics only: **R1 / A6d.2e.4e is source-closed in 74
endpoints across 13 modules**. The complete guarded public scan
derives its odd-prime/order domain, executes every raw discriminant/Euler
row, whole/proper matrix test and once-only factorization/copy. Exact
ordered finite-set equality, no duplicates, both signs, actual-trace
retention, literal host outputs and original-input all-outcome costs are
proved. Source/axiom checks pass: 74 endpoints at 2048 MiB. See the
[proof map](SEA_ATKIN_CANDIDATES_WORK.md) and
[receipt](benchmarks/sea-atkin-candidates-source-checkpoint.json).

**Next: R2 / 4f, complete Atkin parent.** The
[detailed plan](PURE_MATH_ROUNDS.md) has **ten remaining rounds R2–R11**,
covering the parent, full controller/fallback, parameters, asymptotics and
fresh combined publication. Four coarse source gates remain; published
combined baseline stays 8,691. No complete SEA/whole-challenge closure is
claimed. Older notices are historical; delegated files remain unchanged.

## Complete Atkin equal-degree source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.4d is source-closed in 91 endpoints
across 20 modules**. The whole original-input routine covers shape,
derivative, squarefreeness rejection before cache construction, fresh seed,
first fixed-root gcd, every order/skip, actual divisors and immediate
proper-suborder rejection. Global cache extension, one-factorization and
call-count bounds include every outcome. Both host returns refine the
source controller; accepted output has exact root orbits and irreducible
factor degrees. Source/axiom checks pass: 52 endpoints at 2048 MiB; 39 endpoints at 3072 MiB.
See the [proof map](SEA_ATKIN_EQUAL_DEGREE_WORK.md) and
[receipt](benchmarks/sea-atkin-equal-degree-source-checkpoint.json).

**Next: R1 / 4e, complete signed candidates**, then R2 / 4f, the Atkin
parent. The [detailed rounds plan](PURE_MATH_ROUNDS.md) covers the entire
remaining mathematical work. Four coarse source gates and combined
publication remain; complete Atkin/SEA and whole-challenge reliability
are not claimed. Older entries are historical; delegated files remain
unchanged. See the [ordered queue](PURE_MATH_NEXT.md).

## Atkin composition and retained-cache source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.4c is source-closed in 93 endpoints
across 16 modules**. Actual host Horner/reduction schedules, fresh
computed quotient/initial power, integer parity/shift traversal, zero-bit
extensions and every consecutive call have original-input operand and
cost bounds. Retained-cache length and global extension counts are exact;
literal host arrays and every extension-field root meaning are proved.
All source and exact-name standard-axiom checks pass at 2048 MiB.
See the [proof map](SEA_ATKIN_COMPOSITION_CACHE_WORK.md) and
[receipt](benchmarks/sea-atkin-composition-cache-source-checkpoint.json).

**Next: 4d, complete equal-factor-degree routine**, including derivative,
every gcd/rejection, and actual reached cache requests. Complete signed
candidates and the Atkin parent remain 4e/4f. Four coarse mathematical
source gates and separate combined publication remain. Complete Atkin/SEA
and whole-challenge reliability are not claimed. Older entries are
historical. Delegated files remain unchanged; see the [ordered queue](PURE_MATH_NEXT.md).

## Actual Atkin divisor-loop source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.4b is source-closed in 65 endpoints
across nine modules**. The actual shrinking loop derives prime factors,
strict order, no duplicates and literal host/exhaustive-reference agreement.
Its real termination measure has no fuel cutoff. Global division-bit
potential and square-root candidate bounds price both host guards,
repeated remainder/division tests, rejected candidates, final residual
and once-only output copying from original input. Its actual list now
discharges the quantified exact-PGL-order criterion. All sources have
zero diagnostics and exact-name standard-axiom checks pass.
Memory: 65 endpoints at 2048 MiB. See the [proof map](SEA_ATKIN_DIVISOR_WORK.md)
and [receipt](benchmarks/sea-atkin-divisor-source-checkpoint.json).

**Next: 4c, quotient composition and retained binary Frobenius cache.**
Full candidate traversal remains 4e. Four coarse mathematical source
gates and separate combined publication remain; complete Atkin/SEA and
whole-challenge reliability are not claimed. Older entries are historical.
Delegated files remain unchanged; see the [ordered queue](PURE_MATH_NEXT.md).

## Atkin matrix/power source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.4a is source-closed in 64 endpoints
across nine modules**. The actual raw matrix products, signed companion,
distinct host scalar guards and binary loop that skips its final square
have complete original-input costs and field meaning. Exact calls are
bit length plus popcount minus one, including zero. The power law requires
only a monoid; no matrix commutativity is assumed. Actual power/scalar
Booleans transport the exact prime-divisor PGL-order criterion. All
sources have zero diagnostics and exact-name standard-axiom checks pass.
Memory: 64 endpoints at 2048 MiB. See the [proof map](SEA_ATKIN_MATRIX_WORK.md)
and [receipt](benchmarks/sea-atkin-matrix-source-checkpoint.json).

**Next: 4b, actual quotient-shrinking divisor enumeration.** The quantified
order criterion does not close that loop or its finite-list traversal.
Four coarse mathematical source gates and separate combined publication
remain. Complete Atkin/SEA and whole-challenge reliability are not claimed.
Older dated entries are historical. Delegated protocol/recovery files remain
unchanged; the [ordered queue](PURE_MATH_NEXT.md) records the next exits.

## Complete parent Elkies source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.3e.3–4 is source-closed in 105 endpoints
across nineteen modules**, completing the remaining parent Elkies source
composition. The bound starts from original curve inputs and includes
every rejected candidate, the actual regular proposal and series kernel,
the separate Vélu call, complete checked eigenvalue/fresh membership,
final manual inverse/trace and early-stopping root loop. Returned traces
are canonical actual curve-trace residues and agree across hosts,
coefficient modes, verification counts and Newton orders. Kernel/paper
provenance is derived from the actual return. Sources have zero diagnostics;
exact-name Lean 4.35.0-rc3 audits use standard axioms only.
Memory: 56 endpoints at 2048 MiB; 49 endpoints at 3072 MiB. See the
[proof map](SEA_ELKIES_PARENT_ATTEMPT_WORK.md) and
[source receipt](benchmarks/sea-elkies-parent-attempt-source-checkpoint.json).

**Next mathematics: Atkin arithmetic, A6d.2e.4.** Four mathematical source
gates remain: Atkin; complete SEA controller/fallback; auxiliary-prime
and degree bounds; supported asymptotics. Combined publication remains
separate and pending, with an 8,691-endpoint published baseline. This
does not close complete SEA or assert fast-path availability or whole-challenge
reliability. Older dated entries are historical. Delegated protocol/recovery
files remain unchanged. The [execution queue](PURE_MATH_NEXT.md) gives the
current ordered mathematical exits.

## Complete root-extraction source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.3e.2d is source-closed in 90 endpoints
across ten modules**. The complete original-curve prefix includes raw
discriminant arithmetic, the bounded manual square root, both signs and
their two separate manual inverse-of-two calls, normalization, ordered
deduplication, copying and every rejected/exhausted/unsupported branch.
Returned canonical lists contain exactly all field roots of the universal
eta fiber at the original curve j, without repeated field roots; their
length equals the computed filter's degree. For an actual quadratic
filter the discriminant is a nonzero square, nonsquare rejection cannot
occur, and a returned list has exactly two distinct roots. In the slow
case, deferral is characterized by bounded nonresidue unavailability; the 3 mod 4
shortcut completes. All sources have zero diagnostics, and Lean 4.35.0-rc3
exact-name audits use standard axioms only. Memory: 73 source endpoints at 2048 MiB; 17 source endpoints at 3072 MiB; 32 exact-name queries at 2048 MiB; 31 exact-name queries at 2048 MiB; 27 exact-name queries at 3072 MiB.
See the [proof map](SEA_ELKIES_ROOT_EXTRACTION_WORK.md) and
[source receipt](benchmarks/sea-elkies-root-extraction-source-checkpoint.json).

**Next mathematics: 3e.3, each regular proposal and actual kernel,
separate Vélu comparison, checked eigenvalue and final trace**, including
all rejected candidates; then the complete parent loop 3e.4. Five coarse
mathematical gates remain. Complete Elkies and SEA are still open. Combined
publication remains pending; the published baseline is 8,691 endpoints.
Older entries below are historical. Delegated protocol/recovery files
remain unchanged.

## Complete fixed-root filter source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.3e.2c is source-closed in 106 endpoints
across eleven modules**. The complete `X^p mod F`, separate negation of X,
padded addition, Euclid chain and final monic scaling have original-input
cost bounds. The returned filter is nonzero monic, squarefree and split
over the prime field, with exactly the universal eta fiber's field roots.
Its distinct-root count equals its degree and is at most `ell+1`.
Canonicality derives literal linear/quadratic array shapes and exact
returned-array agreement across both hosts, coefficient routes and
Newton orders. The whole prefix covers original curve inputs, argument
failure and deferral. All sources have zero diagnostics; Lean 4.35.0-rc3
exact-name audits use standard axioms only. Memory: 100 source endpoints at 2048 MiB; 6 source endpoints at 3072 MiB;
69 exact-name queries at 2048 MiB; 19 exact-name queries at 2048 MiB; 18 exact-name queries at 3072 MiB. See the
[proof map](SEA_ELKIES_FIXED_ROOT_WORK.md) and
[source receipt](benchmarks/sea-elkies-fixed-root-source-checkpoint.json).

**Next mathematics: 3e.2d, complete linear/quadratic root extraction**,
including bounded square-root rejection/exhaustion, both signs, repeated
inverse-of-two calls and deduplication/sorting. Five coarse mathematical
gates remain. This does not close the full parent or SEA. Combined
publication is still pending; the published baseline is 8,691 endpoints.
Older dated entries below are historical. Protocol/recovery files are unchanged.

## Parent relation and specialization source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.3e.2a–b is source-closed in 85 endpoints
across ten modules**. Both actual manual coefficient routes and Newton
orders return the integral eta norm's field specialization. The computed
array is canonical, monic of exact degree `ell+1`, and literally agrees
across both hosts, coefficient routes and Newton orders. The complete
prefix cost starts from original curve inputs and includes every guard,
deferral, repeated generator validation, raw Horner operand and array copy.
All sources have zero diagnostics; exact-name audits use standard axioms
only, with Lean 4.35.0-rc3. Memory: 79 source endpoints at 2048 MiB; 6 source endpoints at 3072 MiB;
70 exact-name queries at 2048 MiB; 15 exact-name queries at 3072 MiB. See the
[proof map](SEA_ELKIES_RELATION_SPECIALIZATION_WORK.md) and
[source receipt](benchmarks/sea-elkies-relation-specialization-source-checkpoint.json).

**Next mathematics: 3e.2c, fixed-root polynomial power/gcd; then 3e.2d,
complete root extraction.** Five coarse mathematical gates remain. This
does not close the complete parent Elkies attempt or SEA. Combined
registration/publication remains pending; the published baseline is 8,691
endpoints. Older dated entries below are historical checkpoints. Protocol
and recovery implementations are unchanged.

## Parent Elkies prelude source checkpoint — 2026-11-05

Pure mathematics only: **A6d.2e.3e.1 is source-closed in 41 endpoints
across five modules**, using Lean 4.35.0-rc3, a 2 GiB cap, zero source
diagnostics and exact-name standard-axiom inspection. The actual guards
and computed discriminant inverse yield the field j-invariant, strict
`p>max(7,ell)` precision domain, ellipticity and nonzero curve coefficients.
Complete original-input budgets include all rejected/deferral prefixes
and both hosts' different evaluation schedules. See the
[prelude proof map](SEA_ELKIES_PARENT_PRELUDE_WORK.md) and
[source receipt](benchmarks/sea-elkies-parent-prelude-source-checkpoint.json).

**Next mathematical subgate: 3e.2, relation and root selection.** Five
coarse mathematical gates still remain. The checked-wrapper source proof
is closed, but its separate combined registration/publication gate 3d.4c
is still pending. Registration commit `c81d6fca` saves that work; its
9,062-endpoint combined freshness/axiom audit has not passed yet. The
preceding published baseline is 8,691 endpoints. This source checkpoint
does not claim complete Elkies or SEA cost closure, or alter any
protocol/recovery implementation. Older entries below are historical.

## Complete checked-wrapper trace source checkpoint — 2026-11-04

Pure mathematics only: **26 endpoints across seven modules** now close
**A6d.2e.3d.4b**, the complete signed eigenvalue/actual-trace bridge.
[The proof map](SEA_ELKIES_CHECKED_TRACE_WORK.md) gives the derived
constructor/cache provenance, actual compatible leaf, retained coordinate
meaning and geometric point existence. Executed membership supplies exact
prime order; the final theorem proves `lambda != 0` and the actual trace
`lambda + p/lambda`, without a generator, point oracle or proposed trace.
Seventeen core endpoints use 2 GiB; nine geometry endpoints use the
existing 3 GiB allowance. Exact-name standard-axiom checks pass.

Next publish the combined freshness/axiom audit **3d.4c**, then complete
the parent Elkies attempt **3e**. Parent 3d is not yet published closed;
the five coarse mathematical gates remain. The registered 8,691 endpoints
and preceding source checkpoints remain current. All six delegated files
were preserved. See the [ordered mathematics queue](PURE_MATH_NEXT.md).
Earlier checkpoint entries below are historical progress records.

## Checked-wrapper arithmetic source checkpoint — 2026-11-04

Pure mathematics only: **47 endpoints across six modules** now close
**A6d.2e.3d.4a**, the checked wrapper's complete arithmetic cost, derived
initial recursive domain and accepted exact prime-order membership.
[The proof map](SEA_ELKIES_CHECKED_WRAPPER_WORK.md) records the source order,
raw-monic domain and exact remaining bridge. Source/axiom checks use 2 GiB
for 24 endpoints and a measured 3 GiB composition exception for 23.

Next is **3d.4b**: derive constructor/cache provenance through computed
children and connect the actual retained successful leaf to the existing
field/group eigenvalue and actual-trace theorems. Parent 3d, complete Elkies
3e and the four later mathematical gates remain open: **five coarse gates**
in total. Combined registration is pending; the registered 8,691-endpoint
audit remains current. No protocol/recovery source was edited. See the
[ordered mathematics queue](PURE_MATH_NEXT.md). Earlier checkpoint entries
below record historical progress; they do not replace this current exit.

## Eager recursive split source checkpoint — 2026-11-04

**A6d.2e.3d.3 is source-closed in 76 endpoints across twelve modules, all
source and exact-name axiom checks at 2048 MiB**, with standard axioms only.
See the [proof map](SEA_ELKIES_EAGER_RETRY_WORK.md) and self-contained receipt.

Actual retained child scans derive reduced/signed failed-coordinate domains
for the manual split dispatcher. Both constructors and all abandoned
parent work are paid, with no child reconstruction on entry. Every created
child is visited even after a failed/disagreeing left result; both results,
including None, are collected before agreement. Derived ranks, weights,
degree/height/width/root bounds and original-kernel retention support the
whole-tree theorem. A finite original-parameter cap discharges all node-price
premises and covers both host policies and the reducer switch, giving at
most 4d−1 visits for an unsigned degree-d root. Actual split validity and
extension-field coverage derive an accepted source leaf for every compatible
accepted parent point; no trajectory or leaf selector is supplied.

All preceding source pins and the registered 8,691-endpoint audit remain
current. Combined registration is pending. Next is **3d.4**, the checked
eigenvalue wrapper, then the complete Elkies attempt. The five coarse math
gates remain open. Scope is pure mathematics; delegated files are preserved.
Earlier entries below are historical.

## Complete half-scan source checkpoint — 2026-11-04

**A6d.2e.3d.2d is source-closed in 49 endpoints across eleven modules.**
The exact-name axiom checks pass with standard axioms only. Nine
source/control/preparation modules and their 41 endpoints use 2048 MiB;
two group/eigenvalue bridges and eight endpoints use 3072 MiB after
measured 2048 MiB exhaustion on the pinned group source. See the
[proof map](SEA_ELKIES_HALF_SCAN_WORK.md) and self-contained receipt.

The complete scan derives exactly d rows and d−1 advances on completion,
terminal control work, zero/single/multiple selection, every reached failed
prefix, cache growth and an original-input all-outcome arithmetic budget.
Fresh manual component construction and actual seed/one-image preparation
are composed with the whole scan; their point bounds and empty unit cache
are derived. Whole field/group scan meanings, canonical scalar uniqueness
and signed eigenvalue/actual-curve trace meaning use executed post-scan
membership, with no membership success as a cost premise.

All preceding source pins and the registered 8,691-endpoint audit remain
current. Combined registration is pending. Next is **3d.3**, eager recursive
component splits and child domains from original inputs, then the checked
wrapper and complete Elkies attempt. The five coarse math gates remain
open. Scope is pure mathematics; delegated files are preserved. Earlier
entries below are historical.

## Complete signed-row source checkpoint — 2026-11-04

**A6d.2e.3d.2c is source-closed in 40 endpoints across six modules at
2048 MiB.** All sources have zero diagnostics, and the exact-name axiom
audit passes with standard axioms only. See the [proof map](SEA_ELKIES_SIGNED_ROW_WORK.md).

The closure-gated row includes both comparisons even after a positive
match, ordinate-only negation, ordered reached appends, conditional negative
subtraction and exact failed prefixes. The full runtime remains valid;
comparison queries derive an eight-entry cache-growth bound, while closure
rejection leaves that cache unchanged. Label order/range/count, append-copy
bounds and both projective comparison meanings over every field extension
are proved. Affine-root inference keeps its explicit nonzero-Z condition.

The preceding 67 preparation and 40 kernel endpoints and registered
8,691-endpoint source pins remain current. Combined registration is pending.
Next is **3d.2d**: exactly d rows and d−1 advances, unique-match selection,
and eigenvalue/trace meaning, followed by splits and wrapper composition.
The five coarse mathematical gates remain open. Scope is pure mathematics;
delegated files are preserved. Earlier entries below are historical.

## Complete homogeneous-kernel source checkpoint — 2026-11-04

**A6d.2e.3d.2b is source-closed in 35 new program endpoints plus five
freshly rebuilt generic Horner endpoints: 40 across seven modules at
2048 MiB.** All sources have zero diagnostics; the full exact-name axiom
inspection passes with standard axioms only. The generic theory was outside
the preceding audit's pin set, so it and all six dependent modules were
freshly checked. See the [proof map](SEA_ELKIES_HOMOGENEOUS_WORK.md).

The complete Z-square, leading scale, descending loop and literal closure
comparison retain every zero coefficient, raw signed scalar reduction,
array/counter charge and cache state. Budgets use the original full kernel,
independent of child-modulus degree. Manual-array erasure, canonical bounded
results, unchanged unit cache/zero queries and extension-field polynomial
meaning are proved. Affine-root extraction explicitly requires nonzero Z;
the zero-Z value is proved separately.

The preceding 67 preparation endpoints and registered 8,691-endpoint source
pins remain current. Combined registration is pending. Next is **3d.2c**,
the complete signed row, then the full scan, splits and wrapper. The five
coarse mathematical gates remain open. Scope is pure mathematics; delegated
files are preserved. Earlier entries below are historical.

## Complete one-image preparation source checkpoint — 2026-11-04

**A6d.2e.3d.2a is source-closed in 67 endpoints across nine modules at
2048 MiB**, including 27 preceding core and 40 new composition endpoints.
All sources have zero diagnostics; the complete exact-name axiom audit
passes with standard axioms only and preserves all preceding 27 axiom sets.
See the [complete preparation proof map](SEA_ELKIES_IMAGE_WORK.md).

The original-input bound pays manual leading inversion/modulus
normalization, fresh eager/lazy initialization, Python root rejection,
seed reads and the actual two host image schedules. Prepared buffers,
cache conditions, canonical bounded coordinates and the empty valid unit
cache are derived. Meaning holds at every original modulus root over
arbitrary field extensions. The unsplit entry assumes no selected-root
certificate. Recursive child-size/tree bounds remain a later obligation.

Combined registration is pending; the registered audit remains **8,691
endpoints** with its source pins current. Next is **3d.2b**, the actual
homogeneous-kernel program, followed by signed rows and the complete scan.
The five coarse mathematical gates remain open. Scope is pure mathematics;
delegated files are preserved. Earlier entries below are historical.

## One-image core source checkpoint — 2026-11-04

The actual Python/C# Frobenius image cores now have **27 source-checked
endpoints across four modules at 2048 MiB**, with exact-name standard-axiom
checking. See the [proof map](SEA_ELKIES_IMAGE_WORK.md). Both actual power
schedules, optional-root reads, shared cache costs and arbitrary-extension
field meanings are proved. Combined registration is pending.

Next finish **3d.2a seed/constructor composition**, then the homogeneous
kernel program and complete signed scan. The five coarse mathematical
gates remain open; the published combined audit remains **8,691 endpoints**.
Scope remains pure mathematics, and delegated files are preserved.

## Bézout publication — 2026-11-04

**A6d.2e.3d.1d is published closed in 50 endpoints across thirteen modules
at 2048 MiB.** The complete raw-monic inverse, nonunit rejection, both
internal fast checks and both separately executed external schoolbook
certificates are proved and priced. Exact short-circuit prefixes, actual
schoolbook trim checks and original-kernel degree/height budgets are included.

The combined freshness/axiom audit passes **8,691 exact endpoints**, preserving
all 8,641 preceding names and axiom sets: **3,524 local modules**, **3,531 main
pins**, **87 current focused receipts**, **26 configuration tests** and owned
lint. The separate 50-endpoint Bézout query remains at **2048 MiB**; all
twenty-one prior query groups, counts and caps are unchanged. Standard
axioms only, Lean 4.35.0-rc3.

Fresh division-polynomial membership **3d.1e** is separately source-closed
in 26 endpoints at 2 GiB, pending combined registration; see its
[proof map](SEA_MEMBERSHIP_VALIDATION_WORK.md). Next register those sources
and proceed to the signed scan **3d.2**.
The full validation wrapper and five coarse SEA cost/parameter gates remain
open. See [Bézout mathematics](SEA_BEZOUT_VALIDATION_WORK.md) and the
[ordered pure-math queue](PURE_MATH_NEXT.md). Scope remains pure mathematics;
delegated challenge files are preserved. Earlier entries below are historical.

## Kernel-validation publication — 2026-11-04

**Derivative/cubic preparation and the complete ordered gcd screens are
closed in 68 endpoints across ten modules.** The proofs allow raw signed
kernel interiors and cover original-input costs, terminal monic scaling,
the exact skipped-second-gcd prefix, both host routes and zero derivative.
Acceptance is equivalent to a square-free kernel coprime to the curve cubic;
accepted roots have nonzero cubic value also in extension fields.

The combined freshness/axiom audit passes **8,641 exact endpoints**, preserving
all 8,573 preceding names and exact axiom sets: **3,498 local modules**,
**3,505 main pins**, **86 current focused receipts**, **23 configuration tests**
and owned lint. All ten new sources/audits and their separate 68-endpoint
validation query retain **2048 MiB**. All twenty prior query groups, counts
and caps are preserved. Standard axioms only, Lean 4.35.0-rc3.

Next: **3d.1d**, both independent Bézout checks, then fresh membership
**3d.1e**. Full validation, Elkies and SEA costs remain open; five coarse
mathematical gates remain. See the [validation proof map](SEA_KERNEL_VALIDATION_WORK.md)
and [ordered pure-math queue](PURE_MATH_NEXT.md). Earlier entries below are
historical checkpoints. Scope remains pure mathematics.

## Pure-mathematics Vélu checkpoint — 2026-11-04

The complete public Newton/Vélu helper and separate parent tuple check are
closed in **70 endpoints across nine modules**, including the preceding 15
row endpoints. Actual guards, conditional reads, original-input height and
cost bounds, rejected prefixes, literal Python/C# integer-triple agreement
and field target meaning are proved. All three proposed target reductions
are charged before the short-circuit tuple comparison.

The combined freshness/axiom audit passes **8,573 exact endpoints**,
preserving all 8,503 preceding names and exact axiom sets: **3,473 local
modules**, **3,480 main pins**, **85 current focused receipts**, **22
configuration tests** and owned lint. All nine new sources/audits and the
568-endpoint coefficient query retain **2048 MiB**; existing measured
exceptions are unchanged. Standard axioms only, Lean 4.35.0-rc3.

**Next: 3d.1 derivative/cubic gcds, both independent Bézout certificates and
fresh division-polynomial membership.** Then signed scans, eager component
splits, checked eigenvalue composition and the whole Elkies attempt. Five
coarse mathematical gates remain; complete validation, Elkies and SEA costs
are still open. See the [Vélu proof map](SEA_VELU_VALIDATION_WORK.md) and
[ordered pure-math queue](PURE_MATH_NEXT.md). Earlier entries below record
historical checkpoints. Scope remains deterministic mathematics only.

## Pure-mathematics checkpoint — 2026-11-04

**A6d.2e.3c kernel construction is closed in 248 endpoints across 33 modules.**
Actual original-input costs retain failed prefixes; completion is exactly
`ell<p`; canonical representatives prove literal Python/C# array equality.
Field-embedding naturality connects the returned polynomial to the actual
cyclic kernel, including generators in extension fields. Residual and monic
check acceptance are derived from the preceding computations.

The combined freshness/axiom audit passes **8,503 exact endpoints**, preserving
all 8,255 preceding names and exact axiom sets: **3,452 local modules**,
**3,459 main pins**, **84 current focused receipts**, **22 configuration tests**
and owned lint. The coefficient query has 498 endpoints at 2048 MiB; the
isolated geometric bridge has 21 endpoints at a measured 3072 MiB. Twenty-nine
new arithmetic/index sources and audits remain at 2048 MiB; four geometric
bridges use 3072 MiB. Standard axioms only, Lean 4.35.0-rc3.

Next: **3d** validation and signed eigenvalues, then **3e** the complete Elkies
attempt. Five coarse mathematical gates remain; full Elkies and SEA costs
are open. See the [kernel proof map](SEA_KERNEL_CONSTRUCTION_WORK.md) and
[ordered pure-math queue](PURE_MATH_NEXT.md). Earlier entries below record
historical checkpoints. The active work remains deterministic mathematics.

**Coefficient-loop subgate closed: 142 additional endpoints in 20 modules.**
The actual direct and ODE loops now have complete original-input budgets,
exact completion/rejection at `2*T + 3 < p` (prime `p > 3`), and derived
power-series/Weierstrass meanings. Canonical representatives prove literal
integer-array equality. The complete direct → ODE → short-circuit comparison
composition retains failed work; buffer slot events include both Python
output copies. Native counters and copy ranges follow from the original
odd auxiliary level. No successful transcript is a cost premise.
All new sources, audits and the 271-endpoint coefficient query pass at
**2048 MiB**, using Lean **4.35.0-rc3**, with standard axioms only.
The combined audit passes **8,255 exact endpoints**, preserving all 8,113
preceding names and exact axiom sets: **3,274 local modules**,
**3,281 main pins**, **83 current focused receipts**, **20 configuration
tests** and owned lint pass. Within **A6d.2e.3c**, complete kernel construction
is next. Five coarse mathematical gates remain; full Elkies and SEA cost
are open. See [the loop proof map](SEA_COEFFICIENT_LOOP_WORK.md) and
[the ordered mathematics queue](PURE_MATH_NEXT.md). No protocol or new
native-replay claim is included.

**Complete classic target mathematics: 135 endpoints in 21 modules.**
Complete once-only control has original-input budgets, accepted eta-input
bounds and exact returned-branch witnesses. Arithmetic failure, bounded
root-search exhaustion and checked-counter rejection remain distinct from
the nonsquare empty result. Both sixth-power sign computations precede
manual ordering/deduplication. Post-root totality, selected canonical
ranges, manual bit-length work and the C# checked conversion are proved.
Both literal regular/exceptional schedules equal the paper formulas.
Actual sparse mixed derivatives use the paper convention. The complete
returned API has the regular proposal or the exact nonsquare/root-and-sign
cases. Returned-root soundness, exact coverage of both signs, discriminant,
j-invariant and sign coincidence are proved. The normalized fourth formula
retains its stated nonzero domain. Shared finite register certificates
avoid duplicating interpreter expressions.
Sixteen core sources/audits and their control query pass at **2048 MiB**;
five paper bridges/audits and their isolated query use **3072 MiB** after
measured field-program exhaustion at 2048 MiB. All axioms are standard.
The combined audit retains all 7,849 previous names and passes **7,984
endpoints**, **3,208 local modules**, **3,215 main pins** and **81 focused
receipts**. All 18 configuration tests and owned lint pass. Current pinned
native evidence is reused: **408 whole-source scenarios**, including manual
sign-pair ordering and every root boundary, and **1,167 root scenarios**.
No native source changed; this is cached evidence, not a fresh native run.
This closes **A6d.2e.3b.2c.3c**, the classic target gate and parent target
cost **3b**, for their stated domains. Within **A6d.2e.3c**, coefficient-loop composition is now closed;
complete kernel construction is next. Five coarse mathematical gates remain.
See [the exact boundary](SEA_CLASSIC_CONTROL_WORK.md) and
[the concise pure-mathematics queue](PURE_MATH_NEXT.md).

**A6d.2e.3b.2c.3b closes 68 bounded modular-root endpoints** across
nine proof modules, all direct/registered source, audit and isolated
ModularRootPrograms queries at **2048 MiB**. Complete original signed-input
prices include normalization, header/Euler/shortcut controls, repeated
halving, every failed nonresidue test and exhaustion, literal squaring
search, shifted exponents, manual powers, unreduced triple updates,
decreasing outer composition, final verification and canonical selection.
Cost does not assume a successful search or the algebraic Tonelli invariant.
The invariant supplies the separate recovery result; integer/field bridges
identify the actual manual powers, remainders, guards and update values.
The domain is a prime modulus and a nonnegative supplied search limit at
most its bit length, as used by the classic caller. Exhaustion is retained
explicitly; there is no claim that this limited scan always finds a nonresidue.
The byte-stable native replay passes **1,167 scenarios** per host: **358
roots, 525 nonsquare rejections and 284 exhausted searches**, with **2,731
ordered manual powers, 2,436 halvings, 663 nonresidue attempts, 1,040 search
squares and 283 updates**. Both host work models fit the formal allowances.
The largest sampled unreduced triple has 762 bits under a 256-bit modulus.
The combined audit retains all 7,781 preceding names and passes **7,849
exact endpoints**, standard axioms only, **3,165 local source/audit modules**,
**3,172 main pins** and **80 current focused receipts**. All 17 configuration
tests pass; existing dependency caps remain unchanged.
See [the modular-root proof map](SEA_MODULAR_ROOT_WORK.md).
Next **3b.2c.3c** is whole classic branch/sign/control and paper-result
composition. Parent classic target/3b, full Elkies/SEA cost and all five
coarse mathematical gates remain open. No protocol or distribution claim.


**A6d.2e.3b.2c.3a closes 53 classic raw-scalar endpoints** across
eight proof modules and one syntax support module. The two actual source
schedules retain their distinct unreduced expression trees: preparation
41/43, regular suffix 119/120, exceptional root argument 26/27 and both
post-root signs 18/18 operations in Python/C#. Static per-register heights
and prices derive from original inputs. Complete manual integer/modular
powers, signed inverse, sparse partials, inline 12/s evaluation and every
failed prefix are included. Whole scalar stages, prime-field interpretation
and accepted-eta input composition pass. No successful trace or measured
intermediate height is a cost premise.
The byte-stable native replay passes **408 scenarios, 30 synthetic inverse
rejections, 13,335 ordered boundaries and 1,852 independently differentiated
partials per host**. All 35,490/36,528 raw expression nodes satisfy their
original-input envelopes. Root values/control are checked; root bit work
is explicitly unproved in this receipt.
The combined audit preserves all 7,728 preceding names and passes **7,849
exact endpoints**, standard axioms only, **3,165 local source/audit modules**,
**3,172 main pins** and **80 current focused receipts**. Every new source,
audit and isolated ClassicScalarPrograms query fits **2048 MiB**. Separating
syntax from cost proofs removed a measured literal-program memory failure;
existing dependency caps are unchanged. All 16 audit-configuration tests pass.
See [the classic target map](SEA_CLASSIC_TARGET_WORK.md).
Next **3b.2c.3b** is bounded modular square-root bit work, followed by **3b.2c.3c**
whole classic branch/sign/control and paper-result composition. Parent
classic target/3b, full Elkies/SEA cost and all five coarse mathematical
gates remain open. No protocol or distribution claim.


**A6d.2e.3b.2c.2 closes 78 regular target endpoints** in ten modules.
The literal 14-call Difference, 73-call Fourth, 37-call preparation and
34-call finish compose with original signed-input normalization. Complete
scalar/dual-number costs retain repeated partials, both divisions of each
jet quotient, the zero-scale guard, failed prefixes and the final manual
inverse. Finite polynomial substitution proves the chain rule in every
characteristic; mixed-partial/coefficient-map naturality connects the actual
matrix to the established paper expressions. The whole returned target has
the exact fourth weight, formal derivative, signs and inverse coordinate
scale. Accepted eta inputs derive every coefficient/dimension/scale bound.
The native matrix passes **326 schedules, 10,740 outer calls per host and
125 numerical scenarios** (83 accepted, 42 rejected); every scalar call and
799 independent partial evaluations per host agree. Replay is byte-stable.
The combined audit preserves all 7,650 preceding names and passes **7,849
exact endpoints**, standard axioms only, **3,165 local source/audit modules**,
**3,172 main pins** and **80 current focused receipts**. The default remains
2048 MiB; combined regular jet/derivative/input modules and their isolated
query use 3072 MiB after measured 2048 MiB exhaustion. See
[the regular-target proof map](SEA_REGULAR_TARGET_WORK.md).
Next **3b.2c.3** is classic raw regular/exceptional target cost. Later Elkies,
Atkin, controller and parameter/asymptotic gates remain open: five coarse
mathematical gates in total. No protocol or distribution claim.


**A6d.2e.3b.2c.1 closes 52 generic target-program endpoints** in nine
modules. The actual 122-call shared-register schedule has complete manual
scalar and whole-fiber quotient costs from original inputs. Each primitive
executes once; rejected division retains every paid prefix and the actual
last cache. Proof-erased canonical/state carriers add no runtime guards or
work. Its pure interpretation is definitionally equal to the established
generic proposal. Checked division has whole-quotient meaning, preserving
nilpotents. Fresh quotient initialization and eta-derived coefficient,
dimension and positive-scale bounds are included. The native schedule
matrix passes **164 scenarios and 12,627 calls per host**, including every
one of the 122 synthetic rejecting prefixes, with byte-stable replay.
The combined audit retains all 7,598 preceding names and passes **7,849 exact
endpoints**, standard axioms only, **3,165 local source/audit modules**,
**3,172 main pins** and **80 current focused receipts**. Six new source/audit
modules fit 2048 MiB; three combined quotient/input modules and their
isolated target query use **3072 MiB** after measured 2048 MiB exhaustion.
Existing caps are unchanged. See [the target-program proof map](SEA_TARGET_PROGRAM_WORK.md).
Next **3b.2c.3** covers classic raw regular/exceptional target costs. Parent target construction, Elkies/SEA costs and all five
coarse mathematics gates remain open. No protocol or distribution claim.


**A6d.2e.3b.2b closes 67 whole sparse-partial endpoints** in nine
modules, all direct/registered source and query checks at **2048 MiB**.
Once-only stateful composition retains actual cache transitions and failed
work. Every selected term pays both unreduced coefficient loops, both
powers, the first product, subsequent coefficient embedding and immediate
weighted accumulation. Original-input budgets include every host guard,
empty/ragged matrices and excessive orders. Both actual partial instances
are proved to return. The full mixed formal-derivative identity holds over
every commutative ring; the quotient instance is interpreted in the entire
quotient ring and the scalar tangent instance in dual numbers. Exact
canonical host-result agreement needs no supplied successful transcript.
Accepted eta-generator inputs derive all coefficient/dimension bounds.
The native matrix passes **307 scenarios and 5,983 ordered calls per host**,
including 946 selected monomials and 1,118 unreduced falling products.
Actual values and Python reciprocal caches agree with compositional models
and independent repeated differentiation followed by Horner evaluation.
Replay is byte-stable. The combined audit retains all 7,531 preceding names
and passes **7,849 exact endpoints**, standard axioms only, **3,165 local
source/audit modules**, **3,172 main pins** and **80 current focused receipts**.
See [the complete partial proof map](SEA_SPARSE_PARTIAL_WORK.md).
Next **3b.2c** is the complete actual target programs. Parent target **3b**,
Elkies and SEA costs remain open; all five coarse mathematics gates remain.


**A6d.2e.3b.2a closes 95 generic quotient-arithmetic endpoints** in ten
modules. Constructor initialization, both actual reduction policies, signed
constants, sums/subtraction, products, checked inverse/division and complete
binary powers now have original-input work budgets, canonical result bounds
and retained-cache invariants. Failed inverses and unused final squares are
included. Exact inverse-array agreement is proved in the entire quotient
ring, including repeated factors and zero divisors; field-root agreement is
not substituted for polynomial equality. All ten direct/registered source
modules and their queries pass at **2048 MiB**.
The source-pinned native matrix passes **102 scenarios and 2,928 calls per
host**, including **410 rejected calls**. Actual factory results and retained
Python reciprocals agree with the compositional models and independent
polynomial arithmetic. Inner schedule evidence is supplied by the pinned
component receipts; mathematical work units are not native timings.
Replay is byte-stable. The combined audit retains all 7,436 preceding names
and passes **7,849 exact endpoints**, standard axioms only, **3,165 local
source/audit modules**, **3,172 main pins** and **80 current focused receipts**.
See [the quotient proof map](SEA_QUOTIENT_ARITHMETIC_WORK.md).
Next **3b.2b** is complete sparse tangent/quotient partials, followed by
**3b.2c** actual target-program composition. Parent target **3b**, full Elkies
and SEA costs remain open; all five coarse mathematics gates remain.


**A6d.2e.3b.1 closes 73 scalar/tangent arithmetic endpoints** in seven
modules. The signed manual inverse derives every Euclidean state and
unreduced temporary from the original modulus, retains rejected calls and
has a complete cubic allowance. Scalar division composes the actual inverse,
unreduced product and conditional signed normalization. Literal tangent
bodies pay every repeated division, manual power, zero-exponent branch and
once-only control; all returned components have canonical bounds. Their
algebra agrees with the formal field derivative calculus in every
characteristic. The tangent quotient has exactly the original value-divisor
unit domain, including composite moduli, with no extra tangent restriction.
All seven direct/registered source modules and the 73 new endpoint queries
pass at **2048 MiB**.
The native replay passes **5,382 calls per host**, including 372 rejected
calls, with all ordered base calls and 6,880 Euclidean states checked.
An independent closed-form derivative reference agrees; complete work
including conservative power allowances fits original-input budgets.
Source hashes are stable during each run and the final replay is byte-stable.
The combined audit retains all 7,363 preceding names and passes **7,849
exact endpoints**, standard axioms only, **3,165 local
source/audit modules**, **3,172 main pins** and **80 current
focused receipts**. See [the scalar/tangent proof map](SEA_FIELD_TANGENT_WORK.md).
The complete target gate **3b remains open**. Next **3b.2** covers
quotient-polynomial bodies, sparse tangent/quotient partials and every
actual target-program composition. All five coarse mathematics gates remain.


**A6d.2e.3a closes 148 scalar-partial endpoints** in thirteen modules,
all direct/registered sources and new queries at 2048 MiB. They prove
conditional signed normalization, complete manual powers including unused
final squares, unreduced falling-factor prefixes, both monomial evaluation
orders, actual sparse indices and every accumulation/control prefix.
Both raw and reduced scalar partials have original-input complete budgets,
canonical returns and exact host/route equality. The iterated-partial
identity holds over every commutative ring and every derivative order,
including positive characteristic and orders beyond the degree.
Actual returned eta data supplies caller bounds from original validated
arguments. Native index safety covers increments, both terminal cursors,
selected exponents and falling subtractions, from original allocation bounds.
No measured output height or successful runtime transcript is assumed.
The native replay passes 2,888 calls per host, including 896 genuine eta
cases from both recovery orders; every ordered observation matches and
replay is byte-stable. The combined audit retains all 7,215 preceding names
and passes **7,849 exact endpoints**, standard axioms only, **3,165 local
source/audit modules**, **3,172 current main pins** and **80 current focused
receipts**. See [the Elkies proof map](SEA_ELKIES_COST_WORK.md).
Five coarse curve-order mathematics gates remain. This 3a checkpoint
is followed by the closed **3b.1** scalar/tangent bodies and open **3b.2**
quotient/target costs. **3c** covers recurrences/kernel construction, **3d** validation
and signed eigenvalues, and **3e** the complete attempt. Full Elkies and SEA
cost and asymptotic gates remain open.


Checkpoint: 2026-10-28. This is the execution queue for the full Python/C#,
Lean 4.35.0-rc3, research, and `2^-128` objective. A **round** addresses one
named gap and ends with a commit, focused host checks, a `-M 2048` Lean build
where feasible, and a `#print axioms` audit. An empirical fixture is evidence
for that fixture, not a general probability theorem. Work in the order below;
do not treat an optional fast path as the proof of a certified fallback.
There are **58 rows: 28 closed, 4 superseded, and 26 open** at this checkpoint.
The row count now includes five already-closed historical rows omitted from
the previous header totals. Only RC4 rows 09–10 are newly closed here.

**Current execution scope: mathematics first.** The
fresh-prime composition A6d.2d.3a now adds 41 checked mathematical
endpoints: actual fresh preparation, derived geometric domains, complete
odd-prime recovery/retry cost and supplied-list collection/manual CRT.
Its native matrix passes 86 fresh factories and 172 manual routes per
host. **A6d.2d.3b now adds 94 endpoints** for actual outer controls,
root-call policies, interleaved generated residues/manual CRT, callbacks,
final order arithmetic and once-only signed guard composition. The
accepted counter returns the actual curve cardinality with a complete
core-work bound and explicit external field/search/callback fees. Its
native matrix passes 124 cases per route. Next are SEA controller/fallback
coefficient work, actual prime/degree bounds and the supported asymptotic.
See [the precise new boundary](SCHOOF_COUNTER_BOUNDARY_WORK.md).

**A6d.2e.1a adds 71 series-arithmetic endpoints** for complete product/
reduction costs and input-derived inverse/prefix envelopes. The native
matrix passes 438 calls per host, with exact ordered arithmetic traces.
**A6d.2e.1b now closes another 96 endpoints** for complete generated
power/inverse loop costs, reached bounds, exact counts, guard rejection
and formal power/two-sided inverse semantics. Its native matrix passes
548 calls per host. **A6d.2e.1c now closes 73 further endpoints** for
exact signed/manual modular division, actual unreduced intermediates,
complete rejection work and eager modulus/denominator validation. Its
native matrix passes 719 boundary calls per host. This closes the
series-ring gate A6d.2e.1. The following **A6d.2e.2** eta gate is
partly closed below,
then Elkies, Atkin and full controller costs. See
[the division proof map](SEA_SERIES_DIVISION_WORK.md). The earlier
[loop](SEA_SERIES_LOOP_WORK.md) and
[series-arithmetic](SEA_SERIES_ARITHMETIC_WORK.md) maps describe its foundations.

**A6d.2e.2a closes 134 seed-generation endpoints** in nine modules,
all compiled at 2048 MiB with zero diagnostics. Exact Euler stopping,
distinct substitution schedules, every E4 prefix and unreduced operand,
complete j-unit costs, raw-one inverse acceptance and formal/canonical
host-array equality are derived. The native matrix passes 277 calls per
host against independent references, reaching 171-bit coefficients. See
[the seed proof map](SEA_ETA_SEED_WORK.md). **A6d.2e.2b** now closes selected parameters and weighted sums.
Complete Newton/extraction **2c** and whole-generator **2d** are closed
below, completing the parent eta gate. Complete SEA coefficient costs
remain open.

**A6d.2e.2b closes 166 mathematical endpoints** in fourteen modules,
all compiled at 2048 MiB with zero diagnostics. Actual least-scale search,
selected parameters/native domains, quotient/unit/reciprocal guards and
complete costs compose with both retained sequential powers and every
weighted row. Integer row heights are linear in stage; modular heights
stay fixed. The priced matrix refines integral formal power-sum cells,
and the actual host matrices agree. The native matrix passes 38 complete
pre-Newton calls per language against independent differential-series
references, including 652-bit scalar powers and 337-bit raw row values.
See [the power-sum proof map](SEA_ETA_POWER_SUM_WORK.md).
**A6d.2e.2c** is closed below, including both Newton/extraction routes
and residuals. Whole eta generation **2d** is also closed below. The
complete SEA coefficient-cost gate remains open.


**A6d.2e.2c kernel foundation: 51 endpoints** now prove exact floor
carries/native domains, separate binary j-basis costs and formal
coefficients, saved-pivot extraction prefixes and complete single-degree
costs with linear integer height increments. All five sources compile
cleanly at 2048 MiB; the 96-call native matrix per host checks every raw
write and eager first failed residual. The endpoints and checker are
registered; its combined checkpoint passed 6,713 exact endpoints
with standard axioms only. See
[the kernel contracts and subsequent composition](SEA_ETA_NEWTON_KERNELS.md).
The complete helper, both priced Newton loops and actual-input
composition are closed below, completing the Newton/extraction gate.


**A6d.2e.2c.1 closes 96 further extraction endpoints** in nine modules,
all directly compiled at 2048 MiB with zero diagnostics. Complete degree,
row and outer loops have derived costs, input-based heights, exact first
failure counts and paid rejecting cells. Every prefix refines triangular
extraction; finite-polynomial recovery works over integers and composite
rings. Actual computed basis dimensions/heights and one preparation are
composed. The 147-call native matrix per host checks complete generated
costs, unreduced pivots and discarded tails. The extraction checkpoint
passed 6,809 exact endpoints with standard axioms only.
See [the complete helper contracts](SEA_ETA_EXTRACTION_WORK.md).
Both priced Newton loops **2c.2** and actual eta inputs **2c.3** are
closed below. The complete SEA cost gate remains open.

**A6d.2e.2c.2a closes 59 Newton arithmetic endpoints** in five modules,
all directly compiled at 2048 MiB with zero diagnostics. Literal additions,
linear input-derived heights, every raw accumulation prefix, eager division,
exact first-failure/prefix costs, composite-ring unit acceptance, shifted
source-order writes and complete prepared-product accumulation are proved.
The 134-call native matrix per host checks both literal Newton bodies,
4,219 writes, 1,378 divisions, 151 carry-one products and 76 rejections;
raw totals reach 816 bits. The kernel checkpoint passed
6,868 exact endpoints with standard axioms only.
See [the exact kernel contracts and remaining caller obligations](SEA_ETA_NEWTON_WORK.md).
Complete Newton loops **2c.2b** and actual eta inputs **2c.3** are
closed below. Whole eta generation is also closed below; complete SEA
costs remain open.

**A6d.2e.2c.2b closes 83 complete Newton-loop endpoints** in nine
modules, all compiled at 2048 MiB with zero diagnostics. Actual generated
products and source-order writes compose with setup, eager division and
outer controls. Original inputs bound all reached histories and raw totals,
including failed stages. Exact triangular product counts and first-failure
division prefixes, native/source indices, integer exactness and composite
recovery from independent mathematical norm recurrences, and complete
host value/failure/count agreement are proved. No accepted runtime
transcript is assumed. The 134-call native matrix per host now prices full
loops while retaining every previous kernel check. The loop checkpoint
passed 6,951 exact endpoints with standard axioms only.
See [the complete loop contracts](SEA_ETA_NEWTON_LOOPS.md).
Actual eta inputs **2c.3** and whole eta generation **2d** are closed
below. Complete SEA costs remain open.

**A6d.2e.2c.3 closes 122 actual-input composition endpoints** in ten
modules, all compiled at 2048 MiB with zero diagnostics. The actual weighted
eta sums and computed j basis discharge the integral norm and polynomial
recurrences. Both complete recovery orders accept over the integers and
admissible composite moduli, recover every allocated coefficient and have
zero retained residuals. Canonical integer representatives upgrade modular
equality to exact returned-array equality across hosts and orders. The priced cores
thread their actual caches, charge basis preparation once and bound every
accepted/rejected operation from original parameters, without using output
values in the budget. No successful runtime transcript is assumed.
The 140-case native matrix per host passes with byte-stable replay.
That composition checkpoint retained all 6,951 preceding names and passed **7,073
exact endpoints**, with standard axioms only, **2,923 local source/audit
modules**, **2,930 current main pins** and **71 current focused receipts**.
See [the actual-input proof map](SEA_ETA_NEWTON_COMPOSITION.md).
This closes parent **2c** (411 endpoints across its five layers).
Whole eta generation **2d** is now closed below; complete SEA costs
remain open.

**A6d.2e.2d closes 142 whole eta-generator endpoints** in thirteen
modules, all compiled at 2048 MiB with zero diagnostics. Manual primality,
ordered lazy signed validation and eager denominator checks derive all
mathematical classes from original arguments, with no second prime scan.
The cached actual core composes with final trim/copy/reversal; every
low-first coefficient, canonical modular image, leading monic row and
metadata field is correct. Success is equivalent to valid arguments and
unit denominators. Original parameters bound complete accepted and rejected
arithmetic/control/container work, including the final CSharp increment
after a discovered factor. Native interpretation has an explicit
representable-input domain; no measured output height or successful
runtime transcript is assumed.
The native replay checks 2,063 manual level prefixes and 458 public calls
per host, including 318 guard and 72 denominator rejections, with 68 exact
successful arrays; replay is byte-stable. That eta checkpoint retained all
7,073 preceding names and passed **7,215 exact endpoints**, standard axioms
only, with **2,949 local source/audit modules**, **2,956 current main pins**
and **72 current focused receipts**. See [the complete entry proof map](SEA_ETA_GENERATOR_WORK.md).
This closes parent **A6d.2e.2** (853 endpoints); the separate series-ring
foundation contributes 240 earlier endpoints. **Five mathematical gates
remain**, starting with **A6d.2e.3 Elkies arithmetic costs**. The complete
SEA cost and asymptotic gates remain open.







The
[mathematical subtask and delegation map](MATHEMATICAL_GAPS.md) separates
algebra, finite enumeration, lattices, polynomial and linear-algebra proofs
from protocol/security-model refinements. Mixed parent rows remain open
until both parts are discharged; the mathematics pass can advance through
its own ordered subtasks without waiting on delegated security work. All twelve original
scoped mathematical subtasks are now closed, including the final 122-endpoint
bounded-table/root gate and 55-endpoint limb arithmetic gate. The 26 mixed
open rows below retain their delegated execution/protocol obligations. A follow-on
**83-endpoint M13 gate** also closes the pure affine group-arithmetic component
of row 35; it adds no parent row and does not close its protocol obligations. Its further
**68 quantitative endpoints** prove sharp inverse growth and the complete
signed scalar arithmetic-core bit-work projection; see [the model](AFFINE_ARITHMETIC_WORK.md).
A further **32 endpoints** close signed public-input rejection and complete
API validation work; see [the input/work map](AFFINE_SIGNED_INPUTS.md).
The **32-endpoint M14 gate** also closes reduced integer projective arithmetic
and its complete manual power route within rows 20–21. It adds no parent
row; see [the projective map](PROJECTIVE_INTEGER_LADDER.md).
**M15a/b are closed with 46 endpoints:** computed zero-aware batch inversion,
exact operation counts, reduced integer/manual-Euclid passes and complete
affine/shifted-scaled decoding. **M15c is closed with another 24 endpoints:**
actual group law, both reduced mixed-update variants, canonical reached
state and complete decoded windows with exact chunk/cursor composition.
See [the group/window map](JACOBIAN_GROUP_ARITHMETIC.md) and
[the mathematics queue](MATHEMATICAL_GAPS.md).
**M16 also closes 39 arithmetic endpoints:** exact integer characters, both
cubic-coordinate equations, canonical manual lifts and complete first-lift
scans. See [the map](INTEGER_CURVE_COORDINATES.md). **A1 is closed with
another 47 endpoints:** complete integer filter equality, fixed-width call
domains and exact default scan returns/counts (five tests per prime, one
combined). See [the filter map](FILTERED_COORDINATE_SCANS.md). **A2 is also
closed with 91 endpoints:** complete root/point signs, exact manual signed
CRT, quotient fibers, computed deterministic completion and integer
validation over the full published scalar interval. See
[the A2 map](CANONICAL_RESIDUE_COMPLETION.md). **A3a.1 closes another 92
normalized word-arithmetic endpoints**, with exact raw/canonical behavior
and a closed noncanonical example. **A3a.2 closes 84 more endpoints:**
all 156 internal-multiplier instructions and every prefix word/flag bound;
see [the complete source map](P256_INTERNAL_MULTIPLIER.md). **A3a.3 closes
another 120 endpoints:** both complete 119/127-instruction square schedules,
manual word equality, raw/canonical guarantees and every prefix bound; see
[the square map](P256_SQUARE_ARITHMETIC.md). **A3a.4 closes another 128
endpoints:** all 162 public multiplication and 60 decoder instructions,
exact manual outputs and every prefix bound. All five word schedules and
624 instructions are closed in 424 word-arithmetic endpoints; see
[the public word map](P256_PUBLIC_WORD_ARITHMETIC.md). A3b.1 adds **124 endpoints** for all
107 literal point-primitive instructions, exact raw semantics and
every-prefix bounds; see [the primitive map](P256_POINT_PRIMITIVES.md).
A3b.2 adds **95 endpoints** closing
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
A5 closes 57 more pure-mathematics endpoints for both general Jacobian
prefix APIs: arbitrary starts, descending source bits, exact language
coordinate equality, signed-input rejection and outer-loop call counts.
All seven modules compile at 2 GiB; four arithmetic routes pass 10,488
prefixes, including 4,898 starts outside the base subgroup. See
[the complete API map](JACOBIAN_SCALAR_API.md). The correctness and finite-
work mathematics queue is closed for its stated domains; this leaves the
26 mixed parent rows and their delegated obligations unchanged.
A6 separately audits full coefficient bit complexity, which the Schoof
research map explicitly left outside its operation counts. Its first
52 endpoints close the signed schoolbook source loops, every prefix and
complete normalized arithmetic-core budget. A6b closes another 78 endpoints
for exact source Karatsuba arrays, every recursive signed prefix and complete
normalized cost, including universal quadratic and sharper equal-length
bounds. See [its proof map](SCHOOF_KARATSUBA_WORK.md). A6c.1 adds 73 endpoints
for the exact schoolbook reduction/division loops and their complete
per-call coefficient bit-work budgets, including the manual scalar inverse;
see [the quotient proof map](SCHOOF_QUOTIENT_WORK.md). A6c.2 closes another
70 endpoints for the generated Euclid execution, sharp coefficient growth,
complete gcd/inverse arithmetic budgets and exact unit/nonunit behavior
with both final guards; see [its proof map](SCHOOF_EUCLID_WORK.md).
A6c.3a adds 84 endpoints for canonical native Newton steps, generated
reciprocal cache/session invariants and complete engine work, plus actual
fast-reducer correctness. A6c.3b adds 42 endpoints closing complete
fast-wrapper, verification-helper and degree-96 dispatch costs, with
canonical native results and retained cache invariants; see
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

**A6d.2c.3a adds 53 endpoints:** retained recursive visits, derived failed
payloads/work, eager/lazy root transport, actual child geometry/weight/rank,
and a partial-tree cost theorem are closed. **A6d.2c.3b closes another 75
endpoints:** the actual recursive evaluator derives those local laws and
its own finite execution tree, complete work over computed visited budgets,
child domain/coverage preservation and exact trace/source-reference result.
**A6d.2c.3c.1–2 close another 58 mathematical endpoints:** a derived common
descendant envelope across reducer dispatch, both split kinds/signs and
global inherited-root width; once-only prechecks, raw construction and
initialization; exact first-entry trace correctness. See
[the uniform proof map](SCHOOF_UNIFORM_RETRY_WORK.md). The subsequent
[62-case native validation](SCHOOF_RETRY_VALIDATION.md) closes A6d.2c.3c.3
and the complete A6d.2c retry-cost gate. Whole counter/controller cost
closure is not inferred from this completed retry component.

Earlier preparation details are in [the local arithmetic map](SCHOOF_DIVISION_NODE_WORK.md) and
[the memo proof map](SCHOOF_MEMO_SCHEDULE_WORK.md). See
[the Frobenius map](SCHOOF_FROBENIUS_WORK.md) and
[the complete construction map](SCHOOF_CONSTRUCTION_WORK.md).
The complete SEA controller/fallback arithmetic exit is source-closed in
[the R7 milestone](SEA_CONTROLLER_WORK.md). Two source gates remain: actual
prime/degree/raw-size parameters and supported asymptotics/paper coverage.
A6d.2d.1 now closes 43 CRT/inverse/centering/root endpoints, with
703 native integer cases per host. Its subsequent composition is now closed:
A6d.2d.2 also closes 48 two-torsion/post-primality guard endpoints, including
zero differences, derived geometric domain and full native power/gcd traces.
A6d.2d.3a also closes supplied-list preparation/recovery/CRT in 41 endpoints;
A6d.2d.3b closes outer controls, root policies, guard once and final order in
94 further endpoints; external body fees stay explicit. See
[the complete counter map](SCHOOF_COUNTER_BOUNDARY_WORK.md). See
[the two-torsion map](SCHOOF_TWO_TORSION_WORK.md). See [the precise integer proof map](SCHOOF_CRT_INTEGER_WORK.md).
Their exact gates are in [the ordered cost-gap map](SCHOOF_COUNTER_COST_GAPS.md).
They do not reopen the proved curve-cardinality correctness theorem.
A3c.2b also closes the complete computed-domain scalar group theorem and
manual public byte normalization in 79 endpoints; see [its map](P256_SCALAR_GROUP.md).
See [the precise word proof map](P256_WORD_ARITHMETIC.md) and
[the mathematics queue](MATHEMATICAL_GAPS.md). Protocol/security and native
runtime work stay in their parent rows.

Challenge 32 is closed for the specified independent-uniform-OS-word virtual timing law, with a Lean total failure bound below 2^-128 and algorithmic Python/C# correspondence. The full-stream SHA-256 fixture replay remains regression evidence, not a Lean exit gate. Challenge 39 is also closed for the default fresh-key source under IID uniform OS bytes and the named published theta estimate; its strong-liar count is now proved. Challenge 47's fixed 256-bit run has a checked complete oracle transcript and zero fixture failure. Challenge 48's fixed 768-bit run now has a certified two-prime CRT/oracle bridge and zero modeled failure.

Challenge 56 is closed under the accepted explicit `H_RC4` population hypothesis,
including operational calibration rejection, wrong recovery and missing release.
The next open parent row is **11 - Challenge 57**.

The ordered audit treats Challenges 1–54 as complete under its stated
mathematical proof scope **except** the open refinements below. Challenges
55, 56 and 59 are closed; the other challenges from 57 through 66 still have open rounds. This is the concise map; the
table below gives the exact exit test for each round.

| Challenge or gate | Open rounds | Outstanding work |
|---|---:|---|
| 32 | 0 | Closed under the specified virtual timing law; seeded fixtures and HTTP have separate limits. |
| 39 | 0 | Default fresh-key total failure is below `2^-128` under the stated entropy and theta premises; no strong-liar premise remains. |
| 47–48 | 0 | Both fixed oracle transcripts and prime/CRT bridges are certified. |
| 55 | 0 | Closed: complete Wang/Naito host refinement and finite zero-input completion; zero wrong-or-no-answer probability. |
| 56 | 0 | Closed under explicit `H_RC4`: manual host release, committed complete experiment and rejection-inclusive conditional total failure below `2^-128`. |
| 57–58 | 2 | Subgroup and kangaroo/BSGS host refinements. |
| 59 Schoof/SEA | 0 | Closed: complete manual Schoof and fast SEA, both generation/backends, computed point selection, matching/CRT, finite exact completion and zero mathematical failure. |
| 60–63 | 9 | Curve attack, duplicate-key, lattice, and polynomial-factorization refinements. |
| 64–66 | 10 | GCM attacks, fault oracle and historical PARIS256 research route. |
| Repository and release | 5 | Four generated/full Lean audit rounds and one final cross-language/research release gate. |
| **Total** | **26** | **Challenges 55, 56 and 59 are closed; continue at Challenge 57.** |

The [ordered audit](ORDERED_AUDIT.md) records Challenges 1–54 as complete
under its *agreed mathematical proof scope*. That is narrower than a claim
about arbitrary English plaintexts, arbitrary compressors, noisy Internet
timing, uniqueness from insufficient observations, or compiler correctness.
Those impossible or out-of-scope universal claims are not reopened as false
theorems: Challenges 6, 19–20, 22, 24, 38, 50–51, and 53–54 use fixed
challenge inputs, explicit signal/coverage premises, or complete candidate
sets. The earlier audit itself identifies the actionable exceptions below.
The last full repository-wide axiom gate is **not** green: the last
successful inventory recorded 32,664 explicit public theorems/lemmas,
17,564 of them
statically listed and 15,100 requiring 115 generated batches. The static
lists contain 17,689 unique names in total. The remaining declarations
are present in Lean source, not
missing theorem files. See [proof coverage](PROOF_COVERAGE.md).

| Round | Gap and exact exit gate |
|---|---|
| 01 · 14 | **Closed 2026-10-21.** Prove the complete outer padding-candidate scan and early-exit invariant against the manual Python/C# prefix oracle, including availability of the fourth ciphertext block at the PKCS#7 full-block boundary. The two-marker source routes agree with the Lean scan and exact returned length/padding/block count. The official ciphertext, all 81 tested prefix lengths, and repeated-prefix/suffix probes pass in both hosts; the focused Lean axiom audit passes under `-M 2048`. |
| 02 · 31 | **Closed 2026-10-21.** For the implemented deterministic virtual clock with positive byte delay, Lean proves all 20 selected bytes, verifier soundness for any early accepted full-length tag, and the 5,121-query cap. Thus both wrong-answer and no-answer events are empty for every modeled HMAC key/message, which exceeds the `2^-128` target. Python/C# focused recovery and query-cap checks and the Set 4 Lean axiom audit pass. This does not assign a noise law to measured HTTP latency. |
| 03a · 32 | **Closed 2026-10-21.** Lean now proves that any returned tag from the two-attempt decision is exact, that a strict median score gap throughout either attempt yields a tag rather than exhaustion, and that the configured 65/195 paired-sample scans have a 2,662,402-query cap. The source's early verifier checks can only lower that count. Official and three seeded jitter fixtures pass Python/C# checks with the cap; the Set 4 Lean axiom audit passes under `-M 2048`. This theorem is conditional on the median score bounds. |
| 03b.1 · 32 | **Closed 2026-10-21: counter-stream and sampler model.** [`Timing32FixtureEntropy.lean`](../lean/Timing32FixtureEntropy.lean) defines the source-form SHA-256 counter input, proves the first two digest blocks for both seeds, the generic 32-byte block length, stream append/length and buffered-read composition, and the four-byte big-endian rejection sampler's first-accept and result-range laws. Python/C# reference and handwritten-SHA-256 routes agree on sampled counter blocks and the full query transcript. The focused `-M 2048` Lake build and axiom audit pass. These are structural proofs plus four concrete digest blocks, not a proof of the later digest values or the whole fixture run. |
| 03b.2a · 32 | **Closed 2026-10-22: algorithmic host refinement.** [`Timing32ShuffleInvariant.lean`](../lean/Timing32ShuffleInvariant.lean) proves the source-shaped Fisher–Yates swap preserves a permutation, converts its `0..255` order into all 256 byte candidates, and proves that 1,025 rejected paired rounds append exactly 1,025 scores for every candidate. [`Solution4_32.lean`](../lean/Solution4_32.lean) proves sorting-route median equality, first-incumbent tie retention, exact-tag soundness under final verification, conditional recovery, and the 10,496,001-query cap. The Python and C# reference/manual loops visibly implement these steps; their synthetic exact-prefix, early-acceptance, all-rejection, and three-pattern candidate/control tests pass, alongside the full seeded transcript. The focused `-M 2048` Lean axiom audit passes. This is algorithmic refinement, not an AST/compiler proof; the 515 certified attacker blocks remain regression evidence. |
| 03b.2b · 32 | **Superseded 2026-10-21.** Exhaustively kernel-checking all 158,094 seeded noise blocks is no longer a proof gate. The 37 existing block certificates and full Python/C# parity transcript remain regression evidence. The random-noise law and failure bound are in 03c. |
| 03b.3 · 32 | **Superseded 2026-10-21.** The fixed 315,180 Fisher-Yates draws and their exact counter offsets need cross-language transcript parity, not a literal Lean replay. Generic shuffle/sampler and exhaustion laws remain useful to the algorithmic refinement in 03b.2a. |
| 03b.4 · 32 | **Superseded 2026-10-21.** The fixed 632,372-query jitter and score transcript remains a cross-language regression, not a Lean certificate for every observation. The distributional proof obligation is 03c. |
| 03b.5 · 32 | **Superseded 2026-10-21.** The deterministic fixture result is covered by Python/C# parity and final tag verification. The algorithmic bridge is closed in 03b.2a; 03c still needs the probability bridge for the guaranteed route. |
| 03c.1 · 32 | **Closed 2026-10-22: finite noise, median and union mathematics.** The Python/C# statistical configuration uses independent uniform integer jitter on `[-4000,4000]`, Bernoulli `1/19` positive outliers, and `-3` microsecond paired drift under a uniform-entropy premise. Lean proves the exact one-pair lower/upper event counts, each 1,025-trial binomial majority tail below `2^-143`, transfer from an explicit Bernoulli product law, and deterministic median/tag separation when every tail count is at most 512. A generic probability theorem bounds all 5,120 score events plus sampler exhaustion below `2^-128`, with per-event laws and failure-event inclusion explicit premises. Focused `-M 2048` axiom audits pass. This row certifies the mathematical implications, not that the adaptive host sampling supplies their premises. |
| 03c.2a · 32 | **Closed 2026-10-22: fixed-schedule accepted-word product law.** The certified Python/C# route uses one fixed 192-bit draw per bounded choice and offers manual big-endian parsing; the efficient 32-bit retry sampler remains a reference route. Lean proves the byte-fold/three-limb representation, exact accepted residue counts, and per-call rejection at most `2^-179`. [`Timing32FullSchedule.lean`](../lean/Timing32FullSchedule.lean) maps every complete-run position/round/slot, paired measurement, noise draw and shuffle draw bijectively to flat indices and proves the `-3` paired drift and 26,219,502-call cap. [`Timing32WideProduct.lean`](../lean/Timing32WideProduct.lean) proves that any finite event in a fixed schedule of independent uniform 192-bit words, restricted to all words accepting, has at most its ideal uniform residue-table probability. Focused `-M 2048` builds and axiom audits pass. OS independent uniformity remains an explicit external premise. |
| 03c.2b · 32 | **Closed: source coupling and score law.** [`Timing32SourceCursors.lean`](../lean/Timing32SourceCursors.lean) proves source-shaped bounds and early/final cursors; [`Timing32SourceDistribution.lean`](../lean/Timing32SourceDistribution.lean) bounds all 26,219,502 potential sampler rejections below `2^-129` under independent uniform OS words. [`Timing32SourcePair.lean`](../lean/Timing32SourcePair.lean) connects each jitter/outlier quadruple and `-3` drift to the exact finite tail events. [`Timing32PairBridge.lean`](../lean/Timing32PairBridge.lean) gives a typed four-draw atom equivalent to the 23,109,776,361-element finite pair space and proves its exact lower and upper event probabilities. [`Timing32SourceAtomLaw.lean`](../lean/Timing32SourceAtomLaw.lean) maps the actual four accepted source coordinates bijectively to that atom and proves each fixed source comparison has those exact probabilities; its tail-predicate identities are proved in the pair bridge. [`Timing32SourceProduct.lean`](../lean/Timing32SourceProduct.lean) proves the ideal dependent product law and independent marginals, including all 1,025 rounds for **any fixed candidate slot sequence**. [`Timing32SourceRoundAtoms.lean`](../lean/Timing32SourceRoundAtoms.lean) transports that joint dependent product law to a uniform 1,025-atom table for every fixed slot sequence, and proves the round atoms independent. [`Timing32ShuffleUniform.lean`](../lean/Timing32ShuffleUniform.lean) and [`Timing32SourceOrder.lean`](../lean/Timing32SourceOrder.lean) prove every realized Fisher–Yates order preserves uniform candidate-event probabilities, without assuming uniform permutations. [`Timing32SourceStreams.lean`](../lean/Timing32SourceStreams.lean) proves the full uniform noise and shuffle marginals, their independence, and their joint product law. [`Timing32SourcePrefix.lean`](../lean/Timing32SourcePrefix.lean) includes any consumed-prefix sampler fault in the full-schedule event and transfers its `<2^-129` bound. Python/C# reference and manual routes trace early/final stops and actual shuffle/jitter/outlier rejection. [`Timing32AtomBernoulli.lean`](../lean/Timing32AtomBernoulli.lean) proves the exact one-pair Bernoulli parameters, and [`Timing32SourceBadRounds.lean`](../lean/Timing32SourceBadRounds.lean) proves the full 1,025-round binomial laws and `<2^-143` majority tails for every fixed candidate slot sequence. [`Timing32SourceStreamSplit.lean`](../lean/Timing32SourceStreamSplit.lean) proves pair noise uses only the noise stream and candidate visit slots use only the shuffle stream. [`Timing32SourceShuffleMix.lean`](../lean/Timing32SourceShuffleMix.lean) mixes each fixed-slot bound over the independent realized order; [`Timing32SourceCandidateUnion.lean`](../lean/Timing32SourceCandidateUnion.lean) bounds the union of both tails for all 5,120 candidate scores below `2^-129` under the ideal accepted table. [Timing32SourceWideBudget.lean](../lean/Timing32SourceWideBudget.lean) transfers the unioned score event through the actual 192-bit accepted-word dominance theorem and combines it with sampler rejection to prove the source-level total below 2^-128. [Timing32SourceMedian.lean](../lean/Timing32SourceMedian.lean) proves the indexed source samples and their majority counts are exactly the host median inputs. [Timing32SourceSignal.lean](../lean/Timing32SourceSignal.lean) proves the concrete bit-flipped control and virtual prefix signal. [Timing32SourceDecision.lean](../lean/Timing32SourceDecision.lean) proves the mathematical one-pass virtual execution has total failure probability below 2^-128 for independent uniform 192-bit OS words. [Timing32SourceHost.lean](../lean/Timing32SourceHost.lean) proves early exact returns and the total bound for any typed early-stop branch. Python/C# score-append and stop-branch correspondence remains row 03c.3; it is not included in the closed probability-law claim. The 32-bit, 256-attempt proof is for fixture/reference routes, not this failure budget. |
| 03c.3 - 32 | **Closed: Python/C# host-loop refinement.** [Timing32SourceScoreFold.lean](../lean/Timing32SourceScoreFold.lean) proves that the Fisher-Yates visit order, every per-byte score append, all 1,025 observed differences and their medians agree with the source model; candidate-minus-control elapsed time includes the concrete prefix signal and paired noise. [Timing32SourceHost.lean](../lean/Timing32SourceHost.lean) covers exact early returns and final verification, while [Timing32SourcePrefix.lean](../lean/Timing32SourcePrefix.lean) covers consumed-prefix sampler faults. The fold-host total failure theorem is below 2^-128 under independent uniform 192-bit OS words. Python timing tests and C# Set 4 checks pass; this is algorithmic correspondence, not literal AST/compiler verification or a bound for real HTTP latency. |
| 04 · 39 | **Closed 2026-10-22 for the default fresh 2048-bit e=3 source.** `Rsa39StrongMonier` proves the exact source passing count; `Rsa39StrongQuarter` proves the full-base quarter inequality for every odd composite. `Rsa39SourceGuarantee` discharges `hQuarter` and proves actual wrong-key OR no-key probability `<2^-128`, including both caps and sampler/recheck aborts, counting composites once. The only external mathematical/model premises are IID uniform OS bytes and the named published theta estimate. All 25 new endpoints pass focused `-M 2048` builds and standard-only axiom audits; Python RSA default/manual/reference checks and C# Set 5 pass. Arbitrary caller-selected bit sizes/exponents need separate density bounds. |
| 05 · 47 | **Closed 2026-10-22.** The Python/C# native and manual private-key prefix-oracle runs agree on all 81,474 queries, 381 search bands, 223 refinements, both 2a/2b and 2c search phases, a maximum of two intervals, and the final singleton. Lean proves exact source-shaped quotient enumeration, insertion sort/merge set preservation, first-success rejection-span soundness, 2c quotient-window sequence, state/query transitions, 223-round termination and the 2,000,000-query cap. Each rejected range needs only quotient-gap checks (157 total), with no 81,474-query private RSA kernel replay. Recursive Lucas certificates prove the fixture primes; generic handwritten CRT correctness and RSA round-trip connect the actual private-key prefix oracle to the trace. The fixed deterministic fixture therefore has no wrong-answer or exhausted-budget outcome. Four host routes, tamper tests and a focused `-M 2048` Lean axiom audit pass. This does not claim the 2,000,000 cap always succeeds for arbitrary keys or messages. |
| 06 · 48 | **Closed 2026-10-22 for the fixed certified fixture.** Python/C# check both factor certificates without sampling, execute the actual private-key oracle, and agree with the independent transcript verifier. Lean proves both primes, the complete RSA/CRT bridge, exact recovery, 124,074 calls under the two-million budget, and three-way interval behavior. The modeled wrong-or-no-answer probability is zero for this deterministic run. The original OpenSSL P remains a reference candidate with only a conditional probabilistic confidence theorem; no arbitrary-key query-cap guarantee is claimed. |
| 06a · 48 | **Closed 2026-10-22.** Four real-oracle host routes agree on 124,074 calls, 1,580 search bands, 737 refinements, maximum three intervals and blinding factor three. The independent verifier checks 851 rejected quotient gaps, first-success and 2c window order, exact interval unions, singleton termination, and unblinding. `PaddingOracleTrace48` checks the source-shaped transcript under `-M 2048`. |
| 06b · 48 | **Closed 2026-10-22 for the active fixture.** `PrattPadding48Q` certifies the original Q; `PrattPadding48P` certifies a replacement 384-bit P with a completely factored predecessor. Python/C# verify the same Lucas factor tree through native/manual modular exponentiation, and `PaddingOracleRsa48.fixture_attack_completes_certified` removes both prime premises. The former OpenSSL P and its incomplete predecessor factorization remain as an explicit probabilistic reference, not the certified attack route. |
| 06b.1 · 48 | **Closed 2026-10-22.** Factor the original Q predecessor, generate recursive Lucas witnesses, and kernel-check `concreteQ.Prime` under `-M 2048`. The focused axiom audit has only standard Lean axioms. |
| 06b.2 · 48 | **Closed as a reference analysis.** For the historical OpenSSL P, Python/C# retain 80-witness Miller–Rabin and Lean proves `≤2^-160` composite false acceptance under a uniform table law, plus a conditional sampler-abort union below `2^-128`. This does not bound no-answer for that historical key. The active fixed run uses the deterministic Lucas route, so this probabilistic limitation does not enter its guarantee. |
| 06b.3 · 48 | **Closed 2026-10-22.** A new 384-bit P with `P-1 = 2^51·20230361·134448277·918075907241·4571241419·1436645192047909774592241757085263435024473119044671611813932423` reuses the Q certificate subtree. Lean checks the base-three Lucas witness and both fixture-prime theorems. The deterministic padding seed yields a genuine three-interval, 124,074-query CRT oracle run with zero modeled failure. |

| 07 · 55 | **Closed 2026-10-23 under the agreed algorithmic scope.** `MD4HostC5Replay55`, `MD4HostD5Replay55` and `MD4HostB5Replay55` derive every early post-edit replay and target check. `MD4HostEarlyProgram55` and `MD4HostProgram55.program_eq_source` compose the actual ordered host branches with the proved late A6/D6/C6 sequence for every initial block. `MD4HostSelector55` proves reset and exact first-match/exhaustion behavior; `every_program_trial_has_actual_cache` derives the full cached second-round state from the computed source shields. Manual bytes and the independent path/full-digest verifier compose in `MD4HostComplete55`. All 53 endpoints pass foundational-only audits at `-M2048`; 52 complete new host-model attempts match Python/C#, and 33 focused Python tests pass. See [the source/proof map](MD4_HOST_REFINEMENT.md). |
| 08 · 55 | **Closed 2026-10-23.** `MD4HostComplete55.complete_counted_collision` instantiates the actual host attempt and independent byte verifier in the counted outer loop. For every finite random-block prefix it returns a distinct padded-MD4 collision within `random_attempts+1`, using the same modifier on literal zero input for completion. Wrong and no-answer events are empty, with an explicit probability bound at most `2^-128` for any prefix law. No per-attempt Wang/Naito success or IID premise is needed. C# now uses a 64-bit loop counter/result and widened completion ordinal; Lean proves the count fits even at its maximum signed 32-bit budget. The ordered audit, research scope and [paper errata](MD4_ERRATA.md) are reconciled; the papers' distribution claims remain explicitly conditional. |
| 09 · 56 | **Closed 2026-10-24 under the agreed mathematical/algorithmic scope.** `RC4HostMargin56`, `RC4FixedTableGuard56` and `RC4HostResult56` connect manual scoring, first maximum, actual-rival runner-up, fixed-table guard, calibration decision and all thirty released bytes to the total theorem. All 21 new endpoints pass direct standard-only axiom checks at 2 GiB. The complete source-only baseline passes 222 modules, 4,009 freshness jobs and 102 exact endpoints; every current Lean proof/definition body matches that baseline after import-only normalization. The scheduling revision has separate release validation. Current hosts agree on 44 score cases, all 512 table entries and four completed-checkpoint replays with zero new queries; 55 focused tests pass. Complete operational and independent empirical caches are committed. See [the proof map](RC4_HOST_REFINEMENT.md). |
| 10 · 56 | **Closed 2026-10-24 under explicit `RC4ScoreMomentTotal.H_RC4`.** The whole-cookie source theorem counts operational calibration rejection at `2^-130` and wrong output or missing margin at `2^-129`, totaling `3*2^-130 < 2^-128`. Calibration uses at least 53,687,091,200 fresh uniform sixteen-byte keys; the official attack uses sixteen alignments of 1,016,985,400 keys, totaling 69,958,857,600 physical queries. Within-query z16/z32 independence is unnecessary. Key independence and calibration/attack separation are explicit model premises. `H_RC4` remains an unproved hypothesis, not an axiom or a conclusion of cached sampling. The independent evidence experiment has its own false-certification statement; its rejection is not silently included in this operational guarantee. No exhaustive keyspace run is required. |
| 11 · 57 | **In progress 2026-10-24.** The complete manual Python/C# crypto/encoding/comparison routes, finite seed range and final public check pass official and boundary recoveries. Thirty-two new source endpoints pass fresh standard-only audits at 2 GiB: byte comparison, injective encoding, incremental first-match scans/cost, computed trial-factor prefix/stopping rule, exact seed selection and generic manual Euclid/inverse. The mathematics-first audit additionally certifies the actual manual generalized CRT fold and complete solution-set semantics. **Remaining:** compose the residue-scan result, CRT fold and final protocol return; prove its wrong-or-no-answer event is covered by the wrong-vs-true tag union under an explicit complete-derived-tag model, including KDF collisions in the assumption boundary. These are two subgates of this row, not additional queue rows. See [the source/proof map](SUBGROUP_HOST_REFINEMENT.md). |
| 12 · 58 | Refine the host's capped kangaroo, deterministic BSGS completion, first-match table, CRT and final group check to the Lean model. Verify the stated walk/table limits and the ideal-tag union budget; a timeout or memory allocation must count as exhaustion. |
| 13 · 59 | **Closed 2026-10-23 under the agreed mathematical/algorithmic scope.** [`SchoofMemoizedRecurrence`](../lean/SchoofMemoizedRecurrence.lean) proves depth-first cache lookup, recursive child visits, insertion and cache validity for every decreasing recurrence. [`SchoofDivisionMemo`](../lean/SchoofDivisionMemo.lean) instantiates the actual tagged odd/even recurrence, including both repeated child reads in the even branch, parity guards and exact cubic division. It proves fuel stability, success for every valid index, erasure to the uncached evaluator and canonical coefficient equality with classical `preΨ`. [`SchoofMemoizedResidue59`](../lean/SchoofMemoizedResidue59.lean) transports this exact output through monic normalization to the division-free initialized source, then through the unchanged split/retry scan. Existing stateful reciprocal/unit-cache, quotient reduction, torsion-ring and exceptional-point theorems supply the arithmetic part. The memo core passes `-M 2048`; the combined source/geometry bridge uses `-M 3072`. This is algorithmic correspondence, not AST/compiler verification. |
| 14 · 59 | **Closed 2026-10-23 mathematically for every selected auxiliary prime.** `SchoofMemoizedResidue59.residue_memo_correct` derives each residue from the memoized source scan and actual curve Frobenius, without a proposed residue, order or successful-scan premise. [`SchoofCountReport59`](../lean/SchoofCountReport59.lean) executes that proved source's entire selected-prime prefix, retains each scan's attempt/test counts, proves primality, field-characteristic exclusion and actual residue for every receipt, and sums the per-prime finite budgets. Its automatic report theorem composes the receipts with CRT/Hasse to return the actual cardinality. The general theorem covers all selected primes; no new per-prime numerical certificate family is needed. Focused standard-only axiom audits and host checks include 20 small Schoof executions, 36 fast SEA executions, and independent Python/C# odd-prime Schoof checks over the 31-bit field. |
| 15 · 59 | **Closed 2026-10-23.** `SchoofCountReport59.count_report_correct` proves automatic finite-prefix completion, actual cardinality and aggregate scan bounds. `SchoofPublishedBudget59` makes the published-field bounds concrete: 16 odd residues, 33,456 component attempts and 15,941,068 zero-test calls. There is no mathematical wrong-answer or search-exhaustion outcome. The fresh [published host receipt](benchmarks/schoof-published-host-routes.json) records all sixteen complete executions: four independently certified 128-bit curves, default and exact odd-prime routes, Python and C#. Expected orders, traces, moduli and every residue agree. Current source and tested assembly SHA-256 pins match. Measured process wall times are 1,847.566-6,820.450 seconds and peak working sets 40.56-91.91 MiB. These are measured executions of the counters, distinct from the independent order certificates. |
| 16 · 59 SEA | **Closed 2026-10-23 for the mathematical finite-field geometry.** Actual kernel Frobenius, subgroup descent, smooth quotient and separable isogeny are derived. The complete eta/torsion-line bijection and Atkin trace handoff apply on the whole-fiber unit domain now enforced by both hosts. `SEARegularCyclicKernel59.accepted_kernel_is_cyclic` additionally derives the actual finite-field Elkies kernel without a nonzero j-partial, target-form or dual-partial assumption. Its division and scalar-closure identities come from the actual complex quotient and localized norm, and its signed discriminant is transferred. `SEARegularOriginalKernel59.accepted_original_kernel` identifies the direct original-curve kernel, including nonsquare scales. Zero divisors reject to fallback rather than supplying an unproved geometric premise. Full selected-root/return and controller composition remain explicitly in 17 and 19. See [the regular-target derivation](SEA_REGULAR_TARGET.md). |
| 17 · 59 SEA | **Closed 2026-10-23 for the complete selected-root Elkies return.** The generic and regular proposals derive the actual original-curve cyclic kernel and signed retry within `4d-1` attempts. `SEASelectedEtaRoots59.returned_root` derives every selected linear/quadratic root from the actual generated rows, including nonsquare/exhaustion/unsupported-degree exits. `SEAFieldCheckedReturn59` proves field execution succeeds exactly on the original inverse guards. `SEARegularRootLoop59` constructs the initial source context before executing the actual retry; it never selects an answer from a correctness theorem. Its first-return loop returns only the true residue, and returns `None` iff every selected candidate fails its checked denominator program. At most two candidates and `8d-2` component attempts are possible. The [17-endpoint selected-return audit](benchmarks/sea-selected-root-return-audit.json) passes, in addition to the earlier kernel/retry audits. Every `None` is an explicit handoff to round 19's exact fallback. |
| 18 · 59 SEA | **Closed 2026-10-23 for the guarded fast Atkin route under the agreed algorithmic scope.** Both hosts now execute the generic proposal in the whole eta quotient and require every divisor to be a unit. Manual extended Euclid and its checked product certificate implement the test. `SEAQuotientNormDomain59` proves that success supplies the formerly missing denominator-norm domain at every extension-field root. `SEAUnitGuardedAtkin59.guarded_degree_retains_actual_trace` consumes the actual generated rows, this explicit check and the cached degree scan as a single guarded return; the original curve trace and both signs are retained. Unsupported fibers return no restriction and take exact fallback; accepted observations are not checked by Schoof. The [13-endpoint proof receipt](benchmarks/sea-quotient-domain-source-audit.json) and [1,350-program/96-domain host receipt](benchmarks/sea-quotient-domain-host-routes.json) pass, as do 36 complete fast Python/C# executions. See [the domain derivation](SEA_UNIT_DOMAIN.md). |
| 19 · 59 SEA | **Closed 2026-10-23 under the agreed mathematical/algorithmic scope.** `SEAFastObservation59` derives actual per-prime observations from generated-root Elkies, whole-fiber-unit-guarded cached Atkin and exact source Schoof fallback. `SEAControllerCompleteMatching59` derives every composite inverse, prime partition and true signed collision. `SEAControllerResolve59` proves full-scan uniqueness and further-point filtering; partial budget returns cannot certify a trace. `SEAControllerRefinement59` proves the actual ambiguity schedule reaches its complete singleton state. `SEAFastNativeCount59.count_correct` selects the prime prefix and bounded manual point list internally and returns actual cardinality for either backend, either generation route, every nonnegative matching budget, including zero. Both wrong-order and mathematical no-order events are empty; the explicit engineering bound is at most `2^-128`. The [27-endpoint arithmetic audit](benchmarks/sea-controller-core-audit.json) and [complete controller audit](benchmarks/sea-fast-controller-audit.json) have standard-only dependencies. All 16 published fast counts, 36 small/31-bit counts, and 122 focused Python tests pass. See [the complete source/proof map](SEA_CONTROLLER.md). This does not claim AST/compiler correctness, a machine resource cap, or a green repository-wide generated audit. |
| 20 · 60 | **Mathematical M14 closed:** 32 exact endpoints prove the accumulator-style manual power, actual reduced integer projective updates, full fixed-width state loop, exact signed scalar guard and composition with the existing base/twist group geometry for every bounded scalar and signed coordinate. Python/C# manual and reference arithmetic routes pass independent affine checks. See [the proof map](PROJECTIVE_INTEGER_LADDER.md). **M15a/b also closed (46 endpoints):** exact zero-aware batch inverses, operation counts, manual integer passes and affine/shifted-scaled decoding. See [the batch map](JACOBIAN_BATCH_ARITHMETIC.md). **M15c also closed (24 endpoints):** actual group law, both reduced host variants, canonical reached state and complete decoded group windows with raw chunk/cursor composition. See [the group/window map](JACOBIAN_GROUP_ARITHMETIC.md). **M16 also closed (39 endpoints):** exact integer character/curve tests, canonical root lifts and bounded first-lift scans. See [the coordinate map](INTEGER_CURVE_COORDINATES.md). **A1 also closed (47 endpoints):** the complete integer filter and projected return equal the existing field predicate; all seven default prime scans take exactly five tests and the combined scan one, with exact certified numeric outputs. See [the filter map](FILTERED_COORDINATE_SCANS.md). Remaining: native preflight/factor-prefix and returned-candidate adapters, protocol composition and execution/resource evidence. This closes no parent row by itself. |
| 21 · 60 | **Mathematical A2 closed (91 endpoints):** complete manual canonical root/point signs, signed-CRT representatives, exact inclusive quotient fibers and computed verified proposal/deterministic fallback composition. Every positive scalar below the published base order has complete mathematical minimum-residue coverage and returns its canonical public sign class; actual integer and short-coordinate validation agree, including the zero-encoding branch. At most four pair attempts for a covered two-residue list, or 256 for all seven-factor representatives, with maximum bounded-search width 886434. See [the exact map](CANONICAL_RESIDUE_COMPLETION.md). Remaining: actual oracle-to-unsigned/narrowed-residue interpretation, native caller adapters and final protocol selection/accounting. No tag distribution law or native full-execution theorem is inferred from this arithmetic closure. |
| 22 · 60 | Account for the capped kangaroo/BSGS table, MAC comparisons and memory/query resources; compose the conditional ideal-HMAC collision budget with the no-exhaustion mathematical route. |
| 23 · 61 | **Mathematical subgates completed in source 2026-10-24:** finite affine selection, exact published modular/curve-point orders, complete projected-search/manual-CRT reconstruction and exact square-free helper widths/guards. See [M05's program map](FINITE_GROUP_SELECTION.md) for its audit status. Remaining: compose the actual host candidate scans and protocol adapters with these mathematical programs. |
| 24 · 61 | Prove the complete host selection and public verification postconditions for both attacks, with finite scan bounds and Python/C# parity on independent domains as well as the official data. |
| 25 · 62 | **Pure mathematical gate closed 2026-10-24.** Initialization, update invariants, total reduced output, representations, manual arithmetic, fresh checking, degree-eleven elementary bit work and quantitative basis quality are proved. The full 9,966-round source execution now passes bounded kernel certificates, with all 106,380 choices, exact 15,417-operation receipt, returned matrix and row-one target. The expanded mathematics gate passes 5,896 exact endpoints over 2281 local modules with the default 2 GiB cap and documented 4 GiB Hasse exceptions. This is a mathematics-only closure; the mixed challenge handoff is not inferred from it. See [the proof map](LLL_BOUNDED_CERTIFICATE.md). |
| 26 · 62 | **Mathematical domains are precise and proved.** The official matrix has an unconditional exact source/row-one certificate. General first-row readout succeeds under a proved finite orthogonal separation certificate, with both signs and canonical modular output. Prefix isolation/saturation and integer axis shifts are proved. The fixed target does not satisfy the first-vector gap and does not use that premise. Remaining mixed work: compose actual host row selection, public validation and reject paths; any fresh-data recovery/failure claim must supply a justified exposure/sampling model. See [the precise domain](LLL_BOUNDED_CERTIFICATE.md). |
| 27 · 63 | **Polynomial mathematics M07 closed 2026-10-24:** 382 audited endpoints prove the complete manual optimized square-free/DDF/EDF route, public normalization and zero/constant branches, exact irreducible multiplicities and cross-language final order, manual prime-degree/Rabin testing and the sound accepting postcondition checker. Every nonzero raw polynomial receives an exact certified result, with no randomized-splitter premise. Source GHASH byte/field packing and native host/runtime composition remain delegated; this does not automatically close the mixed parent row. See [the complete mathematical proof map](POLYNOMIAL_FACTORIZATION_LOOPS.md). |
| 28 · 63 | Compose certified factors, authentic third-packet selection, key uniqueness for the chosen pair, final fresh forgery and a finite query/work budget in both hosts. The mathematical chosen-pair and forgery theorems already exist. |
| 29 · 64 | **Pure mathematical M08 gate closed 2026-10-25:** 34 audited endpoints prove independence and exact integer-signature injectivity for the actual first 17 returned vectors. The same selected list in the running XOR accumulator reaches a nonzero combination in any 16-bit linear kernel within 131,071 positive Gray indices. Its complete kernel-basis certificate supplies the length guard. See [the proof map](PACKED_BINARY_WINDOWS.md). Native host/protocol composition remains delegated; the mixed parent row is not automatically closed. |
| 30 · 64 | **Mathematical M09 closed 2026-10-25:** 371 exact endpoints cover complete packed elimination, original rank/provenance, actual complete kernel extraction and generated certificate checks. The highest-pivot helper is total and returns independent descending rows with the original span/rank and bounded XOR work. The paired selector retains independent original signatures in input order and reaches its requested count when rank suffices. Empty inputs and zero widths are included. Native host/protocol composition remains delegated. See [the exact proof map](BINARY_ELIMINATION_LOOPS.md). |
| 31 · 64 | Refine actual oracle acceptance, rank updates, loop exit and query counter to the one-round theorem and [`GCM64QueryTrace.lean`](../lean/GCM64QueryTrace.lean); derive the **host-level** 16,646,018-call cap, counting errors/exhaustion. |
| 32 · 64 | Close the final rank-127 or full-rank `H=0` decision, bounded distinguishing probe, key-to-forgery bytes and independent full-size authentication check. Run complete Python/C# challenge parity. |
| 33 · 65 | **Mathematical M10 closed 2026-10-25:** 115 exact audited endpoints prove the complete computed affine solver, original rank, rejection iff no solution, actual bounded particular/kernel extraction and every bounded integer solution. The full 17-by-128 system accepts every target and returns its unique computed 2,176-bit integer and exact decoded edit words, linked to both manual byte-block routes and actual old/new byte-length equations. Empty/zero-width and deficient/full-rank cases and polynomial loop work are covered. Native host/runtime adapter composition remains delegated. See [the exact proof map](AFFINE_SOLVER_LOOPS.md). |
| 34 · 65 | Certify the official rejected affine fixture, same-victim Challenge 64 fallback, forged-packet acceptance and the each dependency-family query bound, including fallback exhaustion. |
| 35 · 66 | **Mathematical M11 closed 2026-10-25:** 122 exact audited endpoints prove the actual paired/split point walks, arbitrary collisions, first-insert duplicates, computed capacity/manual width, insertion room, complete bounded interval search and rejection, counted probes, injective keys, monotone coordinate scan, complete manual canonical roots and point-lift specification. The published base covers every 32-bit interval without a supplied table/capacity certificate. **Follow-on mathematical M13 closed (83 endpoints):** explicit affine formulas, manual Euclid denominators, both scalar signs, canonical coordinate arithmetic, accepted-input guards and exact instrumented loop counts. Python/C# now consistently validate before negative scaling. An additional **68 quantitative endpoints** prove sharp Euclid coefficient/temporary bounds, actual source execution, cubic inverse work, unreduced affine operand widths and the complete signed scalar arithmetic-core polynomial budget. Both vertical-test operations and the final doubling are charged. See [the exact cost model](AFFINE_ARITHMETIC_WORK.md). **A further 32 endpoints** prove the signed public-input guard, rejection before zero or negative scaling, the second negative-branch guard and complete API validation work. Arbitrarily large rejected coordinates retain their own width. See [the input/work map](AFFINE_SIGNED_INPUTS.md). Native compiler/runtime/ABI, SHA-256 fault predicate and oracle composition remain delegated. See also [the affine group map](AFFINE_GROUP_ARITHMETIC.md). See [the exact proof map](BOUNDED_GROUP_TABLES.md). |
| 36 · 66 | For the published full-width scalar case, either prove a deterministic bounded-log completion with feasible resources or establish the *actual* adaptive SHA-coordinate hazard and its ≤`2^-128` scan-exhaustion budget. The existing `1/512` hazard theorem is conditional and the sequential host search does not establish it. |
| 37 · 66 PARIS256 | **Mathematical M12 closed 2026-10-25:** 55 exact audited endpoints connect actual signed Python masks and C# wrapping/borrow/carry arithmetic, source split/join layout, ordered loops, computed prime words and both complete four-word outputs to the existing noncanonical subtraction interval. All canonical branches, equality, the exact threshold, field residue, bounded output and eight word visits are proved. Historical binary provenance, affected point-formula/native execution refinement and paper errata remain delegated. Do not modify the external CryptoQUBO source. See [the arithmetic proof map](LIMB_ARITHMETIC_LOOPS.md). |
| 38 · 66 PARIS256 | Implement and prove the paper's adaptive five-bit recovery, observation classification, finite resource/failure budget and end-to-end key result for the historical defect, distinct from the official synthetic oracle. |
| 39.1 · repository | Complete generated axiom batches 42–63, recording actual Lean exits; reconcile the previous 0–41 receipts and rerun any batch without a trustworthy result. The resumed gate passed batch 42 and is rebuilding Schoof dependencies for batch 43. |
| 39.2 · repository | Complete generated axiom batches 64–85 under the 2,048 MiB default, documenting each justified 4,096 MiB exception. Resolve any missing target or nonfoundational axiom before advancing. |
| 39.3 · repository | Complete generated axiom batches 86–114 with the same memory and axiom rules. Generated files are not proof receipts until Lean actually exits successfully. |
| 39.4 · repository | Run `python scripts/check_proofs.py` without a resumed start index and obtain a green complete Lake/static/generated gate. Recheck the full `sorry`/`admit`/custom-`axiom` scan and update the inventory from that command's output. Validate the current RC4 import/scheduling configuration; its source-only clean baseline and all unchanged mathematical bodies are certified, but the revised parallel configuration has not yet passed a fresh build. |
| 40 · release | Run all Python tests, all C# challenge checks, the complete Lean build/audit and cross-language official/parity fixtures. Reconcile [research papers](RESEARCH_PAPERS.md), [reliability](RELIABILITY.md), [Cryptopals errata](CRYPTOPALS_ERRATA.md), Wang/Naito errata and each set guide; add and run an actual GitHub gate before claiming remote validation. |

Challenge 59 is closed in all seven parent rows (13-19). The completed
subgates do not add rows to the totals above:

Reproduce its focused build/axiom gate with
`python scripts/check_schoof_source_proofs.py --refresh`. This refreshes
stale Lake targets serially, then checks all 1,632 exact endpoints from
233 audit files and the additional split-termination namespace. The
[combined receipt](benchmarks/schoof-source-audit.json) records the actual
completed gate; the command also prints build and audit progress.

The [clean Linux rebuild](benchmarks/curve-order59-clean-build.json) passed
on 2026-10-23 UTC: all 1,614 local dependency modules compiled from source,
all 6,241 Lake jobs were current, and the combined audit checked all 1,632
exact endpoints with only `Classical.choice`, `Quot.sound` and `propext`.
All 1,624 pinned source/configuration/support files match the checkout.
The remote worker used 32 compiler slots and a documented 6 GiB allocation
ceiling; [measured Linux exceptions](benchmarks/curve-order59-build-environment.json)
explain why the local 2 GiB preference was relaxed there. This revalidates
the seven already-closed rows; the queue totals remain unchanged.

| Subgate | Completed result and evidence |
|---|---|
| 15a: complete Schoof/resource receipt | Sixteen complete published Python/C# counts, source/assembly pins, independent order certificates and finite source budgets: [receipt](benchmarks/schoof-published-host-routes.json). |
| 16a: actual kernel geometry | Cyclic subgroups, Frobenius descent, smooth quotient, exact degree/kernel and separability are derived. |
| 16b: finite-characteristic eta norm | Integer/field generators, localized norm specialization and actual-kernel/fiber correspondence are proved; whole-fiber inverse guards supply the accepted domain. |
| 17a: signed generic retry | Literal rational programs, direct original-curve kernels, both signs and the bounded retry are connected to actual Frobenius. |
| 17b: exceptional regular target and complete return | The regular signed target covers zero j-partials without a dual-partial or target-form inverse. Actual generated root selection and denominator rejection compose with the computed retry: [derivation](SEA_REGULAR_TARGET.md), [selected-return audit](benchmarks/sea-selected-root-return-audit.json). |
| 18: guarded cached Atkin | Both hosts require unit inverses in the whole eta quotient; generated rows and the cached degree scan retain the actual trace and both signs: [derivation](SEA_UNIT_DOMAIN.md). |
| 19: full fast counting controller | Computed points and observations, derived CRT inverses, balanced complete matching, ambiguity refinement, automatic termination/cardinality and zero wrong-or-no-order probability: [proof map and scope](SEA_CONTROLLER.md). All 16 published fast counts match independent certificates and Schoof. |

The previous in-progress derivation log is superseded by these completed
endpoints; the research record and formulas remain in
[RESEARCH_PAPERS.md](RESEARCH_PAPERS.md), [SEA_REGULAR_TARGET.md](SEA_REGULAR_TARGET.md)
and [SEA_UNIT_DOMAIN.md](SEA_UNIT_DOMAIN.md). The full repository-generated
axiom gate remains open in rows 39.1-39.4; Challenge 59 closure does not
close those unrelated audit batches.

The source-only Linux rebuild also exposed a repository-wide launch issue:
the full Lake configuration's 9,629 library registrations make its repeated
`LEAN_SRC_PATH` exceed Linux's per-variable environment limit. The focused
Challenge 59 build uses a separate, hash-pinned configuration retaining
all relevant dependencies and their original options and allocation caps.
The remote worker records its allocation-ceiling override separately;
the original local configuration is unchanged.
Resolving the full configuration for the complete Linux/CI gate remains
in rows 39.4 and 40; the focused build does not discharge that release task.

Challenge 39 is being closed in the following smaller rounds before advancing
to row 05. These subdivide row 04; they do not add challenges to the total.

| Round | Exact Challenge 39 exit gate |
|---|---|
| 04a | **Closed 2026-10-22.** Prove adaptive source-shaped prime and pair prefix contractions, exact finite tails and composition into `<2^-128` under named conditional escape laws. The focused `-M 2048` Lean axiom audit passes. |
| 04b | **Closed 2026-10-22.** [`Rsa39AdaptiveSampler.lean`](../lean/Rsa39AdaptiveSampler.lean) proves that a finite adaptive bound with `≤2^-256` conditional exhaustion on each bound fiber retains that bound after mixing, independent of the number of possible bounds. Its source-shaped 256-draw prefix theorem derives the same tail from a conditional half-rejection law at every fresh draw and equates complete rejection to `firstGood = none`. [`Rsa39GeneralSampler.lean`](../lean/Rsa39GeneralSampler.lean) proves the exact raw rejection count and `≤2^-256` uniform-table tail for every upper-half limit, including the source's non-power-of-two Miller–Rabin witness bounds. [`Rsa39FreshOffset.lean`](../lean/Rsa39FreshOffset.lean) proves independence of past and future bytes, the uniform future-block law, and finite stopping-offset mixing directly from an IID uniform OS-byte hypothesis; the call schedule supplies a `<2^48` maximum byte budget. The source-shaped cursor loop, exact rejection-table event and fixed/adaptive `≤2^-256` OS-byte law are now proved in `Rsa39SourceCursor`, `Rsa39CursorTable`, `Rsa39CursorFraction` and `Rsa39CursorOsLaw`. The source-shaped candidate, prime and key controllers now tag every potential candidate, witness and `FromPrimes` recheck call with prefix-determined offsets and proven finite sampler parameters. The visited-call budget, no-repeat property, source abort attribution and optional stopped-offset IID-byte law are proved. `Rsa39SlotSelector` now instantiates the finite per-slot selector from the Python/C# source-shaped trace, proves every selector fiber is prefix-determined, and derives `≤2^-256` for each visited slot and `≤2^-222` for their union. Python RSA-focused tests and C# Set 5 checks pass; focused Lean axiom audits pass with `-M 2048`. |
| 04c | **Closed 2026-10-22 under the named Rabin/Monier quarter premise.** `Rsa39MillerRabinSource` equates the source square loop with the strong probable-prime predicate; `Rsa39WitnessTable` transfers the quarter premise to the source interval. Genuine primes pass every successful in-range witness/recheck. The completed 04c.1–04c.4 bridge connects accepted factors, including abandoned pair rounds, to 80 actual selected passing calls, proves prefix causality, and mixes over adaptively selected moduli. The finite candidate union is `≤2^-134`. `Rsa39ReportedKeySound` proves prime reported factors imply the width, distinctness, e=3 and all-message RSA postconditions. `Rsa39RecheckAbort` attributes actual interpreter recheck aborts to an accepted composite or sampler exhaustion. `Rsa39SourceClassificationFault` combines wrong reports, all recheck aborts and all sampler faults at `≤2^-134 + 2^-222 < 2^-133`, counting the shared composite event once. Focused `-M 2048` builds and axiom audits pass. Prime/pair exhaustion and discharge of remaining mathematical premises remain in 04d–04f. |
| 04d | **Closed 2026-10-22 under IID uniform OS bytes and the named theta-backed prime-population bound.** The exact bounded candidate-output law, complete selected-prefix causality and `≤2^-192` per-search missed-prime tail are proved. `Rsa39PrimeSearchProgress` records each actual drawn word and proves deterministic screening and in-range witnesses cannot reject an eligible prime. `Rsa39KeySearchProgress` preserves that certificate through the full adaptive byte interpreter, both searches, abandoned pair rounds and rechecks. `Rsa39PrimeCapCoverage` proves actual prime-search cap exhaustion at any observation step is covered by the union of all 512 full missed-prime prefixes, yielding `≤2^-183`. Sampler aborts remain distinct terminal events in the existing fault budget. Focused host checks, `-M 2048` Lean builds and axiom audits pass. |
| 04e | **Closed 2026-10-22.** `Rsa39PairHistoryCausal` discharges conditioning on the complete rejected-pair history for both searches. `Rsa39CertifiedBadPairs` derives the finite bad-pair population from the exact source filters and named theta estimate. `Rsa39CertifiedPairTail` proves the actual 256-round first-hit history has probability `≤2^-160`. `Rsa39CompositeRun` also covers a composite second factor discarded after its eightieth passing witness. `Rsa39PairSearchProgress` carries the rejected-pair history through the actual interpreter; `Rsa39PairCapCoverage` proves any reached pair cap implies that history or the shared composite event. Under IID OS bytes and theta, clean cap exhaustion is `≤2^-160`; with the named Rabin/Monier quarter premise, the whole cap event is `≤2^-160 + 2^-134`. Focused `-M 2048` builds and axiom audits pass. Total stopped-source classification/composition remains in 04f. |
| 04f | **Closed 2026-10-22.** The stopped-source classification and shared failure budget are instantiated in `Rsa39SourceGuarantee` with the fully proved strong-liar count. Only IID uniform OS bytes and the named theta estimate remain; there is no `hQuarter`, source-prefix, cap-inclusion or calibration-success premise. This closes parent row 04. |

For the retained OpenSSL reference P, the exact partial predecessor factorizations are
`historicalP - 1 = 2^2 · 1933 · 1277011 · 2325803 · C100` and
`concreteQ - 1 = 2 · 250301 · 40460723 · 918075907241 · C91`, where
`C100 = 1504926384135507855276816290281442109449934561154624420367953464373534531452283940747061865076613761`
and
`C91 = 1688495744230470638452467140836255485667793749781256727061476241218887020340856640870683273`.
The products are exact. `C91` has since split as
`1175304628851019785132163951 ×
1436645192047909774592241757085263435024473119044671611813932423`;
both descendants and their recursive predecessors are certified in Lean.
`C100` resisted trial division through one million and a bounded ECM search
with 200 curves at B1=50,000/B2=2,000,000. This historical factor is not used
by the active certified Challenge 48 run. Certifying it would strengthen only
the optional reference fixture, not the challenge's fixed-run guarantee.

The completed 04a through 04f refinements close parent row 04. There are
37 open parent rows at this checkpoint. The next gate is row 07, the
Challenge 55 Wang/Naito source refinement.

| Round | Focused gate |
|---|---|
| 04c.1 | **Closed 2026-10-22.** Prove the 80 passing results for each reported prime are actual contiguous source-answer segments, retain both segments across the full key controller, and audit the Lean modules under `-M 2048`. |
| 04c.2 | **Closed 2026-10-22.** `Rsa39AnswerSegment` proves every value of a reported 80-answer segment occurred at the next consecutive source step and equals that step's actual bounded-sampler result. `Rsa39ReportedWitnessRun` combines this with both reported-key origins, derives live round/trial bounds, identifies all 160 selected finite witness slots and byte cursors, and proves the eightieth-result phase transitions. `Rsa39PairReadyTrace` proves a reported pair passed the source's distinct/full-width test. Focused `-M 2048` axiom audits cover all three modules. |
| 04c.3 | **Closed 2026-10-22.** `Rsa39ReportedPassingSlots` proves a false-prime report contains an actual 80-slot passing run for a composite factor, with the exact source sampler specification in every event. `Rsa39SelectedSlotOrder` and `Rsa39PassingPrefixCausal` prove earlier passing calls are determined by bytes before a later selected call's cursor. `Rsa39QuarterSelected` packages the adaptively chosen modulus and its quarter certificate in a finite selector; `Rsa39QuarterPrefixLaw` proves its 80-call event has probability `≤2^-160` for each candidate slot under IID uniform OS bytes. `Rsa39FalsePrimeUnion` covers any observation time and all `2^26` candidate slots, yielding `≤2^-134` for a false-prime report under the named Rabin/Monier quarter premise. Focused `-M 2048` axiom audits pass. |
| 04c.4 | **Closed 2026-10-22.** `Rsa39AcceptedComposite` generalizes the eighty-call bridge from final reports to every retained accepted factor, even in an abandoned pair round. Its union over candidate slots is `≤2^-134` under IID uniform OS bytes and the named strong-liar quarter premise. `Rsa39RecheckComposite` proves an in-range sampled recheck cannot reject a genuine prime. `Rsa39RecheckAbort` proves actual byte-interpreter recheck aborts imply an earlier accepted composite or a visited sampler fault. `Rsa39SourceClassificationFault` covers all unsound reports, recheck aborts and sampler exhaustion with `≤2^-134 + 2^-222 < 2^-133`, without separate charges for report/recheck errors. `Rsa39ReportedKeySound` proves all-message RSA correctness for a reported prime pair. All 19 new public endpoints pass focused `-M 2048` builds and axiom audits. |
| 04d.1 | **Closed 2026-10-22.** Prove exact bounded-candidate output counting, fixed-source `≤799/800` miss and `≥1/800` prime-hit-or-abort laws, and their optional adaptive-cursor relative forms under a named past-byte conditioning premise. Generic finite-space proofs avoid a concrete-universe kernel expansion; all final builds and focused audits pass at `-M 2048`. |
| 04d.2 | **Closed 2026-10-22.** `Rsa39SelectedCallCausal` replays any earlier selected sampler's complete result and consumed cursor before a later selected call. `Rsa39CandidatePrefixEvent` defines actual missed draws with the exact candidate sampler specification and proves the successor event identity. `Rsa39CandidatePrefixCausal` proves the complete selected-prefix fibers are past-byte measurable. `Rsa39CandidatePrefixLaw` gives `≤(799/800)^k`, `≤2^-192` at the `2^17` cap, and `≤2^-183` for all 512 search slots, without factors for candidate words, cursors or observation times. All 11 endpoints pass focused `-M 2048` builds and axiom audits. |
| 04d.3 | **Closed 2026-10-22.** `Rsa39PrimeSearchProgress` records each actual selected candidate word and proves screen/witness rejection implies its core was not an eligible prime. `Rsa39KeySearchProgress` carries the complete rejected-candidate prefix through both source searches, pair resets, rechecks and terminal states. `Rsa39PrimeCapCoverage` proves any actual cap-exhausted search has all `2^17` missed draws, without a no-fault assumption or a multiplier for observation times. Its union over all 512 search slots is `≤2^-183`. All 13 endpoints pass focused `-M 2048` builds and axiom audits; 21 Python RSA tests and the C# Set 5 checks pass. This closes 04d; next are 04e and 04f. |
| 04e.1 | **Closed 2026-10-22.** Prove the exact accepted-output subset ratio from first-accepted raw-table counts, then retain that equality under optional adaptive cursor selection and past-byte conditioning. Specialize to the actual 129-byte bounded candidate sampler and its four-to-one forced-bit core map. The four ratio/core modules expose 16 endpoints; focused `-M 2048` builds and axiom audits pass. |
| 04e.2 | **Closed 2026-10-22.** `Rsa39FirstHitLaw` proves first-eligible-hit events at different candidate indices are disjoint, measurable, and have the exact subset population ratio in the actual selected source history. It derives subset domination relative to any conditioning event whose selected-prefix fibers are past-byte measurable. The unconditional source version discharges that premise. All 12 endpoints pass focused `-M 2048` builds and axiom audits. This concerns the initial eligible-prime hit, before subsequent witness/recheck aborts, rather than assuming a uniform distribution for completed searches. |
| 04e.3 | **Closed 2026-10-22.** `Rsa39PairHistoryEvent` defines the actual first-hit pair history and exact successor conditioning event. `Rsa39PairHistoryCausal` proves both source search prefixes can retain the entire earlier history; `Rsa39PairHistoryLaw` derives the `≤(5/8)^k` tail. `Rsa39CertifiedBadPairs` derives the concrete bad population from exact source filters, using a constructor-checked proof-carrying snapshot to prevent enormous finite-set expansion. `Rsa39CertifiedPairTail` gives `≤2^-160` for the 256-round first-hit history under only IID OS bytes and the named theta estimate. `Rsa39SourceFirstHit` matches source factors to their first hits, including a live second factor before pair rejection, and proves a screened genuine prime belongs to the eligible population. All 26 new endpoints pass focused `-M 2048` builds and standard-only axiom audits; 21 Python RSA tests and C# Set 5 checks pass. Actual source cap-exhaustion inclusion remains in 04e.4. |
| 04e.4 | **Closed 2026-10-22; 04e.4a–04e.4b below.** Actual pair-cap exhaustion is covered by the certified first-hit history or a composite passing run, at any observation step. No time-index multiplier or independence conditioned on a clean run is assumed. |
| 04e.4a | **Closed 2026-10-22.** `Rsa39SecondFinalOrigin` reconstructs the discarded second factor's full eighty-answer source segment from the live log and next actual sampler result. `Rsa39CompositeRun` includes these factors as well as retained composites in one `≤2^-134` finite union under IID OS bytes and the quarter premise. `Rsa39PairRetryOutcome` proves every actual pair retry either has the certified bad first-hit pair or that composite event. |
| 04e.4b | **Closed 2026-10-22.** `Rsa39PairSearchProgress` carries the rejected-pair history through every actual key-controller transition, assuming only the absence of the shared composite event. `Rsa39PairCapCoverage` proves any nonterminal phase at round 256 or later has the full history or a composite run. The clean cap event is `≤2^-160` under IID bytes and theta; the full cap event is `≤2^-160 + 2^-134` with the quarter premise. All 15 new public endpoints pass focused `-M 2048` builds and standard-only axiom audits; 21 Python RSA tests and C# Set 5 checks pass. This closes 04e; 04f must still classify the stopped source and compose the total bound, charging composites once. |

The source-side 04f gates are now separate from the remaining number theory:

| Round | Focused gate |
|---|---|
| 04f.1 | **Closed 2026-10-22.** `Rsa39PhaseShape` proves live witness/recheck counters stay below eighty and the controller never retains a nested prime terminal. `Rsa39StoppedPhase` proves that after the finite source-call budget, the actual state is found, aborted, prime-capped or pair-capped. This rules out an uncharged stopped state without replaying a concrete entropy transcript. |
| 04f.2 | **Closed 2026-10-22.** `Rsa39AllAbortCoverage` attributes every actual outer abort to a visited sampler fault or an earlier composite passing run, including both prime searches and both recheck phases. |
| 04f.3 | **Closed 2026-10-22 under explicit premises.** `Rsa39SourceTotalFailure` covers a wrong key OR no key at every step after the finite call budget by the shared composite event, sampler fault, prime cap or full rejected-pair history. Under IID uniform OS bytes, the named theta estimate and `hQuarter`, the sum is `2^-134 + 2^-222 + 2^-183 + 2^-160 < 2^-128`. All seven new public endpoints pass focused `-M 2048` builds and standard-only axiom audits. This is the complete source probability composition, but does not discharge the mathematical quarter premise. |
| 04f.4a | **Closed 2026-10-22.** The source/unit bijection, synchronized root sum, local root-existence law and complete prime-power CRT assembly now prove Monier's exact formula in `Rsa39StrongMonier`. Its minimum local cutoff is proved no larger than the source square-loop length. The result has no root-count, factor-selection or `hQuarter` premise. All source factors come from the unique factorization of the actual modulus. The universal inequality remains in 04f.4b. |
| 04f.4b | **Closed 2026-10-22.** `Rsa39StrongCountBound` derives `2^(r-1)*S(n) <= product(p divides n,gcd(p-1,n-1))` from Monier’s exact formula. `Rsa39StrongQuarter` proves `4*S(n) <= n-1` for every odd composite: one prime power, at least three distinct factors, two factors with repetition, and two distinct squarefree factors. The last case uses the common gcd and distinctness to supply the extra factor two, covering both equal and unequal local cutoffs. The full-base/totient distinction at `n=9` is preserved. No strong-liar premise remains. |
| 04f.4c | **Closed 2026-10-22.** `Rsa39SourceGuarantee.candidate_source_quarter` transfers the proved count to the exact sampled interval. `wrong_or_no_key_probability` instantiates the complete actual-source theorem without `hQuarter`, retaining only IID uniform OS entropy and the named theta estimate. The ten inequality/final-guarantee endpoints pass focused `-M 2048` builds and standard-only axiom audits; focused host/manual/reference checks pass. Row 04 is closed; next is row 05 (Challenge 47). |

| Subround of 04f.4a | Focused gate |
|---|---|
| 04f.4a.1 | **Closed 2026-10-22.** Exact source-to-unit bijection, unit-group strong-root sum, disjoint synchronized square levels, cyclic power-fiber count, product/Pi transport and binary CRT. The exact prime-power fiber size is the gcd with `p^(e-1)*(p-1)` when a root exists, otherwise zero. All 26 public endpoints pass focused `-M 2048` builds and standard-only axiom audits; 21 Python RSA tests and C# Set 5 checks pass. A concrete modulus-nine certificate proves the full-base quarter bound holds there while the stronger totient-denominator version fails. |
| 04f.4a.2 | **Closed 2026-10-22.** `Rsa39StrongInvolution` proves the unique nonidentity involution lies in a cyclic subgroup exactly when that subgroup has even order; hence local root existence is an explicit divisibility test on the power-map image order. `Rsa39StrongLocalCutoff` proves that at square level `j`, an odd-prime-power negative-one fiber has `(p-1).gcd(d*2^j)` elements when `j < (p-1).factorization 2`, and zero otherwise, for odd `d` not divisible by `p`. It proves a prime divisor of the source modulus cannot divide its `n-1` odd part, discharging that source premise. All ten endpoints pass focused `-M 2048` builds and standard-only axiom audits. No local root-existence or quarter-count premise remains. |
| 04f.4a.3 | **Closed 2026-10-22.** `Rsa39StrongFactorCrt` extends exact root counts through arbitrary finite coprime products and the complete canonical prime-power factorization. `Rsa39StrongFactorSum` instantiates every local fiber from the actual modulus. `Rsa39StrongMonier` proves `S(n) = (1 + sum(j < v, 2^(j*r))) * product(p divides n, gcd(d,p-1))`, where `r` counts distinct prime divisors, `d` is the source odd part, and `v` is the minimum local cutoff. It proves `v` lies within the actual source square-loop bound. All 15 new endpoints pass focused `-M 2048` builds and standard-only axiom audits; Python RSA and C# Set 5 checks pass. The next gate is 04f.4b, the universal inequality. |

Round 04b now also has an exact byte-to-word bridge:
[`Rsa39ByteFoldEquiv.lean`](../lean/Rsa39ByteFoldEquiv.lean) proves the manual
big-endian fold is a bijection and checks the 129-byte candidate and 128-byte
witness widths, [`Rsa39ByteChunks.lean`](../lean/Rsa39ByteChunks.lean)
proves the offset plus attempt/coordinate byte address, and
[`Rsa39SourceRawTable.lean`](../lean/Rsa39SourceRawTable.lean) transfers finite
uniform byte-block events to the 256-word raw table while spelling out the
per-attempt fold over addressed bytes.
[`Rsa39SourceRawLaw.lean`](../lean/Rsa39SourceRawLaw.lean) derives the fixed
uniform table law from IID OS bytes and a finite adaptive event bound when
the offset and width choices are prefix-determined.
[`Rsa39SourceCursor.lean`](../lean/Rsa39SourceCursor.lean) proves a
source-shaped sequential 256-attempt loop is non-anticipating, consumes at
most its budget, and aborts exactly after all 256 attempts reject.
[`Rsa39CursorTable.lean`](../lean/Rsa39CursorTable.lean) equates that abort
with the addressed raw-table event;
[`Rsa39CursorFraction.lean`](../lean/Rsa39CursorFraction.lean) obtains its
`≤2^-256` finite fraction for upper-half bounds;
[`Rsa39CursorOsLaw.lean`](../lean/Rsa39CursorOsLaw.lean) derives fixed-call
and prefix-determined adaptive-call `≤2^-256` bounds directly from IID OS
bytes. All focused Lean audits pass under `-M 2048`. The nested source trace
is developed in the controllers below; visited-call budgeting and abort
attribution are now closed by 04b and 04c.4. The global Challenge 39
guarantee still requires 04d–04f and the named mathematical premises.
[`Rsa39AdaptiveCursorTrace.lean`](../lean/Rsa39AdaptiveCursorTrace.lean)
also proves that a source-shaped sampler's result is determined by bytes
actually consumed and that any deterministic sequence of such calls has
prefix-determined state and next-call descriptor. It constructs the
measurable past-byte event for each observed call. The concrete controllers
below now instantiate the nested RSA decisions and call slots.
[`Rsa39CandidateController.lean`](../lean/Rsa39CandidateController.lean)
now covers one candidate's forced-bit arithmetic, deterministic screens,
candidate draw, lazy witness sequence and early stop under an abstract
deterministic witness verdict. It proves no more than 81 call slots, the
candidate/witness widths and upper-half witness bounds, exact existing
`candidateCallIndex` tags, and a measurable past-byte event for each tagged
call. The outer composition is detailed below. Round 04c replaces the
abstract witness verdict with the actual modular-exponentiation
Miller–Rabin algorithm and its quantitative law under the quarter premise.
[`Rsa39PrimeController.lean`](../lean/Rsa39PrimeController.lean) now composes
candidate iterations into one capped prime search and proves its early
stopping, slot identity, past-byte measurability, and that an outer abort
implies a nested sampler `none`.
[`Rsa39KeyController.lean`](../lean/Rsa39KeyController.lean) now composes
both prime searches, 256 pair retries and both `FromPrimes` rechecks in a
source-shaped flat call-history interpreter. It proves the source's
distinct/full-width pair check equals the earlier `pairGood` predicate,
tags every emitted call with an existing candidate or recheck `CallSlot`,
derives its prefix measurability, and proves all emitted sampler bounds meet
the exact finite raw-space and mask hypotheses of the `≤2^-256` call law.
The next 04b obligation is a visited-call sequence bound and an abort-to-slot
theorem that instantiate that law once for each actual call; merely defining
the controller does not yet supply those events to the total bound.
[`Rsa39ExecutionOrder.lean`](../lean/Rsa39ExecutionOrder.lean) adds a
chronological rank distinct from the probability audit's slot index. It
proves that candidate calls precede rechecks in their round, the first
prime search precedes the second, and every call in an earlier pair round
precedes every call in a later round. It also proves advancement within
candidate trials and recheck witnesses, with every rank below `2^34`.
The rank agrees exactly with both prime and key controller call tags.
Every live `keyPhaseStep` moves to a higher rank; this is lifted through
the actual append-on-sample `advance` and iterated `stateAt` interpreter.
Lean proves no call occurs from step `2^34` onward, terminal states stay
terminal, and no potential source slot is visited twice.
[`Rsa39ObservedAbort.lean`](../lean/Rsa39ObservedAbort.lean) now proves that
an actual sampler `none` aborts the next key phase, identifies its unique
visited slot and includes every such event in the existing finite failure
index. It bounds every visited cursor below `2^50`, leaving finite room for
adaptive stop choices. [`Rsa39PartialStop.lean`](../lean/Rsa39PartialStop.lean)
proves the optional stopped-offset `2^-256` sampler law directly from IID
uniform OS bytes, so a slot that is never visited needs no artificial
stopping offset. [`Rsa39SlotSelector.lean`](../lean/Rsa39SlotSelector.lean)
constructs the finite per-slot selector, identifies its fibers with the
controller's prefix-determined call events, and proves the actual
source-shaped sampler failure bound `≤2^-222` after the indexed union.
This closes 04b under the independent-uniform-OS-byte model. The
Miller–Rabin/recheck, prime/pair and final wrong-or-no-key coupling are
closed in 04c–04f.3. The formal strong-liar count remains in 04f.4.
The Round 04c proof starts in
[`Rsa39MillerRabinSource.lean`](../lean/Rsa39MillerRabinSource.lean):
the manual power-of-two stripping, modular exponentiation and early-exit
square chain now have source-to-strong-test proofs. The full-range published
quarter premise transfers to the host range in
[`Rsa39WitnessTable.lean`](../lean/Rsa39WitnessTable.lean), and
[`Rsa39MillerRabinHost.lean`](../lean/Rsa39MillerRabinHost.lean) connects the
prime controller's witness step to that test. It also proves all eighty
accepted source witnesses complete an eligible genuine prime candidate,
using [`Rsa39PrimeWitnessCompleteness.lean`](../lean/Rsa39PrimeWitnessCompleteness.lean)
for Fermat and the square-chain lemma. The source's first accepted masked
word, byte cursor, fixed and adaptive one-call probability, and stopped
relative prefix law are now in `Rsa39FirstAcceptedLabel`, `Rsa39CursorOutput`,
`Rsa39CursorOutputLaw` and `Rsa39StoppedRelative`. Under prefix and next-call
trace equalities, `Rsa39WitnessPrefixTail` gives the conditional 80-witness
`2^-160` tail. `Rsa39SourceWitnessStep` proves the exact prime-phase
continuation/`.found` transition has the same fixed and adaptive passing
event, using the source's 128-byte mask branches. The later 04c.1–04c.4
modules assemble those per-call fibers into candidate-wide passing-prefix
events, prove their next-call equalities, and establish per-slot
failure-event inclusion, including sampler aborts. The published
Rabin/Monier strong-liar quarter count remains a named premise on this route.
`Rsa39KeyPhasePrefix` proves that a concrete selected key-controller slot
and any predicate of its current phase form a measurable event of the prior
OS bytes. `Rsa39OptionalRelative` and `Rsa39OptionalWitness` now retain the
relative quarter bound when a candidate is screened out or a witness slot is
skipped; `Rsa39OptionalWitnessPrefixTail` composes 80 actual source-phase
success transitions to `2^-160` under explicit passing-prefix/next-call
equalities. The controller-wide event equality and report inclusion are
discharged by the completed 04c.1–04c.4 bridge.
`Rsa39KeyWitnessTransition` now proves the actual key controller's local
next-call equality in both directions for nonfinal first- and second-prime
witnesses: after the bounded byte sampler, the next ordinal appears exactly
when the sampled base passes. It also proves the eightieth witness moves to
the second-prime or pair-recheck/retry phase exactly on a passing sample,
and records both `FromPrimes` recheck transitions. `Rsa39SlotSelector` now
constructs a unique finite selected choice from every live tagged call.
The first/second-prime transition theorems use it to prove a passing nonfinal
witness produces the next selected source slot at step `steps+1`, with its
cursor equal to the sampler's actual consumed-byte cursor. The subsequent
run, origin and union modules assemble the 80 indexed transitions into each
candidate's passing-prefix event and establish failure-event inclusion.
`Rsa39WitnessLog` now proves that a prime-search `.found` phase has 80
passing witness results in one contiguous segment of the actual sampler
answer list. `Rsa39KeyWitnessLog` retains both 80-witness passing lists
through the second search and pair/recheck phases, proves both runs appear
as contiguous segments of the full key-generation answer list, certifies
that both candidate words passed the source screen, and erases
exactly to the existing key controller. These are deterministic source-trace
certificates; the indexed OS-byte probability event, sampler-abort charge,
and report inclusion are supplied by the later 04c.1–04c.4 modules.
`Rsa39KeyWitnessSlots` ties each
live witness prefix to its finite selected call slot and exact byte cursor,
then proves source-step and cursor succession after a passing nonfinal call.
`Rsa39WitnessRun` composes all 80 selected ordinals and adaptive cursors in
both searches and proves their eightieth-answer phase transitions given the
actual bounded-sampler results. `Rsa39WitnessOrigin` locates each reported
run's historical start. `Rsa39AnswerPrefix` and `Rsa39AnswerSegment` prove
each value of the two 80-answer segments was the actual sampler result at
the next consecutive source step. `Rsa39ReportedWitnessRun` derives the
source round/trial bounds, all 160 finite selected slots and byte cursors,
and both phase transitions directly from a reported key. `Rsa39PairReadyTrace`
proves the reported pair passed the source's distinct/full-width test.
The 04c.3 false-report-to-passing-run bridge, exact sampler specifications,
past-byte fibers, adaptive word mixture and finite candidate-slot union are
proved. Its `≤2^-134` false-prime bound includes any final observation time.
The distinct abort and whole-source wrong-report inclusions are now closed
by 04c.4. The total wrong-or-no-key event still requires prime-search and
pair-search exhaustion transfer in 04d–04f; the quarter bound remains an
explicit theorem premise, not a custom axiom or a proved population law.
The focused `-M 2048` axiom audits use only Lean's standard foundational
axioms.

The pinned Challenge 32 block certificates are retained as bounded regression
checks. `python scripts/check_timing32_blocks.py` verifies their host
values and Lake registrations; `--certify` repeats a focused Lean
kernel and axiom check. The full 197,492-block SHA-256 transcript remains
Python/C# execution evidence; literal Lean replay of every block is not a
proof gate. The gate is the algorithmic correspondence and modeled
`<2^-128` failure theorem already closed in 03c. Further bulk `--extend`
runs are not part of the ordered proof gate.

After each round, mark its row closed only when its exact gate has evidence; if a
paper premise cannot be proved, record it as a named hypothesis with a
conditional conclusion, or keep the round open. The `2^-128` target includes
wrong answers **and** no answer within the advertised budget. The optional
SEA/PARIS256 work is included because the requested maximal solution covers
both; the certified Schoof route and the official Challenge 66 oracle remain
independently shippable while their separate research routes are open.
