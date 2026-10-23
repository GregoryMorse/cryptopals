# Remaining work, in challenge order

Checkpoint: 2026-10-23. This is the execution queue for the full Python/C#,
Lean 4.35.0-rc3, research, and `2^-128` objective. A **round** addresses one
named gap and ends with a commit, focused host checks, a `-M 2048` Lean build
where feasible, and a `#print axioms` audit. An empirical fixture is evidence
for that fixture, not a general probability theorem. Work in the order below;
do not treat an optional fast path as the proof of a certified fallback.
There are **53 rows: 18 closed, 4 superseded, and 31 open** at this checkpoint.
Challenge 32 is closed for the specified independent-uniform-OS-word virtual timing law, with a Lean total failure bound below 2^-128 and algorithmic Python/C# correspondence. The full-stream SHA-256 fixture replay remains regression evidence, not a Lean exit gate. Challenge 39 is also closed for the default fresh-key source under IID uniform OS bytes and the named published theta estimate; its strong-liar count is now proved. Challenge 47's fixed 256-bit run has a checked complete oracle transcript and zero fixture failure. Challenge 48's fixed 768-bit run now has a certified two-prime CRT/oracle bridge and zero modeled failure. The next open parent row is **07 - Challenge 55**.

The ordered audit treats Challenges 1–54 as complete under its stated
mathematical proof scope **except** the open refinements below. Challenges
55–66 all still have at least one open round. This is the concise map; the
table below gives the exact exit test for each round.

| Challenge or gate | Open rounds | Outstanding work |
|---|---:|---|
| 32 | 0 | Closed under the specified virtual timing law; seeded fixtures and HTTP have separate limits. |
| 39 | 0 | Default fresh-key total failure is below `2^-128` under the stated entropy and theta premises; no strong-liar premise remains. |
| 47–48 | 0 | Both fixed oracle transcripts and prime/CRT bridges are certified. |
| 55–56 | 4 | Wang/Naito source and retry refinement; RC4 collection and explicit population-hypothesis budget. |
| 57–58 | 2 | Subgroup and kangaroo/BSGS host refinements. |
| 59 Schoof/SEA | 1 | Schoof, guarded fast Atkin, exceptional geometry and the complete selected-root Elkies return are closed; the full fast counting controller remains. |
| 60–63 | 9 | Curve attack, duplicate-key, lattice, and polynomial-factorization refinements. |
| 64–66 | 10 | GCM attacks, fault oracle and historical PARIS256 research route. |
| Repository and release | 5 | Four generated/full Lean audit rounds and one final cross-language/research release gate. |
| **Total** | **31** | **Current requested focus: Challenge 59; the earlier Challenge 55 gaps remain open.** |

The [ordered audit](ORDERED_AUDIT.md) records Challenges 1–54 as complete
under its *agreed mathematical proof scope*. That is narrower than a claim
about arbitrary English plaintexts, arbitrary compressors, noisy Internet
timing, uniqueness from insufficient observations, or compiler correctness.
Those impossible or out-of-scope universal claims are not reopened as false
theorems: Challenges 6, 19–20, 22, 24, 38, 50–51, and 53–54 use fixed
challenge inputs, explicit signal/coverage premises, or complete candidate
sets. The earlier audit itself identifies the actionable exceptions below.
The last full repository-wide axiom gate is **not** green: the current
inventory is 32,367 explicit public theorems/lemmas, 17,267 of them
statically listed and 15,100 requiring 115 generated batches. The static
lists contain 17,392 unique names in total. The remaining declarations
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

| 07 · 55 | Refine one arbitrary 16-word Python/C# Wang–Naito modifier attempt to [`MD4WangSourceSuccess55.lean`](../lean/MD4WangSourceSuccess55.lean): every skip, guard, correction and rejection must match. [`MD4SourceStageTrace55.lean`](../lean/MD4SourceStageTrace55.lean) proves for every starting block that the 15-stage Lean trace completes, returns exactly the modeled prepared block, and composes with the checked selector to the one-attempt model. All 15 stage blocks match Python and C# on 644 structured/seeded inputs. Six C5 stages and three B5 stages isolate ordered correction bits; each had both unchanged and changed outputs. Fifty-two complete one-attempt outputs also match. C# MD4 serialization is explicitly little-endian, and both hosts' MD4 padding is corrected and checked at block boundaries. [`MD4ExecutableSource55.lean`](../lean/MD4ExecutableSource55.lean) now proves for **every initial block** that its prepared A6 input and checked late stages compute exactly the host guard-free A6/D6/C6 sequence, transporting all four guards from the source stages. [`MD4SourceByteBridge55.lean`](../lean/MD4SourceByteBridge55.lean) proves the arbitrary 64-byte little-endian word formula, both encode/decode directions, and that a byte-level attempted result and its Wang partner are distinct with equal fully padded MD4 digests. Both hosts now load and emit all modifier stages through explicit manual little-endian formulas matching the proved byte bridge, retain native references, and still agree with Lean on all 644 by 15 stage comparisons. The remaining gap is literal Python/C# early correction branches, fallback selector and control-flow correspondence to the Lean model; finite host comparisons remain regression evidence. |
| 08 · 55 | [`MD4HostRetry55.lean`](../lean/MD4HostRetry55.lean) now proves the source-shaped one-based outer attempt count, collision soundness for every accepted byte result, the exact all-zero 64-byte fallback input, and guaranteed verified completion within `random_attempts + 1`. It uses the byte-level digest theorem from [`MD4SourceByteBridge55.lean`](../lean/MD4SourceByteBridge55.lean) and the certified zero-source result from [`MD4WangTotalSearch55.lean`](../lean/MD4WangTotalSearch55.lean); the focused `-M 2048` axiom audit has standard axioms only. Literal Python/C# early correction, fallback-selector and independent outer-verifier control-flow correspondence remain to prove. An actual per-attempt Wang probability is **not** required for the modeled zero-exhaustion guarantee. Reconcile the stale Challenge 55 row in the ordered audit and the Wang/Naito errata. |
| 09 · 56 | Refine the actual Python/C# fresh-key collection, histogram arrays, first-maximum selection, integer margin guards, cookie XOR and rejection path to the conditional Lean total-search theorem. Check the complete cached fresh-calibration/attack/validation receipts. |
| 10 · 56 | Publish the exact `H_RC4` uniform-key population-moment hypothesis and the complete wrong-answer **plus calibration-rejection/exhaustion** allocation at `≤2^-128`, with source keys, sample count and finite-resource assumptions explicit. The user has accepted this as a *hypothesis*, not an axiom or a proved RC4 law; a cached empirical pass cannot discharge it. No exhaustive keyspace run is scheduled. |
| 11 · 57 | Connect exact subgroup order, finite MAC scan, CRT and scalar verification to the manual host loops and byte/tag representation. Retain the explicit ideal-HMAC assumption for the `<2^-128` tag-collision budget; mathematical scan exhaustion is already zero under distinct tags. |
| 12 · 58 | Refine the host's capped kangaroo, deterministic BSGS completion, first-match table, CRT and final group check to the Lean model. Verify the stated walk/table limits and the ideal-tag union budget; a timeout or memory allocation must count as exhaustion. |
| 13 · 59 | **Closed 2026-10-23 under the agreed mathematical/algorithmic scope.** [`SchoofMemoizedRecurrence`](../lean/SchoofMemoizedRecurrence.lean) proves depth-first cache lookup, recursive child visits, insertion and cache validity for every decreasing recurrence. [`SchoofDivisionMemo`](../lean/SchoofDivisionMemo.lean) instantiates the actual tagged odd/even recurrence, including both repeated child reads in the even branch, parity guards and exact cubic division. It proves fuel stability, success for every valid index, erasure to the uncached evaluator and canonical coefficient equality with classical `preΨ`. [`SchoofMemoizedResidue59`](../lean/SchoofMemoizedResidue59.lean) transports this exact output through monic normalization to the division-free initialized source, then through the unchanged split/retry scan. Existing stateful reciprocal/unit-cache, quotient reduction, torsion-ring and exceptional-point theorems supply the arithmetic part. The memo core passes `-M 2048`; the combined source/geometry bridge uses `-M 3072`. This is algorithmic correspondence, not AST/compiler verification. |
| 14 · 59 | **Closed 2026-10-23 mathematically for every selected auxiliary prime.** `SchoofMemoizedResidue59.residue_memo_correct` derives each residue from the memoized source scan and actual curve Frobenius, without a proposed residue, order or successful-scan premise. [`SchoofCountReport59`](../lean/SchoofCountReport59.lean) executes that proved source's entire selected-prime prefix, retains each scan's attempt/test counts, proves primality, field-characteristic exclusion and actual residue for every receipt, and sums the per-prime finite budgets. Its automatic report theorem composes the receipts with CRT/Hasse to return the actual cardinality. The general theorem covers all selected primes; no new per-prime numerical certificate family is needed. Focused standard-only axiom audits and host checks include 20 small Schoof executions, 36 fast SEA executions, and independent Python/C# odd-prime Schoof checks over the 31-bit field. |
| 15 · 59 | **Closed 2026-10-23.** `SchoofCountReport59.count_report_correct` proves automatic finite-prefix completion, actual cardinality and aggregate scan bounds. `SchoofPublishedBudget59` makes the published-field bounds concrete: 16 odd residues, 33,456 component attempts and 15,941,068 zero-test calls. There is no mathematical wrong-answer or search-exhaustion outcome. The fresh [published host receipt](benchmarks/schoof-published-host-routes.json) records all sixteen complete executions: four independently certified 128-bit curves, default and exact odd-prime routes, Python and C#. Expected orders, traces, moduli and every residue agree. Current source and tested assembly SHA-256 pins match. Measured process wall times are 1,847.566-6,820.450 seconds and peak working sets 40.56-91.91 MiB. These are measured executions of the counters, distinct from the independent order certificates. |
| 16 · 59 SEA | **Closed 2026-10-23 for the mathematical finite-field geometry.** Actual kernel Frobenius, subgroup descent, smooth quotient and separable isogeny are derived. The complete eta/torsion-line bijection and Atkin trace handoff apply on the whole-fiber unit domain now enforced by both hosts. `SEARegularCyclicKernel59.accepted_kernel_is_cyclic` additionally derives the actual finite-field Elkies kernel without a nonzero j-partial, target-form or dual-partial assumption. Its division and scalar-closure identities come from the actual complex quotient and localized norm, and its signed discriminant is transferred. `SEARegularOriginalKernel59.accepted_original_kernel` identifies the direct original-curve kernel, including nonsquare scales. Zero divisors reject to fallback rather than supplying an unproved geometric premise. Full selected-root/return and controller composition remain explicitly in 17 and 19. See [the regular-target derivation](SEA_REGULAR_TARGET.md). |
| 17 · 59 SEA | **Closed 2026-10-23 for the complete selected-root Elkies return.** The generic and regular proposals derive the actual original-curve cyclic kernel and signed retry within `4d-1` attempts. `SEASelectedEtaRoots59.returned_root` derives every selected linear/quadratic root from the actual generated rows, including nonsquare/exhaustion/unsupported-degree exits. `SEAFieldCheckedReturn59` proves field execution succeeds exactly on the original inverse guards. `SEARegularRootLoop59` constructs the initial source context before executing the actual retry; it never selects an answer from a correctness theorem. Its first-return loop returns only the true residue, and returns `None` iff every selected candidate fails its checked denominator program. At most two candidates and `8d-2` component attempts are possible. The [17-endpoint selected-return audit](benchmarks/sea-selected-root-return-audit.json) passes, in addition to the earlier kernel/retry audits. Every `None` is an explicit handoff to round 19's exact fallback. |
| 18 · 59 SEA | **Closed 2026-10-23 for the guarded fast Atkin route under the agreed algorithmic scope.** Both hosts now execute the generic proposal in the whole eta quotient and require every divisor to be a unit. Manual extended Euclid and its checked product certificate implement the test. `SEAQuotientNormDomain59` proves that success supplies the formerly missing denominator-norm domain at every extension-field root. `SEAUnitGuardedAtkin59.guarded_degree_retains_actual_trace` consumes the actual generated rows, this explicit check and the cached degree scan as a single guarded return; the original curve trace and both signs are retained. Unsupported fibers return no restriction and take exact fallback; accepted observations are not checked by Schoof. The [13-endpoint proof receipt](benchmarks/sea-quotient-domain-source-audit.json) and [1,350-program/96-domain host receipt](benchmarks/sea-quotient-domain-host-routes.json) pass, as do 36 complete fast Python/C# executions. See [the domain derivation](SEA_UNIT_DOMAIN.md). |
| 19 · 59 SEA | Refine the explicitly selected fast Python/C# SEA controller, both branches, cache/CRT and termination to those theorems. Compare small, 31-bit and published curves with independent Schoof. The default **independently Schoof-checked** route remains the delivery path until this separate fast route is proved. |
| 20 · 60 | Refine finite coordinate probing, point lift, actual twist/base orders and host ladder acceptance to the existing Lean predicates for every selected factor; prove no missed accepted seed within each configured `p`-sized scan. |
| 21 · 60 | Refine unsigned residues, both sign choices, generalized CRT, two public-key lifts, bounded log and final scalar validation. Cover the zero-residue singleton and every branch of the source search. |
| 22 · 60 | Account for the capped kangaroo/BSGS table, MAC comparisons and memory/query resources; compose the conditional ideal-HMAC collision budget with the no-exhaustion mathematical route. |
| 23 · 61 | Match duplicate-domain ECDSA, duplicate-key RSA, exact-order conditions and the actual host candidate scans to the existing concrete prime/factor certificates and manual arithmetic. |
| 24 · 61 | Prove the complete host selection and public verification postconditions for both attacks, with finite scan bounds and Python/C# parity on independent domains as well as the official data. |
| 25 · 62 | Refine the 20-signature, 22-dimensional integer basis and Python/C# LLL branch/row updates to the pinned 15,417-operation Lean replay. The current certificate proves the replay and first-match extractor, not that host code follows it. |
| 26 · 62 | State the precise success domain: certify the official dataset and extractor unconditionally, and prove any claimed arbitrary-input LLL success only under a justified short-vector/exposure premise. Bound the configured search and reject paths. |
| 27 · 63 | Refine source GHASH byte/field packing and square-free, distinct-degree, equal-degree and trace-basis factorization loops to the finite Lean splitter, including first-match and factor-multiplicity guards. |
| 28 · 63 | Compose certified factors, authentic third-packet selection, key uniqueness for the chosen pair, final fresh forgery and a finite query/work budget in both hosts. The mathematical chosen-pair and forgery theorems already exist. |
| 29 · 64 | Bridge the now-proved 17 returned source signatures' GF(2) independence to injectivity of the exact packed public signature used by [`GCM64HostGrayAccumulator.lean`](../lean/GCM64HostGrayAccumulator.lean); prove the selected, not merely an existential, window reaches an accepted rank-improving edit in ≤131,071 calls. |
| 30 · 64 | Refine Python/C# row generation, manual dot, RREF/nullspace certificate, fast pivot selector and 16-bit fallback to the packed Lean objects for every candidate rank 1–128. |
| 31 · 64 | Refine actual oracle acceptance, rank updates, loop exit and query counter to the one-round theorem and [`GCM64QueryTrace.lean`](../lean/GCM64QueryTrace.lean); derive the **host-level** 16,646,018-call cap, counting errors/exhaustion. |
| 32 · 64 | Close the final rank-127 or full-rank `H=0` decision, bounded distinguishing probe, key-to-forgery bytes and independent full-size authentication check. Run complete Python/C# challenge parity. |
| 33 · 65 | Refine old/new length-block encoding, 17 affine equations, unique packed solution, byte edits and the solver's accept/reject branch to the existing Lean rank and GHASH theorems. |
| 34 · 65 | Certify the official rejected affine fixture, same-victim Challenge 64 fallback, forged-packet acceptance and the combined query bound, including fallback exhaustion. |
| 35 · 66 | Refine concrete point lift, SHA-256 fault predicate, x-coordinate scan, curve arithmetic and the source-shaped baby/giant hash table to the fixed-fixture and every-32-bit-scalar Lean completion theorems. |
| 36 · 66 | For the published full-width scalar case, either prove a deterministic bounded-log completion with feasible resources or establish the *actual* adaptive SHA-coordinate hazard and its ≤`2^-128` scan-exhaustion budget. The existing `1/512` hazard theorem is conditional and the sequential host search does not establish it. |
| 37 · 66 PARIS256 | Reproduce the historical limb/assembly carry defect and affected point formula in isolated Python/C# code; connect the real trigger to Lean's proved noncanonical subtraction interval, with paper errata. Do not modify the external CryptoQUBO source. |
| 38 · 66 PARIS256 | Implement and prove the paper's adaptive five-bit recovery, observation classification, finite resource/failure budget and end-to-end key result for the historical defect, distinct from the official synthetic oracle. |
| 39.1 · repository | Complete generated axiom batches 42–63, recording actual Lean exits; reconcile the previous 0–41 receipts and rerun any batch without a trustworthy result. The resumed gate passed batch 42 and is rebuilding Schoof dependencies for batch 43. |
| 39.2 · repository | Complete generated axiom batches 64–85 under the 2,048 MiB default, documenting each justified 4,096 MiB exception. Resolve any missing target or nonfoundational axiom before advancing. |
| 39.3 · repository | Complete generated axiom batches 86–114 with the same memory and axiom rules. Generated files are not proof receipts until Lean actually exits successfully. |
| 39.4 · repository | Run `python scripts/check_proofs.py` without a resumed start index and obtain a green complete Lake/static/generated gate. Recheck the full `sorry`/`admit`/custom-`axiom` scan and update the inventory from that command's output. |
| 40 · release | Run all Python tests, all C# challenge checks, the complete Lean build/audit and cross-language official/parity fixtures. Reconcile [research papers](RESEARCH_PAPERS.md), [reliability](RELIABILITY.md), [Cryptopals errata](CRYPTOPALS_ERRATA.md), Wang/Naito errata and each set guide; add and run an actual GitHub gate before claiming remote validation. |

Challenge 59's current dependency order is the following. These subgates do
not add rows to the parent-round totals:

1. **15a: current-source integration/resource receipt (closed).** All
   sixteen isolated published Python/C# routes completed successfully;
   current source and assembly hashes, independent expected orders,
   residue/trace/modulus parity, wall time and peak memory are verified.
   See the [complete receipt](benchmarks/schoof-published-host-routes.json).
2. **16a: actual kernel geometry (closed).** Distinct subgroup/kernel
   polynomials, all Frobenius iterates, rationality, Galois stability,
   descended smooth target and morphism, exact quotient degree/geometric
   kernel and separability over the base field.
3. **16b: finite-characteristic eta norm (open, next mathematical gate).**
   Identify `SEAEtaRelationSpecialization.assembledFiber` with the norm over
   actual cyclic quotient kernels and discharge `norm` and `kernelFrobenius`
   in `SEAPrimeKernelEta.kernel_eta_retains_curve_trace`. Distinctness is
   needed only on accepted squarefree fibers; exceptional and rejected
   fibers must take their stated host branches.

   The completed dependencies are now:

   - The actual complex cyclic quotient, degree/kernel/separability,
     ordered weight-two and higher-weight distributions, full/half-kernel
     sums and signs, eta discriminant ratio, implicit/Ramanujan derivatives,
     reciprocal root and signed fourth-/sixth-weight normalization.
   - The actual integer trace coefficients, universal Newton norm, and
     equality of weighted-series and polynomial-first source arrays. The
     monic norm lives over `Z[1/(ell+1)!]`, with proved complex and admissible
     prime-field maps. Cusp separation and j density transfer polynomial
     identities without a map from Q to a prime field.
   - Exact guarded rational compilation of the generic native proposal,
     modular partials, ODE arrays, logarithm, exponential and descending
     extraction: [94-endpoint receipt](benchmarks/sea-rational-source-audit.json).
   - Complete actual kernel reconstruction over arbitrary fields, using
     both literal ODE host arrays. Numeric units follow from `p>2d+1`;
     finite-parameter errors are proved beyond every retained cell. The
     whole computed polynomial is the actual cyclic kernel and satisfies
     division and subgroup closure: [66-endpoint receipt](benchmarks/sea-field-recovery-audit.json).
   - Genuine canonical-model point-group transport, exact torsion order,
     rational x-kernel scaling independent of the chosen square root, and
     actual Velu quotient coefficient scaling. For nonzero source E4/E6,
     every indexed complex quotient now has a canonical host-recovered
     cyclic kernel, with monicity, degree, annihilation and scalar closure.
   - Conditional rational transfer with the complete source guard product.
     Rejected analytic inputs require no acceptance proof; accepted
     specialized roots cancel the nonzero product. A separate witness
     retains upstream guards even when a low-degree output does not read
     those values. These last two items have a
     [58-endpoint receipt](benchmarks/sea-canonical-recovery-audit.json).
     Pure transport/transfer uses 2 GiB; combined geometry uses 3 GiB after
     actual memory-limit failures. The construction history and individual
     modules are in [the execution ledger](PROGRESS_55_66.md) and
     [the research scope](RESEARCH_PAPERS.md).
   - The literal generic proposal now equals the actual indexed complex
     quotient, including both derivative chains, reciprocal-root level,
     signed sixth weight, coordinate sum and canonical scale covariance.
     The complete literal ODE kernel is consequently cyclic, monic, of
     the correct degree, divides the division polynomial and passes every
     half-multiple closure check under its explicit inverse guards:
     [22-endpoint receipt](benchmarks/sea-literal-proposal-audit.json).
   - The default direct quadratic-convolution Weierstrass recurrence now
     agrees with the ODE array in every field with the required small
     integers invertible. The proof preserves finite precision and includes
     the separate `-a/5`, `-b/7` bases. Every resulting kernel coefficient
     is identical, including over prime-field extensions with `p>2d+1`:
     [16-endpoint receipt](benchmarks/sea-weierstrass-convolution-audit.json).
   - Acceptance of the compiled generic b-output now supplies eleven
     concrete nonzero native stage values, including dg/dj, the difference,
     ratio, target E4/j/delta, dual partial and eta root. Exact stage
     interpretation, fourth/delta weight covariance and target-j invariance
     are proved: [7-endpoint receipt](benchmarks/sea-native-guard-audit.json).
   - All native stage guards are now identified with the actual analytic
     quantities, including the fourth-weight/target-j calculation before
     the dual guard. Acceptance transports from the canonical model to
     the original curve and supplies the complete analytic kernel theorem.
   - The actual localized norm, coefficient maps and guarded compiler now
     give exactly the genuine indexed kernel coefficients. Universal
     integer monic reduction encodes the division identity without adding
     inverses. Conditional transfer proves that the computed kernel at
     **every accepted specialized eta root**, including extension-field
     roots, divides the actual curve's division polynomial. No analytic
     identity, successful factor check or finite-field cyclic kernel is a
     premise. These last two items have a
     [40-endpoint receipt](benchmarks/sea-compiled-division-audit.json).
     Scalar/analytic algebra uses 2 GiB; composed geometry uses 3 GiB.

   Remaining work inside 16b, in execution order:

   (i) **Closed: scalar closure and native inverse acceptance.** Universal
   integer homogeneous scalar remainders specialize with no added inverses.
   Every accepted generic eta root now gives a genuine prime cyclic kernel;
   source smoothness, monicity, degree, division and closure are derived.
   Generic b-output acceptance is equivalent to the complete recovery
   witness; the coefficient map supplies all small numeric denominators.
   The computed kernel and acceptance domain commute with field embeddings
   and coefficient Frobenius. The [31-endpoint receipt](benchmarks/sea-compiled-cyclic-audit.json)
   and [3-endpoint receipt](benchmarks/sea-recovery-acceptance-audit.json)
   pin all eighteen source/audit files. Pure scalar/naturality algebra uses
   2 GiB; combined geometry uses 3 GiB after actual 2 GiB failures.
   (ii) **All-root accepted eta geometry closed; full-fiber gate open.**
   The resultant of the literal, fully guarded kernel numerator gives a
   polynomial identity over `Z[1/(ell+1)!][j]`, transferred from the actual
   complex kernel product. Rejected analytic factors vanish on both sides;
   no eventual all-conjugate acceptance is assumed. On the explicit domain
   where the denominator norm is nonzero, the product of reconstructed
   kernels is the actual odd division polynomial. Its squarefreeness forces
   distinct subgroups; actual rank-two torsion and cardinality force a
   bijection onto every order-ell subgroup. Eta injectivity and fiber
   separability follow. The complete source splitting and complex root of
   unity are constructed, not supplied:
   [42-endpoint product/bijection receipt](benchmarks/sea-kernel-norm-audit.json),
   [7-endpoint complete-fiber receipt](benchmarks/sea-complete-fiber-audit.json).
   Seven pairs use 2 GiB; seven use 3 GiB after actual 2 GiB exits.
   The inverse labeling is now transported onto the actual base-changed
   curve. It intertwines the source-root permutation with the real torsion
   Frobenius, and yields the actual eta norm indexed by projective torsion
   directions. The curve's ellipticity and a torsion basis are derived:
   [10-endpoint Frobenius/source-order receipt](benchmarks/sea-actual-eta-frobenius-audit.json).
   Literal and cached native source-array order returns retain the original
   curve trace. Square canonical scaling preserves that trace; nonsquare
   scaling negates it by an actual paired-point-count proof. The companion
   scan preserves both signs, including all proper-suborder checks:
   [6-endpoint sign/original-curve receipt](benchmarks/sea-original-atkin-sign-audit.json).
   The final theorem needs no supplied norm, equivariance, matrix, basis,
   abstract order/gcd checks or trace-sign premise. Its upstream inputs
   still include the actual cell/fiber denotation and a nonzero denominator
   norm. This last finite-field condition is **additional to squarefree and
   equal-degree checks**; it is not inferred from them. The generated-row
   and whole-quotient unit programs below now supply those two inputs
   internally. Atkin rejects zero-denominator fibers to exact fallback.
   Exceptional finite-field Elkies targets keep parent 16 open.
   (iii) **Default integer Newton division gate closed 2026-10-23.**
   The ordinary eta conjugates are a cyclic resultant over
   `PowerSeries Int`. Phase decomposition, actual conjugate rotation and
   the exceptional series give the full integral norm and its exact
   remainder-class support. Removing the common phase gives the source's
   `floor(i*v/ell)` weights and carry shifts. Its filtered power sums are
   the literal retained Python/C# target cells. Newton's identities now
   descend to an integer coefficient identity, so
   `SEAEtaIntegerSource59.integer_source_prefix_complete` proves the base
   row and every retained checked division. The final theorem constructs
   its own complex root of unity. A valid computed prefix always extends
   through `valid_prefix_next_cell_accepts`, with no supplied successful
   generation or exact-division premise. All parameters/precision are
   general, rather than a family of numerical coefficient certificates:
   [25-endpoint integral norm receipt](benchmarks/sea-integer-series-norm-audit.json),
   [23-endpoint source receipt](benchmarks/sea-integer-newton-source-audit.json).
   All eleven pairs pass at 2 GiB. The subsequent generator integration is
   also closed: j extraction, every retained residual (including the literal
   finite binary j-series calculation), the polynomial-first integer Newton
   divisions and coefficient windows, row reversal/trimming and modular
   Horner specialization all agree. Both the field and integer generator
   modes denote the actual universal fiber, without successful-construction
   premises. `SEAGeneratedAtkinTrace59` consumes those actual arrays in the
   fast cached degree return and retains the original curve trace on the
   stated nonzero-denominator domain:
   [29-endpoint generator receipt](benchmarks/sea-integer-generator-audit.json).
   Six of the seven new pairs use 2 GiB; the composed Atkin pair uses 3 GiB
   after an actual 2 GiB failure. The full nested integer relation equals
   the localized norm **as a polynomial**, before specializing j, so all
   modular partials survive reduction. Linear/quadratic source-gcd root
   selection retains both discriminant signs and the repeated-root case;
   selected roots belong to the actual generated fiber:
   [15-endpoint polynomial/root receipt](benchmarks/sea-generated-polynomial-root-audit.json).
   The square-root law used by those root theorems is now derived from the
   actual manual algorithm as described next; the exceptional target's
   finite-field identification remains separate.
   (iv) **Exceptional finite-field proposal integration remains open.**
   The `dj=0` fourth-weight formula has now been corrected in both hosts
   and proved analytically, including actual generated quotient a4; all
   eleven endpoints pass at 2 GiB. See the
   [derivation and counterexample](SEA_DJ_ZERO_CORRECTION.md). Its finite-
   field specialization and native target-branch integration remain open.
   The manual square-root subgate is now closed algorithmically: repeated
   halving, Euler rejection, the 3-mod-4 shortcut, bounded nonresidue scan,
   literal inner squaring search, every Tonelli update and canonical sign
   are proved. Nonsquares return no root exactly; once a nonresidue is
   found, the inner and outer order searches cannot fail and at most
   `exponent-1` updates return a verified root. The only slow-path error is
   explicit nonresidue-budget exhaustion, which the host sends to fallback.
   Both B signs cover the true sixth weight under its actual discriminant
   identity, including zero and repeated signs. That identity still needs
   composition with the exceptional finite-field target; it is not supplied
   by root enumeration. All 39 endpoints pass at 2 GiB:
   [manual root/sign receipt](benchmarks/sea-manual-square-root-audit.json).
   Both actual hosts match exhaustive root maps on 17,398 cases, including
   3,952 deliberate budget exhaustions:
   [host receipt](benchmarks/sea-square-root-host-routes.json).
   Parent 16 stays open.
4. **17a: signed kernel geometry (closed).** Rational kernels, including
   those without rational generators, give the signed eigenvalue/trace law;
   the checked accepted retry identifies a genuine descended-target quotient.
5. **17b: eta proposal and source return (open).** Literal generic complex
   target/recovery, direct-convolution/ODE agreement and the zero-j-partial
   analytic subgates are closed. An accepted prime-field eta root now gives
   the complete rational kernel, nonzero signed eigenvalue, actual trace
   and separable base-field quotient on the canonical curve:
   [7-endpoint receipt](benchmarks/sea-accepted-rational-kernel-audit.json).
   Rational polynomial unscaling transports the actual kernel back to the
   **original** curve even for a nonsquare scale; the actual original trace
   is then recovered with its own signed Frobenius eigenvalue. The final
   theorem uses the explicit prime specialization and constructed complex
   root of unity, with no supplied geometric/analytic witness:
   [11-endpoint receipt](benchmarks/sea-original-curve-kernel-audit.json).
   **Direct original-host reconstruction and inverse acceptance are now
   closed.** The complete ODE rows, logarithm, exponential, descending
   subtraction and kernel polynomial have exact scale covariance. The
   direct original program equals the unscaled canonical polynomial.
   Native guards are equivalent to compiled inverse acceptance; the
   canonical guards and all source/numeric inverse premises are derived.
   `SEAOriginalAcceptedSource59.accepted_literal_original_trace` therefore
   obtains the actual direct kernel and original signed trace from the
   actual eta root and original proposal acceptance alone, under the
   ordinary prime/curve inputs. No canonical-success, supplied subgroup,
   supplied target or analytic witness remains. The
   [29-endpoint receipt](benchmarks/sea-direct-original-source-audit.json)
   pins sixteen source/audit files; three modules use 2 GiB and five use
   3 GiB after measured 2 GiB memory-limit exits. The corresponding
   [364-case host receipt](benchmarks/sea-kernel-scale-parity.json) checks
   both real Python/C# kernel programs, coefficient and substitution
   covariance, nonsquare/zero scales, zero source/target parameters and
   small/published fields.
   The direct kernel now also derives the initial torsion-factor,
   squarefree and cubic-coprime guards. Its canonical low-first array's
   **literal derivative and cubic gcd checks return `[1]`**; the actual
   reified kernel constructs a valid normalized split/compare context
   for either host model. No supplied gcd success, inverse receipt or
   polynomial encoding remains in that final context endpoint:
   [7-endpoint receipt](benchmarks/sea-initial-source-checks-audit.json).
   Both composed modules pass at 3 GiB after measured 2 GiB failures.
   **Accepted signed retry and budget are now closed.** Geometric
   vanishing is reflected to the literal reduced pair zero, with both
   signs on unsigned components and a proved constant-pair invariant on
   signed components. A failed scan exposes its first rejected kernel
   and all earlier additions; genuine cyclic closure rules that exit
   out. Every completed scan has exactly one signed match, and every
   valid split child returns the same eigenvalue of the original subgroup.
   The literal retry therefore completes and gives the actual trace in
   at most `4d-1` component attempts, including internal failed scans.
   `SEAReconstructedBounded59.accepted_literal_retry_bounded` composes
   the original native program and derived context without a returned
   scalar, completed scan, supplied subgroup, leaf or callback premise:
   [completion audit](benchmarks/sea-retry-completion-audit.json),
   [budget audit](benchmarks/sea-retry-budget-audit.json).
   Seven modules use 2 GiB; five use 3 GiB after actual 2 GiB exits.
   Root/data generation, arbitrary modular partials, and manual
   square-root/B-sign enumeration are now proved above. Still finish full
   accepted/rejected control flow and actual exceptional finite-field
   target identification. The prior 36 full fast
   SEA executions and 245 focused Python tests remain unchanged-source
   regression evidence. Parent 17 stays open.
   **Regular signed analytic target is now closed.** The 40-endpoint
   [regular-target audit](benchmarks/sea-regular-target-audit.json) proves
   the actual fourth-weight quotient at `dj=0` and a signed sixth-weight
   quotient without a dual-partial or target-form inverse. Canonical
   normalization makes its derivative rational in eta and j. All seven
   source/audit pairs pass at 2 GiB. The literal program identification,
   finite-field kernel/discriminant transfer and controller composition
   remain open; see [the formulas and exact scope](SEA_REGULAR_TARGET.md).
   **Exceptional finite-field geometry and direct regular retry now close
   that mathematical gap.** The additional 66 endpoints in the
   [kernel](benchmarks/sea-regular-kernel-audit.json) and
   [original-curve/retry](benchmarks/sea-regular-original-audit.json)
   receipts identify the literal regular program, transfer its division,
   scalar-closure and discriminant identities, derive a cyclic kernel at
   every accepted specialized root, and transport the direct ODE kernel
   back to the original curve. Both hosts now use the signed regular
   proposal, retaining the dual/two-sign program as a checked reference.
   The reference either includes the true signed target or explicitly
   exhausts its finite square-root budget. The regular native route needs
   no target square root. The complete regular signed retry derives every
   initial gcd check and returns the true eigenvalue within `4d-1` attempts.
   Fresh checks cover 494 regular-target cases (six zero-j-partial targets),
   36 complete counts, 364 scaling cases, 1,350 generic programs, 96 whole
   fibers and 17,398 manual-root cases. Row 16 is closed. Row 17 still needs
   the literal selected-root list and checked-denominator return composed
   with this retry; row 19 still needs the entire fast controller.
   **The selected-root and return composition is now closed too.** The
   [17-endpoint source-return receipt](benchmarks/sea-selected-root-return-audit.json)
   proves the actual generated linear/quadratic selector, exact inverse
   rejection, source-context construction, computed signed scan and
   first-return aggregation. A field guard has no assumed success law:
   `checkedValue = none` is equivalent to a failed original inverse guard.
   Unsupported degree, nonsquare and finite square-root exhaustion yield
   an empty candidate list. The regular target itself needs no square root.
   Every returned trace is actual; an empty return hands off explicitly to
   the counting controller. Parent 17 is closed; 19 is the sole remaining
   Challenge 59 row.
6. **18: guarded fast Atkin integration (closed).**
   `SEAOriginalAtkinTrace59.original_fast_order_retains_actual_trace`
   composes the complete actual eta geometry, cached literal source order,
   and original-curve trace/sign handoff on the explicit nonzero
   denominator-norm domain. Nonsplit roots need no rational generators.
   `SEAGeneratedAtkinTrace59.generated_fast_order_retains_actual_trace`
   now supplies the actual generated/serialized rows internally, for either
   integer or field generation. Both hosts now require every generic
   proposal inverse to be a unit in the whole eta quotient. This is a
   manual Euclidean/Bezout check, not a factorization or Schoof observation.
   `SEAQuotientNormDomain59` derives the exact nonzero denominator norm at
   every geometric root from its successful execution. The final
   `SEAUnitGuardedAtkin59.guarded_degree_retains_actual_trace` consumes one
   guarded return and retains the original curve trace. Zero-denominator
   fibers cannot pass; rejected fibers take exact fallback. All 13 endpoints
   pass in four pairs, with pure algebra at 2 GiB and two composed pairs at
   3 GiB after actual 2 GiB exits. Both actual hosts pass 1,350 proposal
   programs, 96 quotient domains and 36 complete fast executions. The new
   regression injects an irreducible equal-degree fiber whose zero
   j-partial makes the unit guard reject, so the old degree check cannot
   bypass this boundary. See [the derivation](SEA_UNIT_DOMAIN.md).
7. **19: fast-controller integration (open, depends on 17b and 18).**
   Instantiate per-prime soundness, ordinary witness, cache, matching, CRT
   and finite completion for the explicitly selected fast route. Compare
   small, 31-bit and published curves with independent Schoof. Certifying
   each observation by Schoof does not discharge this fast-route theorem.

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
