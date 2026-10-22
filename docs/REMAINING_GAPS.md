# Remaining work, in challenge order

Checkpoint: 2026-10-22. This is the execution queue for the full Python/C#,
Lean 4.35.0-rc3, research, and `2^-128` objective. A **round** addresses one
named gap and ends with a commit, focused host checks, a `-M 2048` Lean build
where feasible, and a `#print axioms` audit. An empirical fixture is evidence
for that fixture, not a general probability theorem. Work in the order below;
do not treat an optional fast path as the proof of a certified fallback.
There are **53 rows: 7 closed, 4 superseded, and 42 open** at this checkpoint.
The next open row is **03c.2b · 32**. The full-stream SHA-256 fixture replay
is not a Lean exit gate: it would spend days checking deterministic test data.
The agreed gate is a Lean probability theorem for the implemented random-noise
configuration, plus algorithm-level Python/C# refinement to that model rather
than literal AST/compiler verification. The fixed transcript remains
cross-language regression evidence.

The ordered audit treats Challenges 1–54 as complete under its stated
mathematical proof scope **except** the open refinements below. Challenges
55–66 all still have at least one open round. This is the concise map; the
table below gives the exact exit test for each round.

| Challenge or gate | Open rounds | Outstanding work |
|---|---:|---|
| 32 | 2 | Adaptive bounded-sampler noise law and operational failure-event refinement. |
| 39 | 1 | Fresh RSA prime-search exhaustion tail. |
| 47–48 | 2 | Two complete padding-oracle transcript refinements. |
| 55–56 | 4 | Wang/Naito source and retry refinement; RC4 collection and explicit population-hypothesis budget. |
| 57–58 | 2 | Subgroup and kangaroo/BSGS host refinements. |
| 59 Schoof/SEA | 7 | Three Schoof source/certificate rounds and four separate SEA rounds. |
| 60–63 | 9 | Curve attack, duplicate-key, lattice, and polynomial-factorization refinements. |
| 64–66 | 10 | GCM attacks, fault oracle and historical PARIS256 research route. |
| Repository and release | 5 | Four generated/full Lean audit rounds and one final cross-language/research release gate. |
| **Total** | **42** | **Next: 03c.2b, Challenge 32 source-noise coupling.** |

The [ordered audit](ORDERED_AUDIT.md) records Challenges 1–54 as complete
under its *agreed mathematical proof scope*. That is narrower than a claim
about arbitrary English plaintexts, arbitrary compressors, noisy Internet
timing, uniqueness from insufficient observations, or compiler correctness.
Those impossible or out-of-scope universal claims are not reopened as false
theorems: Challenges 6, 19–20, 22, 24, 38, 50–51, and 53–54 use fixed
challenge inputs, explicit signal/coverage premises, or complete candidate
sets. The earlier audit itself identifies the actionable exceptions below.
The last full repository-wide axiom gate is **not** green: the current
inventory is 30,380 public theorems, 15,344 statically listed and 15,036
requiring 114 generated batches. The latter are present in Lean source, not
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
| 03c.2b · 32 | **Open: dynamic source coupling and score law.** [`Timing32SourceCursors.lean`](../lean/Timing32SourceCursors.lean) proves source-shaped bounds and early/final cursors; [`Timing32SourceDistribution.lean`](../lean/Timing32SourceDistribution.lean) bounds all 26,219,502 potential sampler rejections below `2^-129` under independent uniform OS words. [`Timing32SourcePair.lean`](../lean/Timing32SourcePair.lean) connects each jitter/outlier quadruple and `-3` drift to the exact finite tail events. [`Timing32PairBridge.lean`](../lean/Timing32PairBridge.lean) gives a typed four-draw atom equivalent to the 23,109,776,361-element finite pair space and proves its exact lower and upper event probabilities. [`Timing32SourceAtomLaw.lean`](../lean/Timing32SourceAtomLaw.lean) maps the actual four accepted source coordinates bijectively to that atom and proves each fixed source comparison has those exact probabilities; its tail-predicate identities are proved in the pair bridge. [`Timing32SourceProduct.lean`](../lean/Timing32SourceProduct.lean) proves the ideal dependent product law and independent marginals, including all 1,025 rounds for **any fixed candidate slot sequence**. [`Timing32SourceRoundAtoms.lean`](../lean/Timing32SourceRoundAtoms.lean) transports that joint dependent product law to a uniform 1,025-atom table for every fixed slot sequence, and proves the round atoms independent. [`Timing32ShuffleUniform.lean`](../lean/Timing32ShuffleUniform.lean) and [`Timing32SourceOrder.lean`](../lean/Timing32SourceOrder.lean) prove every realized Fisher–Yates order preserves uniform candidate-event probabilities, without assuming uniform permutations. [`Timing32SourceStreams.lean`](../lean/Timing32SourceStreams.lean) proves the full uniform noise and shuffle marginals, their independence, and their joint product law. [`Timing32SourcePrefix.lean`](../lean/Timing32SourcePrefix.lean) includes any consumed-prefix sampler fault in the full-schedule event and transfers its `<2^-129` bound. Python/C# reference and manual routes trace early/final stops and actual shuffle/jitter/outlier rejection. Remaining: derive the 5,120 candidate-score Bernoulli laws after mixing over the independent random order, and refine all host control-flow branches to the cursor model. The 32-bit, 256-attempt proof is for fixture/reference routes, not this failure budget. |
| 03c.3 · 32 | **Open: operational failure refinement.** Prove that every wrong-answer or no-answer execution is contained in the union of the 5,120 lower/upper majority events and sampler exhaustion. Compose the source-law bounds with the already proved exact-verifier soundness, median/tag recovery, 10,496,001-query cap and generic `2^-128` union theorem. State the guarantee only for the virtual timing-law configuration, not arbitrary HTTP latency. |
| 04 · 39 | Close the bounded RSA prime-search exhaustion tail using the actual candidate sampler, key sizes, and cap; combine it with the already proved Miller–Rabin false-prime union bound. Keep the deterministic fixed-key challenge result separate from fresh-key generation. |
| 05 · 47 | Refine the 223-round fixed RSA padding-oracle search/merge transcript to Lean's interval algorithm and check each oracle decision and stopping condition. The general mathematical interval proof already exists; the concrete execution is presently runtime evidence. |
| 06 · 48 | Certify the full 768-bit fixed search transcript and termination/answer in Lean, including the optimized oracle-query path. State a general query bound only under premises the implemented oracle actually satisfies. |
| 07 · 55 | Refine one arbitrary 16-word Python/C# Wang–Naito modifier attempt to [`MD4WangSourceSuccess55.lean`](../lean/MD4WangSourceSuccess55.lean): every skip, guard, correction and rejection must match. The existing 644 three-way parity inputs are regression evidence, not this proof. |
| 08 · 55 | Refine the finite retry loop, all-zero fallback, MD4 byte encoding and final two-digest verifier to [`MD4WangTotalSearch55.lean`](../lean/MD4WangTotalSearch55.lean). The modeled fallback already proves zero exhaustion for every finite random prefix; an actual per-attempt Wang probability is **not** required for that operational guarantee. Reconcile the stale Challenge 55 row in the ordered audit and the Wang/Naito errata. |
| 09 · 56 | Refine the actual Python/C# fresh-key collection, histogram arrays, first-maximum selection, integer margin guards, cookie XOR and rejection path to the conditional Lean total-search theorem. Check the complete cached fresh-calibration/attack/validation receipts. |
| 10 · 56 | Publish the exact `H_RC4` uniform-key population-moment hypothesis and the complete wrong-answer **plus calibration-rejection/exhaustion** allocation at `≤2^-128`, with source keys, sample count and finite-resource assumptions explicit. The user has accepted this as a *hypothesis*, not an axiom or a proved RC4 law; a cached empirical pass cannot discharge it. No exhaustive keyspace run is scheduled. |
| 11 · 57 | Connect exact subgroup order, finite MAC scan, CRT and scalar verification to the manual host loops and byte/tag representation. Retain the explicit ideal-HMAC assumption for the `<2^-128` tag-collision budget; mathematical scan exhaustion is already zero under distinct tags. |
| 12 · 58 | Refine the host's capped kangaroo, deterministic BSGS completion, first-match table, CRT and final group check to the Lean model. Verify the stated walk/table limits and the ideal-tag union budget; a timeout or memory allocation must count as exhaustion. |
| 13 · 59 | Close the memoized Python/C# division-polynomial recurrence and torsion-ring arithmetic refinement to the existing Schoof polynomial theorems, including exceptional points and quotient reduction. |
| 14 · 59 | Derive the actual selected odd-prime Frobenius trace residues from the executable Schoof scans, rather than accepting scan results as premises; audit every prime used by the certified route. |
| 15 · 59 | Compose those residues with CRT/Hasse uniqueness, the independent report verifier and the published four 128-bit order certificates. Record time and memory for computation from coefficients alone; the independent certificates are not evidence that the counter executed within a claimed bound. |
| 16 · 59 SEA | Prove the general-prime finite-field eta-fiber roots, their distinctness, Frobenius action, and identification with actual cyclic-kernel isogenies. The level-three case and several analytic/finite-field bridges exist; the general-prime quotient-equation identification remains open. |
| 17 · 59 SEA | Discharge the Elkies eigenvalue/trace branch from that genuine isogeny and the checked host modular data, including exceptional fibers and denominator guards. |
| 18 · 59 SEA | Discharge the Atkin factor-degree/Frobenius-order branch from the genuine finite-field fiber, including nonsplit and exceptional cases; prove its returned trace set contains the actual trace. |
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
| 39.3 · repository | Complete generated axiom batches 86–113 with the same memory and axiom rules. Generated files are not proof receipts until Lean actually exits successfully. |
| 39.4 · repository | Run `python scripts/check_proofs.py` without a resumed start index and obtain a green complete Lake/static/generated gate. Recheck the full `sorry`/`admit`/custom-`axiom` scan and update the inventory from that command's output. |
| 40 · release | Run all Python tests, all C# challenge checks, the complete Lean build/audit and cross-language official/parity fixtures. Reconcile [research papers](RESEARCH_PAPERS.md), [reliability](RELIABILITY.md), [Cryptopals errata](CRYPTOPALS_ERRATA.md), Wang/Naito errata and each set guide; add and run an actual GitHub gate before claiming remote validation. |

The pinned Challenge 32 block certificates are retained as bounded regression
checks. `python scripts/check_timing32_blocks.py` verifies their host
values and Lake registrations; `--certify` repeats a focused Lean
kernel and axiom check. Further bulk `--extend` runs are not part of
the ordered proof gate.

After each round, mark its row closed only when its exact gate has evidence; if a
paper premise cannot be proved, record it as a named hypothesis with a
conditional conclusion, or keep the round open. The `2^-128` target includes
wrong answers **and** no answer within the advertised budget. The optional
SEA/PARIS256 work is included because the requested maximal solution covers
both; the certified Schoof route and the official Challenge 66 oracle remain
independently shippable while their separate research routes are open.
