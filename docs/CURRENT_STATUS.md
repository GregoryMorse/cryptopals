# Cryptopals 1–66: live closure ledger

**Reconciled 2026-12-10.** This is the authoritative current status. Older dated checkpoints and hash-pinned JSON receipts record what had been checked *at their dates*; their former “next” labels do not define today's queue.

## What the counts mean

| Measure | Current value | Boundary |
| --- | ---: | --- |
| Challenge results accepted in Lean | **63/66** | Challenges **1–46 and 49–65**, on each theorem's stated domain and source law. “Accepted” is a scoped mathematical/algorithmic result, not a proof of every Python/C# execution or physical random source. |
| Challenge results open | **3/66** | **47, 48, 66**. None is deferred. 47 and 48 share F07, but each still needs its own accepted result. |
| Contiguous accepted prefix | **1–46** | F07 is the first open gate in numerical order. |
| Late-results dashboard | **6/7** | 60–65 are accepted on their stated domains; 66 is open. This is a subset of the 63, not an additional seven tasks. |
| Ranked first-seven finish dashboard | **6/7** | F20, F19, F18, F15, F16 and F17 have checked scoped results; joint F07 (47–48) is open. This is a different dashboard from challenges 60–66. |
| Full end-to-end release | **Open** | F07, F21 and F22–F28, including native source review and a fresh combined Lean build, are not jointly accepted. |

**Remaining count:** three challenge results are open. They have **four** acceptance tests (F07-B, F07-C, F21-A, F21-B), followed by **seven** cross-challenge/release gates (F22–F28): **11 open gates total**. This is a gate count, not 11 missing challenge proofs or a time estimate. F07-A is a checked component. The only other specifically named mathematical extension, an unconditional RC4 population theorem, is optional research; Challenge 56 is accepted **conditionally**, not unconditionally.

The 57-row [challenge mathematics receipt](benchmarks/challenge-mathematics-1-66.json), [probability receipt](benchmarks/mathematical-probability-ledger.json) and [research reconciliation receipt](benchmarks/research-ledger-reconciliation.json) are **frozen historical snapshots through challenge 59**. They still correctly report 57 accepted and nine then-open rows. They must not be used as live 66-row status or silently edited, because their source hashes and receipt provenance belong to that checkpoint. The older [round allocation](benchmarks/mathematics-finish-rounds.json) and [work-unit register](benchmarks/pure-math-work-unit-status.json) are also dated planning artifacts, not live counts. The later scoped receipts account for 60–65. A new clean all-66 build has not yet been published.

## Exact open challenge gates

**F07-A checked, 2026-12-10:** [The public-input route receipt](benchmarks/padding-public-selected-route48-proofs.json) checks a **computable** Lean readout taking ciphertext, exponent, modulus, an observed prefix callback and source words. Under the modeled honest two-prime decryption service, its public selector and callback equal the earlier message-indexed model, and that model's complete finite-source `≤ 2^-128` result transfers. Five exact theorem names pass with only standard Lean axioms at `-M 2048`. This closes the **mathematical callback correspondence component**, not the practical work cap or Python/C# source mapping.

| ID | Already checked | Required before marking the challenge accepted |
| --- | --- | --- |
| **F07-B: 47–48 practical finish** | The public-input route now inherits the finite-source `≤ 2^-128` result. An adaptive prefix has a finite fuel and a three-exponentiation terminal readout; its exhaustive fallback is impractical. Counterexamples show that simple cardinality descent does not give a short controller bound. [Public route](benchmarks/padding-public-selected-route48-proofs.json) · [Terminal receipt](benchmarks/padding-public-terminal-controller47-proofs.json). | Prove a usable **whole-route** query, bit-operation and retained-state cap, including no-answer/exhaustion/fallback, on the adopted input domain. Either prove a stronger reachable-state invariant for the actual selector or adopt and verify a different bounded selector. Transport the entire `≤ 2^-128` wrong-or-missing bound to that *same* practical route. The current exhaustive fallback is not a practical closure. |
| **F07-C: 47–48 host correspondence** | Mathematical manual codec, modular arithmetic, and several source-shaped components are checked. | Match the final route to **both** Python and C# manual implementations: public inputs, oracle/service response, interval transition, factor selection, nonunit branch, terminal result, and all failure/work counters. Re-run paired native checks and exact-name/standard-axiom Lean audits. Do this after selecting the final practical route so the source map stays valid. |
| **F21-A: 66 reached-history source** | Pair encoding, counted good events, 123-stage ideal-tree conditional `≤ 2^-128` result/work and a state-dependent theorem with a sampler `live` event are checked. The curve-specific 4097-to-1 count is checked. The counted-event source equality and whole modeled bound follow from **conditional uniformity of the complete next source at positive-mass reached histories**. A new finite-product theorem establishes that conditional law for a **fixed prior-state fiber**, including the empty-fiber case. [Counted-source](benchmarks/fault66-curve-counted-source-law-proofs.json) · [conditional-source](benchmarks/fault66-curve-conditional-source-law-proofs.json) · [fixed-fiber proof](benchmarks/fault66-fixed-prior-uniform-next-proofs.json). | Identify every actually reached adaptive history with the appropriate prior-state fiber, including shared prior-output dependence, accepted tables and sampler abort; discharge measurability and good-child inclusion. State any ideal-function/OS sampling premise explicitly. A fixed-frame or marginal law alone is insufficient. |
| **F21-B: 66 actual route** | Separate signed/offline and fixed 32-bit routes have scoped proofs. | Show the Python/C# 125-bit observations, bounded loops, stopping rule and all terminal branches are covered by the reached-history Lean model; join the source law, complete wrong-or-missing event and finite work cap; then audit exact theorem names and axioms. A complete bounded 125-bit host run/receipt is still missing. |

The table has **four open acceptance tests for three open challenges**; F07-A is a checked component. The previous “15 rounds” are organizing categories, not 15 unproved whole results. The actual SHA/OS behavior in 66 and the physical source behavior elsewhere are not consequences of the ideal-source Lean theorems; where needed they must remain displayed premises or receive separate evidence. [Detailed F07 history and counterexamples](MATHEMATICS_FINISH_ROUNDS.md#f07) · [66 work queue](MATH_60_66_PRIORITY.md).

**F21-A deterministic trace advance, 2026-12-10:** The checked Lean chain opens a counted good accepted-table/full-function pair, proves that its selected scalar is the host sampler's first accepted scalar, and proves that its index is a stopping choice. For every strict prefix of the constructed bounded host trace, a counted good pair gives an actual successful next child. The [exact-name receipt](benchmarks/fault66-constructed-good-child-proofs.json) records source pins and the standard-axiom audit. This is a **per-run implication**. It does not identify an actual adaptive reached-history source fiber, establish the conditional distribution of the real source, or prove that the Python/C# 125-bit route is this constructed trace. F21-A, F21-B and challenge 66 remain open. The conditional source-law contract now requires a strict prefix, as the adaptive budget does.

**F21-A observed-state child, 2026-12-10:** [Three further exact-name checks](benchmarks/fault66-observed-state-good-prefix-proofs.json) prove successful-child membership for a counted good pair at a fixed frame and transfer it to the constructed trace at any run with the stated observed prior state. This is the pointwise good-child implication needed by the adaptive argument. The exact `curveCountedEvent` set-inclusion packaging exceeded Lean's kernel limit at 2 and 4 GiB; that interface still needs refactoring. Reached-history source identification, sampler abort, measurability and actual 125-bit host inclusion remain open. No challenge or gate count changed.

## Accepted results that still have explicit assumptions or fixed scope

| Challenge | Accepted claim and limit |
| --- | --- |
| **56 / RC4** | Under named, **unproved** uniform-key population moment hypothesis `H_RC4` and stated fresh-key sampling, Lean bounds calibration rejection plus wrong or absent cookie by `3·2^-130 < 2^-128`. A separate independent empirical test has a false-certification bound; its joint theorem conditions on test **passing** and does **not** bound test rejection. The cached sample supports `H_RC4` empirically but does not prove it. An unconditional RC4 population theorem is **optional research, not a current release blocker**. [Exact events](RC4_REMEDIATION.md). |
| **57** | Whole wrong-or-none bound `≤ 536114·2^-256 < 2^-128` under the explicit full-service tag-pair law. The manual/reference Python and C# routes passed four paired cases, and 148 source pins are recorded. Fixed SHA/HMAC collision resistance is not a theorem. [Source bridge](SUBGROUP57_HOST_CORRESPONDENCE.md). |
| **59 / Schoof and SEA bonus** | Both original-input curve-order routes have checked mathematical results and substantial finite cost bounds on their certified field/selector domains. Full paper/complexity attribution, original-route edge cases, host entropy and native-source release joins remain F23/final-audit work. [Counter scope](CURVE_COUNTER_COMPLEXITY_WORK.md). |
| **60** | Complete conditional result under its explicit finite uniform KDF/MAC collision laws. This does not certify fixed SHA/HMAC or native source correspondence. [Whole-result receipt](benchmarks/twist60-whole-math-proofs.json). |
| **61–62** | Accepted **fixed-source** routes. Challenge 62 checks the deterministic generated 20-signature fixture, total reducer and extractor with zero failure on that route. Fresh-source variants would be separate claims, not prerequisites for accepting these fixed routes. [Late queue](MATH_60_66_PRIORITY.md). |

Other accepted rows also retain their displayed admission, ranking, oracle, entropy, or ideal-function premises in their exact receipts. No finite empirical sample proves a fixed deterministic cryptographic function has an ideal distribution. The release audit must preserve these assumptions rather than promote a conditional result to an unconditional one.

## Remaining cross-challenge and release gates

| Gate | Exact remaining deliverable |
| --- | --- |
| **F15–F20 receipts** | Register the already checked late scoped results in the ordered final acceptance evidence, preserving their fixed-source and conditional limits. These are release records, not six new theorem gaps. |
| **F22 — papers and errata** | Resolve the named primary-edition gaps (including Naito English/ICISC and P18 raw editions), Wang/Naito `P20-T1`–`P20-T4`, and the challenge-text/mathematical matches listed in [the errata audit](ERRATA_EVIDENCE.md); reconcile the 43-paper/256-clause local map with the final challenge/source-law inventory. Inventory counts alone do not prove every citation. |
| **F23 — curve-order scope and cost** | Reconcile Schoof/SEA original-route domains and A6e.2 complexity, any accepted small-field/composite edge route, host entropy, native counter/source mapping, and the final measured build forecast. Keep theorem-proved bounds separate from native and source premises. |
| **F24 — inventory** | Freeze the complete source and exact-name inventory and serial build registration. The 17,687-name candidate inventory is provisional. |
| **F25 — transport and premises** | Check a clean checkout, all admitted source-law/algorithmic premises, standard-axiom boundaries, and frozen preflight inputs. |
| **F26 — combined Lean build** | Publish one fresh Lean **4.35.0-rc3** source/name/standard-axiom build of the adopted 1–66 routes. Historical component receipts do not substitute for it. Report actual memory caps and peak; 2 GiB is a preference, not a theorem gate. |
| **F27 — native/reproduction audit** | Re-run adopted Python and C# manual/reference routes and check their source correspondence where not yet accepted. Reproduce pinned arithmetic/computational evidence separately from Lean claims. |
| **F28 — final handoff** | Reconcile every live ledger, receipt, assumption and limitation against the combined build. This 2026-12-10 status update does **not** close F28. |

## Easiest-first work order

1. **F21-A:** finish the reached-history finite-source certificate and spell out any ideal-source premise.
2. **F21-B:** map 66's 125-bit host route to that certificate and accept 66 if the full event/work audit passes.
3. **F07-B:** establish a practical bounded selector/finish and its full `2^-128` event. This is the largest known theorem/algorithm gap.
4. **F07-C:** bind the final practical route to both hosts and accept 47 and 48 separately.
5. **F22–F28:** close research, source and release gates in dependency order. Begin independent paper/inventory preparation whenever it does not depend on the final challenge route.

The order is a **progress queue**, not a claim that the listed tasks have equal size. F07-B has no defensible short estimate until a practical route is established. Challenge 66 and F07 can use explicit model hypotheses where justified; the hypotheses must appear in the final theorem and release notes. The end-to-end project is **not yet closed**.
