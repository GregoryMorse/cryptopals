# Which mathematical claims the 43 paper entries support

[Current project status](CURRENT_STATUS.md#work-units-inside-the-open-gates) · [Paper index](PAPER_SCOPE_ALL_43.md) · [Edition evidence](ERRATA_EVIDENCE.md) · [Check receipt](benchmarks/paper-domain-review.json)

Each row links to one theorem in the registered group. Its statement is the authority for that theorem. The sentence summarizes the group, which can include several distinct results. Use `python scripts/check_paper_domains.py show P21-11` to see the registered domain, law, cost units, primary locator and all supporting declarations for one row. Run `python scripts/check_paper_domains.py verify` to check the links and pins for the entire table.

The review supersedes inherited summaries in the [historical map](benchmarks/paper-scope-all-43.json) for interpretation. The map remains intact for provenance. A checked link establishes the identity of a declaration. The scope judgments below are editorial. Only the Lean proofs establish the mathematics. A proof about a modeled program or an isolated input does not establish a general claim about the host languages, physical entropy, elapsed time or the authors’ intended wording.

## Decisions that affect the final verdict

- **47 and 48 remain open.** P13.4 takes a completed trace as input. P13.5 and P13.6 exhibit two such traces. Neither proves a practical bound on completion over the full domain. See the [live F07 requirements](CURRENT_STATUS.md#work-units-inside-the-open-gates).
- **55 uses a deterministic result.** P19-05 and P20-19/20 are separate probability and expectation arguments. Their stepwise assumptions are unnecessary for P20-21.
- **56 is conditional.** P21-11 charges both rejection and an incorrect or missing answer. P21-12 and P21-13 support the empirical case. Neither proves the uniform-key population law. P22–P24 do not remove that premise.
- **59 separates counting from admission.** P29-07 is a statement on an already admissible smooth prime-field domain. The [paired admission result](benchmarks/curve-paired-admission59-proofs.json) has its own source assumptions.
- **61 uses different algebraic domains.** The inherited P32 prime-field module description cannot be carried across P32-04 through P32-07. In particular P32-04 only needs a monoid for the local transfer, and P32-06 quantifies over natural numbers.
- **62 separates the instance from the general theory.** P34-04 checks one reduction, P34-06 rules out one proposed sufficient gap on that instance, and P35-01 is only a numerical comparison. P36 bounds reduction work and quality under the individual rank, coefficient and parameter hypotheses.
- **66 has distinct models.** P41-14 and P41-15 use the adaptive `AlongLaw` hypothesis on the signed P-256 model. The [accepted 123-stage result](benchmarks/challenge66-scoped-result.json) covers each scalar in `[2^124, challenge60Order)` with its corresponding public point. The bound includes both kinds of exhaustion and terminal failure under independent uniform raw words and a uniformly sampled finite output function. The fixed SHA-256 and OS source laws are unproved. A primitive-pair rate cannot replace either source law.

## Limits of the citations

P1–P15 used one repeated implementation summary per paper across 62 rows. P1–P15 and P21–P24 together have 82 generic cost fields. No additional complexity bound is inferred from those fields. Costs below count the units named in the statements. P18-5 and P18-6 share declarations with P18-7. Their deterministic budget and inclusion conclusions do not include P18-7’s probabilistic conclusion.

P16–P18 have edition-level section lists for 19 rows. Exact clause locations remain **unverified**. The other 237 rows retain locators, which alone cannot establish attribution. The raw P18 edition, Naito English and ICISC editions, `P20-T1` through `P20-T4` and the public wording of the proposed challenge corrections remain **unverified** where primary evidence is missing. See [the edition-by-edition dispositions](ERRATA_EVIDENCE.md). No claim of whole-paper coverage or final release validation is made here.

## P1 — Vaudenay: CBC padding oracle

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P1.1 | Complete blocks have an exact recovery and query bound given the known IV and a stable, exact padding predicate. | [`cbc_recovery_with_queries`](../lean/PaddingOracleQueryBound.lean#L92) |

## P2 — Shannon: reuse of a secret pad

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P2.1 | Repeated masks cancel pointwise. Inferring a particular text from a score additionally requires a unique best candidate. | [`reused_stream_cancels`](../lean/Solution3_19.lean#L8) |
| P2.2 | Only positions shared by the truncated records contribute, with uniqueness required separately in each selected column. | [`recover_common_column_if_unique`](../lean/Solution3_20.lean#L38) |

## P3 — Matsumoto–Nishimura: MT19937

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P3.1 | The seeded recurrence implements the modeled next word. The reference value concerns one initial state. | [`next_output`](../lean/Solution3_21.lean#L66) |
| P3.2 | Inverting tempering and continuing a complete state window predicts the deterministic sequence. | [`clone_predicts_future`](../lean/Solution3_23.lean#L131) |
| P3.3 | Consecutive observations generated by the model satisfy the capture hypothesis used in the prediction theorem. | [`clone_predicts_after_observation`](../lean/MTCloneObservation.lean#L78) |
| P3.4 | A seed inside the finite time range appears among the matches. Colliding seeds can coexist. | [`timestamp_search_complete`](../lean/Solution3_22.lean#L31) |
| P3.5 | Suffix agreement characterizes the bounded 16-bit search. A positive token test witnesses existence only. | [`known_suffix_search_complete`](../lean/Solution3_24.lean#L43) |

## P4 — Merkle and Damgård: iterated hashing

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P4.1 | Block composition requires an aligned prefix with the displayed length padding. | [`forged_bytes_continue`](../lean/MerkleDamgard.lean#L114) |
| P4.2 | A finite list containing the actual prefix length includes a successful continuation. Acceptance need not identify the length. | [`successful_guess_included`](../lean/Solution4_29.lean#L14) |
| P4.3 | The second concrete hash satisfies the prefix identity. Its known-answer example is a separate fixed input. | [`actual_prefix_mac_extension`](../lean/Solution4_30.lean#L41) |

## P5 — Kocher: timing leakage

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P5.1 | Exact prefix observations give the ideal query cap for a 20-byte tag. Timing noise is absent from this model. | [`sha1_tag_ideal_query_cap`](../lean/Solution4_31.lean#L214) |
| P5.2 | The score gap strictly exceeds twice the error. The displayed one-attempt cap is 10,496,001 queries. | [`one_attempt_total_under_gap`](../lean/Solution4_32.lean#L318) |
| P5.3 | Independent uniform 192-bit words and the failure inclusion bound the union of score error and rejection below 2^-128. | [`source_wide_operational_failure_lt_2pow_128`](../lean/Timing32SourceWideBudget.lean#L121) |
| P5.4 | The modeled host decision adds a 20-byte length and stopping hypotheses. The source law remains explicit. | [`source_host_failure_lt_2pow_128`](../lean/Timing32SourceHost.lean#L104) |

## P6 — Diffie–Hellman

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P6.1 | Modular exponent composition proves agreement in the stated algebra. | [`shared_exponent`](../lean/Solution5_33.lean#L15) |
| P6.2 | The zero-base identity needs positive exponents. The zero exponent supplies an exception. | [`positive_exponent_is_necessary`](../lean/Solution5_34.lean#L27) |
| P6.3 | The minus-one case depends on both parities, alongside the separate zero and one cases. | [`all_parity_cases`](../lean/Solution5_35.lean#L57) |

## P7 — Lim–Lee: subgroup confinement

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P7.1 | The ideal-tag union bound counts 268,057 wrong comparisons. Exact recovery also needs the order and range hypotheses. | [`uniform_tag_collision_budget`](../lean/Solution8_57.lean#L60) |
| P7.2 | A modular inverse requires coprimality. Nonunits give the rejection branch. | [`inverse_correct`](../lean/SubgroupArithmetic57.lean#L60) |
| P7.3 | A compatible residue list representing the actual value recovers it within the uniqueness range. | [`run_recovers_actual`](../lean/SubgroupCrt57.lean#L251) |
| P7.4 | The finite scan has a comparison bound under the stated matching and separation hypotheses. | [`scan_completes_with_cost`](../lean/SubgroupSource57.lean#L136) |
| P7.5 | The twelve factor sizes sum to 268,069. This total includes one correct comparison per factor. | [`official_plan_comparison_budget`](../lean/SubgroupPlan57.lean#L91) |

## P8 — Wu: SRP

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P8.1 | Canonical encoding and the modeled participant equations yield identical proof values. | [`concrete_proof_agreement`](../lean/Solution5_36.lean#L120) |
| P8.2 | Multiples of the modulus are excluded by the stronger predicate. The exceptional equality uses the concrete weaker model. | [`hardened_rejects_multiples`](../lean/Solution5_37.lean#L29) |
| P8.3 | Inclusion of the actual password suffices for membership in a finite answer list. The list preserves collisions. | [`concrete_password_found`](../lean/Solution5_38.lean#L54) |

## P9 — Rivest–Shamir–Adleman: RSA

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P9.1 | The all-residue round trip uses distinct primes, canonical representatives and the computed exponent inverse. | [`computed_rsa_roundtrip`](../lean/RSAProductPrime.lean#L87) |
| P9.2 | Exponentiation respects multiplication modulo the specified modulus. | [`product_power`](../lean/ModularArithmetic.lean#L54) |
| P9.3 | Removing a multiplicative factor uses a unit, the original equation and the factor round trip. | [`recover`](../lean/Solution6_41.lean#L27) |

## P10 — Håstad: low-exponent broadcast

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P10.1 | Pairwise coprimality and a strict power bound give unique reconstruction. The numerical counterexample distinguishes two representatives. | [`official_reduction_erratum`](../lean/Solution5_40.lean#L136) |
| P10.2 | The computed integer root lies between consecutive cubes and agrees with the specified route. | [`cube_route_agrees`](../lean/IntegerNewtonRoot.lean#L125) |
| P10.3 | The Newton variant retains the same modulus and message bounds. | [`recover_broadcast_newton`](../lean/IntegerNewtonBroadcast.lean#L11) |

## P11 — Bleichenbacher's 2006 signature forgery

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P11.1 | The general conclusion is an interval bound for the ceiling cube under the displayed width hypotheses. | [`cube_forgery_window`](../lean/Solution6_42.lean#L35) |
| P11.2 | Two predicates differ on the designated digest and concrete geometry. | [`concrete_strict_rejected`](../lean/SignatureForgeryConcrete.lean#L64) |
| P11.3 | Neighboring cubes characterize the ceiling root independently of any message. | [`ceiling_eq_of_bounds`](../lean/IntegerNewtonRoot.lean#L164) |
| P11.4 | The computed witness satisfies the concrete range and separates the two acceptance predicates. | [`constructed_strict_rejected`](../lean/SignatureCubeConstruction.lean#L22) |

## P12 — Vaudenay: DSA/ECDSA parameter validation

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P12.1 | The zero-generator identity has a zero-exponent exception. Strict validation is a separate predicate. | [`zero_exponent_exception`](../lean/Solution6_45.lean#L51) |
| P12.2 | Two accepted examples do not imply universal acceptance. The other parameter choice has its own all-hash equation. | [`zero_not_universal`](../lean/DSAConcrete45.lean#L57) |

## P13 — Bleichenbacher 1998: complete PKCS#1 oracle

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P13.1 | Integer ceilings and quotient bounds describe one refinement. The finite search theorem retains a witness premise. | [`refinement_exact`](../lean/PaddingIntervals.lean#L27) |
| P13.2 | Raw interval membership is exact before normalization. | [`rawRefine_exact`](../lean/PaddingOracleHostRefine.lean#L44) |
| P13.3 | Normalized refinement preserves representation of the surviving finite set. | [`refine_represents`](../lean/PaddingOracleHostMerge.lean#L175) |
| P13.4 | A completed execution implies the result and supports query accounting. Completion itself is a premise. | [`completed_trace_recovers`](../lean/PaddingOracleSourceTrace.lean#L279) |
| P13.5 | One fixed instance has 223 steps and 81,474 queries. This gives no population upper bound for 47. | [`fixture_attack_completes`](../lean/PaddingOracleRsa47.lean#L109) |
| P13.6 | The original fixture has 737 steps and 124,074 queries. The [later certificate](benchmarks/padding-oracle-early-fixture48-proofs.json) has 735 steps and 124,069 queries. Neither gives a population upper bound for 48. | [`fixture_attack_completes_certified`](../lean/PaddingOracleRsa48.lean#L120) |
| P13.7 | Conformance places a representative in the initial interval. | [`conforming_initial_interval`](../lean/Solution6_47.lean#L8) |
| P13.8 | The inverse identity needs its arithmetic hypotheses. A concrete convex hull admits an extra point. | [`convex_hull_includes_false_candidate`](../lean/Solution6_48.lean#L42) |
| P13.9 | A represented singleton determines the value. The invariant alone gives no time to reach that singleton. | [`singleton_representation_recovers`](../lean/PaddingOracleHistory.lean#L94) |

## P14 — Bellare–Kilian–Rogaway: CBC-MAC

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P14.1 | Fold composition applies on the modeled block lists and specified initial state. | [`length_extension_reuses_tag`](../lean/Solution7_49.lean#L30) |
| P14.2 | The equalities depend on message geometry, initial state and alignment. The fixed-length security theorem is outside scope. | [`chosen_prefix_collision`](../lean/CBCMACFull.lean#L65) |
| P14.3 | Both tag computations use fixed source bytes and a concrete bridge. | [`forged_tag`](../lean/CBCMACConcrete50.lean#L33) |

## P15 — Kelsey and CRIME: compression leakage

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P15.1 | The finite cache range covers the modeled candidate positions. | [`cache_complete`](../lean/LZSSCache.lean#L72) |
| P15.2 | Match length is maximal in the specified window. | [`match_length_maximal`](../lean/LZSSMatch.lean#L92) |
| P15.3 | The first maximum fixes how ties are resolved. Complete input consumption is proved separately. | [`best_first_maximum`](../lean/LZSSProgram.lean#L64) |
| P15.4 | Tokens emitted by the model decode losslessly, including permitted overlapping copies. | [`generated_tokens_lossless`](../lean/LZSSDecoder.lean#L124) |
| P15.5 | Every finite byte list round-trips. The odd-stream rejection theorem concerns malformed encodings. | [`decompress_compress`](../lean/LZSSWire.lean#L91) |
| P15.6 | The modeled packed-key implementation also round-trips, with an explicit oldest-first convention. | [`native_compress_roundtrip`](../lean/LZSSInterfaces.lean#L143) |
| P15.7 | The collector returns the same winners as the reference for any finite list and strictly positive capacity. | [`collector_matches_reference`](../lean/CompressionMinima.lean#L205) |
| P15.8 | A ninth tied candidate can be lost when only eight are retained. | [`ninth_tied_candidate_lost`](../lean/CompressionRank.lean#L93) |
| P15.9 | The two score computations agree at the specified width. | [`score_routes_agree`](../lean/CompressionScore.lean#L119) |
| P15.10 | A checked prefix certificate implies recovery. The decision can reject an empty or tied result. | [`certificate_recovers`](../lean/CompressionBeam.lean#L254) |
| P15.11 | The modeled query cost is at most 33,800 times the count for the specified 65-letter alphabet and width eight. | [`actual_query_cap`](../lean/CompressionLengthModel.lean#L77) |
| P15.12 | The two modeled length channels succeed for this particular secret, alphabet and scoring rule. | [`wrong_or_none_impossible`](../lean/CompressionFinalRecovery.lean#L32) |

## P16 — Joux: multicollisions and cascading

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P16-1 | With injective output encoding, more distinct inputs than possible outputs guarantee a hit in the finite scan. | [`scan_total`](../lean/CollisionGeneratedSearch.lean#L45) |
| P16-2 | The generated binary chain realizes all 2^k ordered, equal-length choices with their common state. | [`source_materialization`](../lean/CollisionByteMessages.lean#L127) |
| P16-3 | Full-message scoring includes failed earlier levels in the deterministic finite model. | [`source_complete_work`](../lean/CollisionCascadePublic.lean#L108) |
| P16-4 | Shared-prefix evaluation retains the modeled answer and rules out failure on its domain. | [`whole_failure_impossible`](../lean/CollisionCascadeTree.lean#L304) |
| P16-5 | The complete cascade cost counts all modeled stages. Byte payload and logical records use separate units. | [`complete_cascade_program_bound`](../lean/CollisionConstructionCosts.lean#L56) |

## P17 — Kelsey–Schneier: expandable messages

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P17-1 | Every failed generated construction traces to a failed stage, including retries. | [`source_build_failure_origin`](../lean/CollisionRetryExpandable.lean#L292) |
| P17-2 | The descending weights and manual selector realize the permitted lengths with the same final state. | [`generated_expand_to`](../lean/CollisionExpandableSelection.lean#L76) |
| P17-3 | The target cache retains a last index and assembly requires a compatible hit of the specified width. | [`assembly_correct`](../lean/CollisionExpandableBridge.lean#L92) |
| P17-4 | A returned assembly has the required digest, length and distinctness. The one-level case exhausts. | [`manual_result_correct`](../lean/CollisionExpandablePublic.lean#L306) |
| P17-5 | The 2^-128 bound uses 65,536 states, 2 through 12 levels and both conditional fresh-coordinate models. | [`expandable_failure_probability`](../lean/CollisionReliabilityPublic.lean#L614) |
| P17-6 | Processed counts and zero-based indices have separate length formulas. Reversing the stored weights can change the length. | [`corrected_processed_count_bridge_length`](../lean/CollisionPaperErrata.lean#L66) |

## P18 — Kelsey–Kohno: herding

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P18-1 | The finite pairwise construction accounts for duplicate parents and exhausted attempts. | [`whole_no_prediction_iff`](../lean/CollisionRetryDiamond.lean#L347) |
| P18-2 | A constant map witnesses duplicate parents. A successful path instead uses the certified sparse edge reads. | [`constant_map_duplicate_parent`](../lean/CollisionHerdingPublic.lean#L178) |
| P18-3 | The active and paired partition is conserved across cache updates, with the displayed finite work cap. | [`build_work_uniform`](../lean/CollisionDynamicBuild.lean#L194) |
| P18-4 | The loop stopping at an empty active list is bounded by the finite schedule price. | [`build_work_price`](../lean/CollisionDynamicStreaming.lean#L120) |
| P18-5 | Integer root bounds justify rounded budgets. No randomness is used for this arithmetic. | [`ceiling_eq_of_bounds`](../lean/IntegerNewtonRoot.lean#L164) |
| P18-6 | The combined route has a pointwise failure inclusion that covers fallback. A probability estimate needs a law. | [`failure_subset`](../lean/CollisionDynamicHerding.lean#L375) |
| P18-7 | The whole bound uses conditional fresh coordinates at both stages, 65,536 states, depth at most ten and the length-field bound. | [`default_failure_probability`](../lean/CollisionDynamicHerding.lean#L417) |
| P18-8 | The total query cap includes failed fast work and fallback. Logical storage and payload are counted separately. | [`default_complete_query_bound`](../lean/CollisionDynamicHerding.lean#L356) |

## P19 — Wang et al.: MD4, with unrelated parts separated

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P19-01 | The word encoding and specified difference hold for the two fixed pairs. | [`naito_right_is_challenge_differential`](../lean/Solution7_55.lean#L82) |
| P19-02 | The corrected 124-condition path suffices for distinct messages with equal ordinary padded digests. | [`corrected_paper_collision`](../lean/MD4Paper124Collision55.lean#L30) |
| P19-03 | The first-round inverse and restoration equations preserve later outputs under the stated local edit. | [`modify_and_repair_preserves_later_first_round`](../lean/MD4GeneralRepair55.lean#L183) |
| P19-04 | The published fixed pair has equal compression state and equal padded digest. | [`wang_paper_collision`](../lean/Solution7_55.lean#L120) |
| P19-05 | The finite count is 21 successes in 1,024. The 4,282-step bound needs contraction by 1003/1024 at every step. | [`wang_conditional_4282`](../lean/MD4PaperTrialLaws55.lean#L61) |
| P19-06 | The local step-ten word equation uses rotation seven. Edition attribution is a separate check. | [`wang_table2_step10_shift`](../lean/Solution7_55.lean#L26) |

## P20 — Naito et al.: corrected and improved MD4

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P20-01 | The two added relations belong to the corrected sufficient path, with an explicit majority-function justification. | [`corrected_paper_collision`](../lean/MD4Paper124Collision55.lean#L30) |
| P20-02 | The ordered first correction sequence requires the prepared first-round invariant. | [`exact_first_round_then_a5_d5_c5`](../lean/MD4FirstMiddleTail55.lean#L484) |
| P20-03 | The special low-position branch reaches its target under the signed compensation hypotheses. | [`prepared_complete_d5_loop_meets_targets`](../lean/MD4D5HighLoop55.lean#L671) |
| P20-04 | The high-position loop meets the four listed relations while retaining the earlier targets. | [`complete_d5_loop_meets_targets`](../lean/MD4D5HighLoop55.lean#L658) |
| P20-05 | The low-branch result includes the inverse-word case without the extra selector equality. | [`initially_ready_low_branches_succeed`](../lean/MD4C5LowLoop55.lean#L228) |
| P20-06 | The guarded replacement reaches the position-29 relation. An isolated toggle violates an earlier equality. | [`correction_meets_c5_bit29`](../lean/MD4C5Bit29Correction55.lean#L268) |
| P20-07 | The signed correction preserves the rejoined first round and the outputs through d5. | [`correct29_preserves_through_d5`](../lean/MD4C5M8Loop55.lean#L56) |
| P20-08 | The carry argument depends on the checked auxiliary position and the guard on the high correction. | [`signed_tail_then_checked31_accepts`](../lean/MD4C5M14Tail55.lean#L232) |
| P20-09 | The ordered b5 corrections preserve the earlier c5 state under the preparation hypotheses. | [`run_b5_preserves_through_c5`](../lean/MD4B5OrderedCompletion55.lean#L56) |
| P20-10 | All three b5 branches retain the required relations when the path and protection predicates hold. | [`source_program_succeeds_with_path_and_shields`](../lean/MD4ExecutableSource55.lean#L139) |
| P20-11 | The ordered a6 proof covers signed changes and skips under the earlier invariants. | [`source_program_succeeds_with_path_and_shields`](../lean/MD4ExecutableSource55.lean#L139) |
| P20-12 | The d6 step preserves the previously established a6 relations in the prepared state. | [`source_program_succeeds_with_path_and_shields`](../lean/MD4ExecutableSource55.lean#L139) |
| P20-13 | The low c6 branches agree with the checked host model under the protection predicates. | [`checked_run_eq_host_of_shields`](../lean/MD4C6OrderedCompletion55.lean#L53) |
| P20-14 | The high c6 correction requires readiness and preserves the earlier round outputs. | [`ready_run_c6_high`](../lean/MD4C6HighOrdered55.lean#L123) |
| P20-15 | The preparation program establishes its early path and protection predicates for the modeled input. | [`executable_result`](../lean/MD4PreparationWork55.lean#L42) |
| P20-16 | The preservation argument ranges over the designated 19-bit mask and its submasks. | [`source_program_succeeds_with_path_and_shields`](../lean/MD4ExecutableSource55.lean#L139) |
| P20-17 | Incremental and direct constructions agree. Exhaustion is characterized over the finite scan. | [`host_scan_exhausts_iff`](../lean/MD4HostSelector55.lean#L95) |
| P20-18 | The published and generated examples are individual collision witnesses with the specified difference. | [`generated_fixture_collision`](../lean/MD4Generated55.lean#L31) |
| P20-19 | Uniform prepared counts give one quarter. The 309-step bound needs 3/4 contraction after each prior failure. | [`naito_conditional_309`](../lean/MD4PaperTrialLaws55.lean#L68) |
| P20-20 | The expected number of extra modifications is at most three under the history-wise contraction. Work uses a separate affine price. | [`weighted_expected_extra_bound`](../lean/MD4PaperTrialLaws55.lean#L138) |
| P20-21 | For the complete counted construction the failure set is empty on finite input lists, independently of the two historical estimates. | [`failure_event_empty`](../lean/MD4CompleteSchedule55.lean#L125) |
| P20-22 | The composed work price includes preparation, failed trials, verification and the reference branch. | [`reference_complete_work`](../lean/MD4CompleteSchedule55.lean#L92) |
| P20-23 | Explicit finite counterexamples distinguish the selector, conflicting indices and constant. Visual transcription remains separate. | [`printed_constant_changes_third_step`](../lean/MD4PaperVersionErrata55.lean#L25) |

## P21 — AlFardan et al.: single-byte RC4 recovery

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P21-01 | On finite byte histograms, correctness of the maximizing candidate requires strict separation. | [`winner_correct_of_strict_separation`](../lean/RC4Likelihood.lean#L93) |
| P21-02 | The log-product equality uses positive counts and real logarithms. Floating-point rounding is outside the identity. | [`log_score_eq_sum`](../lean/RC4LikelihoodExact.lean#L37) |
| P21-03 | The integer loop agrees with the exact polynomial, rounded weights and score folds. | [`score_loop_eq_host`](../lean/RC4ReferencePowerLoop.lean#L121) |
| P21-04 | The strict-margin guard agrees with the certificate, including negative scores and first-maximum ties. | [`margin_guard_iff_certificate`](../lean/RC4HostMargin56.lean#L80) |
| P21-05 | Incremental histogram counts agree with the specified aligned byte model for the given prefixes. | [`tally_ciphertext_eq_alignment`](../lean/RC4ReferenceHistogramLoop.lean#L66) |
| P21-06 | The finite exponential Markov bound requires the displayed moment estimates for the chosen rational envelope. | [`finite_exponential_markov`](../lean/RC4ScoreMoment.lean#L141) |
| P21-07 | The selective bound controls acceptance together with error or missing certification. Rejection needs its own term. | [`accepted_actual_joint_wrong_or_no_certificate_128`](../lean/RC4ScoreMomentAttack.lean#L164) |
| P21-08 | H_RC4 supplies the required moment gaps. Integer comparisons alone cannot establish that population premise. | [`interior_implies_actual_moments`](../lean/RC4ScoreMomentTotal.lean#L174) |
| P21-09 | Under H_RC4 and the fresh-key law the probability of any calibration rejection is at most 2^-130. | [`uniform_key_rejection_130`](../lean/RC4ScoreMomentTotal.lean#L121) |
| P21-10 | Under the moment and sampling hypotheses, the 30 by 255 union costs at most 2^-129, including an absent margin. | [`direct_integer_wrong_or_no_certificate_129`](../lean/RC4ScoreMomentAttack.lean#L57) |
| P21-11 | With H_RC4 and the sampling law, total failure including rejection costs at most 3 times 2^-130. | [`conditional_finish_failure_128`](../lean/RC4HostResult56.lean#L137) |
| P21-12 | The independent 2^39-key test bounds false qualification and the joint pass-and-fail event. It gives no unconditional rejection bound. | [`uniform_key_empirical_pass_and_failure_128`](../lean/RC4EmpiricalGate.lean#L80) |
| P21-13 | The squared-distance check certifies margins of the fixed empirical rows only. | [`paper_table_has_margin`](../lean/RC4EmpiricalInterior.lean#L90) |
| P21-14 | Exact population distance inequalities would suffice for the complete bound. Their truth is a premise here. | [`keyspace_distance_implies_total_128`](../lean/RC4L2Transfer.lean#L225) |
| P21-15 | The 69,958,857,600-query minimum configuration fits the signed counter. The separate validation sample is excluded. | [`minimum_query_counter_safe`](../lean/RC4HostResult56.lean#L105) |

## P22 — Sen Gupta et al.: key-length bias

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P22-01 | The component mixture retains the N times c term. The literal formula conflicts with the displayed finite example. | [`printed_formula_conflicts_with_mixture`](../lean/RC4PaperMixture.lean#L58) |
| P22-02 | Repetition of the first key byte forces a conditional unequal event to have mass zero under the specified schedule. | [`conditional_unequal_probability_zero`](../lean/RC4KSARepeatedKey.lean#L81) |

## P23 — Sarkar et al.: extended key-length biases

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P23-01 | The event partition is exact given component masses. Complementary-path approximations do not supply those masses. | [`mixture_of_component_masses`](../lean/RC4PaperMixture.lean#L31) |
| P23-02 | Support size separates the key-induced and uniform permutation laws. The event gap alone leaves individual bins unresolved. | [`uniform_permutation_event_gap_after`](../lean/RC4KeyScheduleSupport.lean#L123) |

## P24 — Maitra–Paul–Sen Gupta: broadcast RC4

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P24-01 | A partition identity separates measured contributions from ideal substitutions. No population bound follows from the partition alone. | [`partition_event`](../lean/RC4PaperMixture.lean#L19) |

## P25 — Pollard: kangaroos

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P25-01 | The group-point and distance invariant holds throughout the modeled finite walks. | [`wild_invariant`](../lean/FiniteIntervalWalk.lean#L72) |
| P25-02 | Equality at a meeting gives the group equation, with nonnegative subtraction and inclusive range checks required. | [`chase_at_collision`](../lean/FiniteIntervalWalk.lean#L170) |
| P25-03 | The finite trial price includes escape and rejected meetings, with separate pre-update and post-update conditions. | [`trial_cost_le`](../lean/CompleteIntervalWalk.lean#L25) |
| P25-04 | The complete bounded fallback makes the conclusion independent of a conjectured walk success rate. | [`complete_recovery`](../lean/CompleteIntervalWalk.lean#L79) |
| P25-05 | The iteration caps use the certified base, canonical range and a correct supplied residue. | [`official_walk_and_table_iteration_caps`](../lean/Solution8_58.lean#L263) |

## P26 — Shanks and Pohlig–Hellman

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P26-01 | First insertion preserves a valid representative on duplicate points. Absence is characterized within the interval. | [`csharp_none_iff`](../lean/ConfiguredGroupSearch.lean#L90) |
| P26-02 | The integer root and table bounds count modeled iterations and probes under the stated index widths. | [`manual_root_bounds`](../lean/ManualIntegerSquareRoot.lean#L89) |
| P26-03 | The order screen needs complete factor information. Projection requires division of a positive exact period. | [`selection_cost_le`](../lean/FactoredGroupOrder.lean#L90) |
| P26-04 | Successive projected digits determine the exponent modulo the admitted radix power with finite lifting work. | [`local_log_cost_le`](../lean/GroupPrimePowerLifting.lean#L143) |
| P26-05 | Overlapping prime powers suffice when their least common multiple covers the full period and the exponent is canonical. | [`full_source_reconstruction`](../lean/SquarefreeSourceReconstruction.lean#L79) |

## P27 — Antipa et al.: invalid-curve validation

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P27-01 | The scalar identities share a linear coefficient. Membership still depends on the full equation. | [`source_scalar_total`](../lean/AffineCoordinateValidation.lean#L74) |
| P27-02 | Canonical coordinates, equation membership and complete order checks support the accepted-point conclusion. | [`selection_sound`](../lean/FactoredGroupOrder.lean#L64) |
| P27-03 | The ordered coordinate scan is exact for its finite domain, including the absence branch. | [`combined_scan_exact`](../lean/ConcreteIntegerCoordinateFilter.lean#L130) |
| P27-04 | Both signs must be represented. Congruence composition uses the computed least common multiple and the stated interval bounds. | [`representatives_exact`](../lean/SignedCrtRepresentatives.lean#L83) |
| P27-05 | The five certified cardinalities belong to the specified prime field and concrete nonsingular equations. | [`all_published_orders`](../lean/PublishedCurveOrdersCertified.lean#L13) |

## P31 — Montgomery: ladders, twists and signs

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P31-01 | Projective doubling and known-difference addition require the displayed scaling and exceptional-point cases. | [`differentialAddXZ_infinite_right_eq_groupX`](../lean/MontgomeryLadder.lean#L359) |
| P31-02 | A width-valid scalar gives the adjacent-multiple invariant for the modeled bit recurrence. | [`hostLadderX_all_bounded`](../lean/ConcreteChallenge60ScalarGeometry.lean#L1175) |
| P31-03 | The manual arithmetic uses canonical field reduction, including signed inputs, under the stated nonzero conditions. | [`public_nonzero`](../lean/ConcreteCompletionValidation.lean#L24) |
| P31-04 | The additive coordinate equivalence preserves multiples and transfers the specified base order. | [`publishedMontgomeryBase_exact_order`](../lean/ConcreteChallenge60Sign.lean#L225) |
| P31-05 | A nonsquare exchanges the nonzero fibers. The zero fiber and point at infinity are counted separately. | [`all_published_orders`](../lean/PublishedCurveOrdersCertified.lean#L13) |
| P31-06 | The scaled twist law covers the opposite-point and infinite cases in the stated field. | [`twist_scalar_field`](../lean/ConcreteProjectiveIntegerLadder.lean#L49) |
| P31-07 | The integer predicate agrees with the geometric test under the width and point-order conditions. | [`combined_host_probe_valid`](../lean/ConcreteChallenge60TwistCombinedExact.lean#L150) |
| P31-08 | The signed fiber includes a possible coincident zero root. Overlapping moduli and the safe-stride condition remain explicit. | [`maximum_width`](../lean/ConcreteCanonicalResidueCompletion.lean#L165) |
| P31-09 | Coordinate disambiguation uses odd order, canonical width and a parity observation. The tag variant separately assumes a wrong-tag law. | [`public_complete_from_integer_observation`](../lean/CompleteSignParity.lean#L122) |

## P28 — Schoof 1985: deterministic point counting

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P28-01 | The two recurrences and memoization agree for admitted odd indices, with the field conditions and invertibility of two where required. | [`residue_memo_eq`](../lean/SchoofMemoizedResidue59.lean#L69) |
| P28-02 | Prime-to-characteristic torsion on the smooth short curve supports the Frobenius equation and reduction of integer multiples. | [`trace_equation_modulo`](../lean/SchoofTraceReduction.lean#L17) |
| P28-03 | The residue retry proof uses squarefree components, generated root coverage and an odd auxiliary prime distinct from the characteristic. | [`retryTrace_sound_over`](../lean/SchoofRetryController.lean#L14) |
| P28-04 | The computed residue is correct for an admitted auxiliary on a smooth curve over a prime field above three. | [`residue_correct`](../lean/SchoofPrimeResidue.lean#L55) |
| P28-05 | Trial division and bounded prime existence support a coprime prefix whose product exceeds twice the stopping bound. | [`select_prefix_correct`](../lean/SchoofPrimeSearch.lean#L124) |
| P28-06 | A complete true residue list, coprime moduli and strict interval width determine the centered trace and cardinality. | [`recover_curve_order`](../lean/SchoofSourceCRT.lean#L109) |
| P28-07 | The work price covers all outcomes. Cardinality additionally needs the admitted prime-field and source hypotheses. | [`work_bound`](../lean/SchoofOriginalComplexity.lean#L84) |

## P29 — Schoof 1995: precise SEA source scope

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P29-01 | The characteristic and Hasse identities concern a smooth short curve in prime characteristic above three. | [`short_curve_characteristic`](../lean/SchoofGeneralFrobenius.lean#L44) |
| P29-02 | The actual matrix trace agrees with the cardinality trace. Candidate restriction also requires the orbit or whole-fiber conditions. | [`actual_frobenius_matrix_trace_eq_cardinality_trace`](../lean/SEAPrimeActualTrace.lean#L14) |
| P29-03 | Accepted degrees restrict the trace under the coefficient and polynomial-unit checks, with auxiliary prime plus one below the characteristic. | [`unit_guarded_generated_fast_order`](../lean/SEAUnitGuardedAtkin59.lean#L28) |
| P29-04 | Normalized kernel recovery assumes odd order and invertibility of all required small integers. | [`host_recovers_actual_cyclic_kernel`](../lean/SEAFieldActualKernelRecovery59.lean#L99) |
| P29-05 | The signed scan certifies the trace on the selected regular branch with the displayed coefficient guards. | [`root_scan_completes`](../lean/SEARegularRootLoop59.lean#L61) |
| P29-06 | Uniqueness after signed matching requires true retained observations, compatible moduli and the specified group-point filters. | [`unique_eq_actual`](../lean/SEAControllerResolve59.lean#L37) |
| P29-07 | Exact refinement gives zero failure on smooth prime-field inputs even with a zero matching budget. Admission is separate. | [`failure_probability_zero`](../lean/SEAFastReliability59.lean#L29) |

## P30 — Elkies: modular curves and isogenies

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P30-01 | The Newton norm identity requires prime level, the selected exponent, sufficient precision and the stated eta normalization. | [`trace_polynomial_value`](../lean/SEAEtaGeneratedRelation59.lean#L54) |
| P30-02 | The marked complex torsion lines index cyclic kernels with multiplicity under the specified period convention. | [`same_marked_line_iff_gamma0`](../lean/SEAComplexMarkedBasisStabilizer.lean#L22) |
| P30-03 | Specialization uses the localized coefficient ring, level plus one below the characteristic and the displayed inverse guards. | [`prime_localized_norm`](../lean/SEAEtaLocalizedNorm59.lean#L138) |
| P30-04 | The normalized quotient identity uses the actual finite cyclic kernel and the stated smoothness and characteristic conditions. | [`actual_velu_curve_eq_root_sum_target_at_limit`](../lean/SEAVeluGenericActualTargetCurve.lean#L116) |
| P30-05 | Fourth and signed sixth targets use the guarded derivative branch at a localized root, retaining the zero-partial case. | [`actual_signed_sixth`](../lean/SEAEtaCanonicalRegularTarget59.lean#L90) |
| P30-06 | The manual recurrence recovers the actual quotient kernel given correct endpoints, adequate precision and all required units. | [`host_actual_quotient_recovers_cyclic_kernel`](../lean/SEAFieldActualKernelRecovery59.lean#L69) |
| P30-07 | Accepted whole fibers require the unit witness and transport to the original curve. Rejected fibers use separate exact refinement. | [`unit_guarded_generated_fast_order`](../lean/SEAUnitGuardedAtkin59.lean#L28) |
| P30-08 | The price includes signed width, verification, admission and discarded work under the configured matching allowance. | [`work_bound`](../lean/SEAOriginalComplexity.lean#L46) |

## P30a — Newman eta-quotient modularity, with Savitt's elementary proof

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P30a-01 | The selected positive exponent satisfies both congruences modulo 24 under the source divisibility condition. | [`source_v_pole_identity`](../lean/SEAEtaParameters.lean#L46) |
| P30a-02 | The eta-squared character at the selected power yields the required subgroup invariance on integer determinant-one matrices. | [`source_quotient_gamma0`](../lean/SEAEtaSourceModularity.lean#L34) |
| P30a-03 | The prime-level cosets and analytic coefficient streams give a cusp pole bound sufficient for the trace calculation. | [`every_modular_cusp_pole_bound`](../lean/SEAEtaCuspGrowth.lean#L158) |
| P30a-04 | Finite low-first output agrees with the norm under the denominator checks. Machine representability has additional width conditions. | [`returned_body`](../lean/SEAEtaGeneratorWork.lean#L118) |

## P32 — Duplicate-signature key selection

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P32-01 | The verification-point identity uses a module over a prime field and an invertible coefficient. Nonidentity needs a nonzero point. | [`selected_domain_recreates_verification_point`](../lean/DuplicateSignatureECDSA.lean#L20) |
| P32-02 | Equal verification coordinates follow from the concrete signature equations for the changed pair. | [`verification_coefficients`](../lean/ConcreteDuplicateECDSA61Arithmetic.lean#L25) |
| P32-03 | A coprime multiple of the relevant finite-order point retains exact order, including the displayed concrete cases. | [`verification_point_exact_order`](../lean/DuplicateSignatureDomain61.lean#L36) |
| P32-04 | A monoid power with a known period depends only on the exponent residue. The local equality is a separate premise. | [`local_exponent_transfer`](../lean/DuplicateSignatureRSA.lean#L12) |
| P32-05 | The two specific natural numbers have Lucas primality and predecessor-factor certificates. | [`eve_q_prime`](../lean/Pratt61.lean#L28) |
| P32-06 | The all-residue theorem uses coprime natural primes, a nontrivial least common multiple, an exponent inverse and a bounded message. | [`rsa_lcm_all_residues`](../lean/DuplicateSignatureRSAAllResidues61.lean#L45) |
| P32-07 | Returned solutions are in range and satisfy the group power equation. Completeness requires the period and modulus coverage conditions. | [`returned_power_is_exact`](../lean/SquarefreeSourceReconstruction.lean#L103) |

## P33 — Boneh–Venkatesan: hidden-number background

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P33-01 | The signature congruence yields the scaled integer witness used here. No general hidden-number recovery rate is inferred. | [`source_combination_is_bias_vector`](../lean/BiasedECDSALatticeWitness.lean#L40) |

## P34 — Howgrave-Graham–Smart: lattice signature attacks

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P34-01 | The fixed twenty signed integer equations instantiate the general congruence and scaled basis relation. | [`twenty_integer_equations`](../lean/ConcreteBiasedECDSA62.lean#L107) |
| P34-02 | The triangular determinant gives row independence on the stated general basis domain. | [`rows_linearly_independent`](../lean/LllBasisFullRank62.lean#L60) |
| P34-03 | Each valid array operation preserves the integer row lattice. The fixed replay carries its witness back to the original lattice. | [`source_replay_preserves_lattice`](../lean/LllArrayLattice62.lean#L157) |
| P34-04 | The 9,966-iteration, 106,380-decision certificate identifies one concrete reducer output and readout. | [`source_output`](../lean/ConcreteLll62NumericalCertificate.lean#L158) |
| P34-05 | The signed row scan tests canonical candidates against the specified prime-order point and rejects wrong values. | [`rejects_wrong`](../lean/ConcreteLll62PublicCheck.lean#L36) |
| P34-06 | Finite separation is sufficient for the conditional readout. A shorter nuisance direction disproves the fixed first-vector gap. | [`direction_gap_false`](../lean/ConcreteLll62DirectionObstruction.lean#L59) |

## P35 — Nguyen–Shparlinski: provable partial-nonce recovery

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P35-01 | The squared reciprocal of the given order is below the target. No sampling or algorithmic probability transfer follows. | [`squared_inverse_order_within_target`](../lean/LatticeProbabilityBoundary62.lean#L19) |

## P36 — Lenstra–Lenstra–Lovász: basis reduction

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P36-01 | Normalized rational arithmetic uses nonzero denominators and rounds exact half ties away from zero. | [`round_tie_away_from_zero`](../lean/LllNearestInteger62.lean#L99) |
| P36-02 | Independent input rows give a successful checked Gram–Schmidt computation with positive residuals. | [`checked_run_contract`](../lean/LllGramSchmidtGuard62.lean#L115) |
| P36-03 | The processed-prefix invariant applies to independent rectangular integer bases and valid iteration states. | [`outer_iteration`](../lean/ConcreteLll62ReductionState.lean#L58) |
| P36-04 | Valid row subtractions and permutations preserve the integer lattice and the admitted dimensions. | [`replay_preserves_lattice`](../lean/IntegerLatticeRowOperations.lean#L91) |
| P36-05 | The positive integral potential bounds default swaps and iterations in terms of input height. | [`reduction_iteration_bound`](../lean/LllCompleteReduction62.lean#L57) |
| P36-06 | Total reduction and reducedness extend to rational delta strictly between one quarter and one. | [`reduction_returns_reduced`](../lean/LllParameterTermination62.lean#L183) |
| P36-07 | The halving block depends on delta. At 99/100 the specialization gives a block of 100 and approximation parameter 50/37. | [`reduction_bit_bound`](../lean/LllParameterQuantitative62.lean#L136) |
| P36-08 | The reduced-basis quality bounds use independent competitors and the parameter 4/(4 delta − 1). | [`source_successive_quality`](../lean/LllParameterQuality62.lean#L313) |
| P36-09 | Input-derived bounds cover reached rows, norms and intermediate integer multipliers. | [`reduction_norm_and_row_bounds`](../lean/LllExecutionBounds62.lean#L123) |
| P36-10 | Normalized rational tables and a fresh output check preserve the stated denominator and state guards. | [`total_output_fresh_reduced`](../lean/LllDecompositionUnique62.lean#L82) |
| P36-11 | Scalar bit costs count Euclidean work, normalization, rounding and the initialization dot products. | [`source_scalar_costs`](../lean/LllSourceArithmeticBounds62.lean#L96) |
| P36-12 | Expression costs charge projections, size changes, swaps and comparisons at the proved operand heights. | [`calls_cost_bound`](../lean/LllExpressionCallWork62.lean#L58) |
| P36-13 | The degree-eleven bound concerns the default modeled bit-work size, including initialization and the final check. | [`source_program_degree_eleven`](../lean/LllExpandedWorkPolynomial62.lean#L53) |
| P36-14 | A row-operation log alone is insufficient. The finite checker also verifies control decisions and rejects unfinished runs. | [`unfinished_rejected`](../lean/LllTraceVerification62.lean#L119) |

## P37 — McGrew–Viega: the GCM construction

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P37-01 | The word model gives a field of size 2^128. Multiplicative inversion is restricted to nonzero inputs. | [`inverseWord_refines_field`](../lean/GF128Power.lean#L92) |
| P37-02 | Bit reversal is bijective on 128-bit blocks. The byte loop uses sixteen bytes per field block. | [`source_byte_encoders_agree`](../lean/GCM65ByteEncoding.lean#L21) |
| P37-03 | The round trip ranges over sixteen-byte keys and states. The known-answer check uses a single fixed pair. | [`decrypt_encrypt`](../lean/AES.lean#L204) |
| P37-04 | The polynomial recurrence works on finite block lists. Zipped addition assumes equal lengths. | [`ghashWords_xor_zip`](../lean/Solution8_63.lean#L174) |
| P37-05 | The length contribution distinguishes full blocks and an eight-byte tail under the specified alignment. | [`official_csharp_byte_length_difference`](../lean/GCM65ByteEncoding.lean#L64) |

## P38 — Joux: GCM authentication failures

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P38-01 | Same-mask authentic values on equal-length lists put the true field word among the polynomial roots. | [`true_key_denote_root`](../lean/GF128WordRoot.lean#L36) |
| P38-02 | Complete factorization of a nonzero polynomial includes linear roots at zero and repeated roots. | [`true_key_in_linear_candidates`](../lean/GF128WordRoot.lean#L175) |
| P38-03 | Membership and uniqueness have separate roles. A successful unique readout needs the specified authentic observations. | [`recoverKeyFromThree_sound`](../lean/GF128WordRoot.lean#L339) |
| P38-04 | Injective squaring gives uniqueness for distinct one-word inputs with the specified common data and length. | [`recoverKeyFromThree_oneBlock_total`](../lean/GF128OneBlockUnique.lean#L125) |
| P38-05 | The concrete certificate requires a nonzero equation, the computed inverse and the explicit distinctness conditions. | [`attack_accepts_fresh`](../lean/GCM63Forgery.lean#L89) |

## P39 — Ferguson: truncated GCM

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P39-01 | Binary linearity acts on the verified 128-bit field and the stated 32-coordinate projection. | [`recomputed_count_decreases`](../lean/GCM64ControllerRows.lean#L99) |
| P39-02 | Packed parity and transpose indices agree with finite matrices under width masking and the specified zero-row treatment. | [`packed_stage_prior_column`](../lean/PackedPivotRefinement.lean#L257) |
| P39-03 | The bounded column computation preserves the original coefficient rank and has a finite visit cap. | [`result_visit_bound`](../lean/CompleteBinaryController.lean#L182) |
| P39-04 | Free-column extraction spans the original kernel independently, including full and empty kernels. | [`complete_generated_basis`](../lean/GeneratedBinaryCertificate.lean#L160) |
| P39-05 | Termination of the descending-pivot loop retains span, rank and provenance even for dependent input or zero width. | [`complete_helper`](../lean/HighestPivotOutput.lean#L94) |
| P39-06 | The paired window needs independent projected images and the complete computed kernel for the finite enumeration result. | [`first_accepted`](../lean/GCM64VariableWindow.lean#L236) |
| P39-07 | Under the correct linear observation law, an accepted step preserves the actual word and strictly decreases dimension. | [`first_accepted_preserves_and_progresses`](../lean/GCM64RankRefinement.lean#L233) |
| P39-08 | The complete drivers have empty failure event for every 128-bit word, including zero, under the exact observation law. | [`whole_bad_event_empty`](../lean/GCM64OptimizedController.lean#L369) |
| P39-09 | The augmented system uses coefficient-only pivots. Contradictions and redundant rows remain in scope. | [`masked_affine_equation`](../lean/PackedAffineWork.lean#L68) |
| P39-10 | The square 2,176-bit system has a unique solution for every admitted target. Byte interpretation needs the specified alignment. | [`computed_unique`](../lean/PackedAffineUnique65.lean#L63) |
| P39-11 | The optimized recursion retains a nonzero bounded witness under both the linear and affine observation laws. | [`whole_bad_event_empty`](../lean/GCM65CompleteComposition.lean#L196) |

## P40 — Cantor–Zassenhaus and finite-field factorization

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P40-01 | Canonical trimming rejects zero and represents a nonzero constant by its scalar with no factors. | [`checked_constant`](../lean/PolynomialNormalization63.lean#L173) |
| P40-02 | Square-free decomposition on monic nonzero inputs includes repeated factors and characteristic-two derivative-zero recursion. | [`even_root_exact`](../lean/PolynomialEvenCoefficients63.lean#L61) |
| P40-03 | Frobenius classification and exact quotients require the checked square-free monic input. | [`source_checked_quotient`](../lean/DdfCachedExactDivision63.lean#L32) |
| P40-04 | The finite prefix tests are sound on certified equal-degree buckets. The cubic identity needs the preliminary unit condition. | [`prefix_power_multiplications`](../lean/EdfFastPrefix63.lean#L118) |
| P40-05 | Proper factors strictly lower degree. The complete trace fallback covers reducible admitted buckets. | [`select_none_iff_irreducible`](../lean/EdfSource63.lean#L107) |
| P40-06 | Layer products reconstruct the nonzero monic input with the computed multiplicities. | [`monic_pairwise`](../lean/PolynomialFactorPipeline63.lean#L183) |
| P40-07 | Fixed-width lexical and numeric order agree. The sorted factorization retains multiplicities and the leading scalar. | [`output_unique_monic_factor`](../lean/PolynomialMultiplicity63.lean#L106) |
| P40-08 | Complete certificates cover all nonzero inputs after the specified normalization. The zero rejection branch is separate. | [`complete_nonzero`](../lean/PolynomialPostcondition63.lean#L193) |

## P40a — Rabin’s finite-field irreducibility criterion

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P40a-01 | Trial division enumerates prime divisors for positive degrees with bounded rounds. | [`rounds_bound`](../lean/TrialPrimeDivisors63.lean#L223) |
| P40a-02 | The computed criterion is equivalent to irreducibility on canonical monic nonzero inputs, with constants rejected. | [`irreducible_iff`](../lean/RabinSource63.lean#L152) |
| P40a-03 | The concrete modulus has a checked irreducibility certificate. Trace separation requires a nonzero difference. | [`trace_power_basis_separates`](../lean/GF128Rabin.lean#L335) |

## P41 — Devlin–Valsorda: PARIS256

| Clause | Scope and limits | Example Lean declaration |
| --- | --- | --- |
| P41-01 | The fixed field, curve and base have the certified orders. Scalar uniqueness uses canonical range. | [`generator_exact_order`](../lean/P256CurveCardinality.lean#L23) |
| P41-02 | The primitive-pair rate assumes independent uniform canonical operands. It supplies no adaptive history law. | [`uniform_pair_rate_bounds`](../lean/P256UniformPairs.lean#L148) |
| P41-03 | Each register identity has a four-word bound and any separate canonical-range requirements. | [`every_prefix`](../lean/P256NegLimb.lean#L113) |
| P41-04 | Multiplication and decoding use the stated low-word, range and final selection conditions. | [`manual_boundary_noncanonical`](../lean/P256MontgomeryBoundary.lean#L38) |
| P41-05 | Bounded raw returns and valid group results differ in scope. Group correctness needs the reached field conditions. | [`checked_source_group`](../lean/P256DoubleConcrete.lean#L25) |
| P41-06 | The window and table computation covers bounded inputs and scalars below 2^256 with separate group guards. | [`concrete_array_group`](../lean/P256TableComplete.lean#L73) |
| P41-07 | One fixed witness changes a later field residue. It supplies no frequency estimate. | [`call870_changes_field_residue`](../lean/P256HistoricalCall870.lean#L51) |
| P41-08 | The trace and classification result uses the artificial binary relation and its specified clear observations. | [`indexed_classifier_recovers_before_witness`](../lean/Fault66IndexedScan.lean#L275) |
| P41-09 | Partial observations define an interval. Completion retains exact order, table capacity and interval assumptions. | [`partial_scan_masked_completion_total`](../lean/Fault66ConcreteMaskedCompletion.lean#L251) |
| P41-10 | The signed representation includes zero and zero windows. Nonempty prefixes have extra completion conditions. | [`every_true_prefix_minimum`](../lean/P256RepresentativeCoverage.lean#L110) |
| P41-11 | Full and coordinate-only normalization differ on opposite points. Both include the modeled rejection and infinity cases. | [`sampled_rejection_event`](../lean/P256SignedObservationPolicy.lean#L74) |
| P41-12 | Starting with an empty prefix, the finite controller needs the stated good-history predicate for total completion. | [`recover_exact`](../lean/P256StreamingRecovery.lean#L127) |
| P41-13 | At most 104 representatives per label follow from 52 alignments and two minima under the prefix and digit bounds. | [`representatives_bound`](../lean/P256BoundedPattern.lean#L49) |
| P41-14 | The 52-stage bound requires an adaptive law and false-exclusion allocation. Earlier binary budgets have different hypotheses. | [`whole_engineering_bound`](../lean/P256SignedReliabilityGroup.lean#L71) |
| P41-15 | The streaming bound retains its own adaptive premise. Weighted work and logical payload exclude physical runtime and stack costs. | [`streaming_whole_failure_bound`](../lean/P256ProducerRecoveryWork.lean#L166) |
