# Challenge 66: full-width mathematical gate

> **Live verdict (2026-12-15)** · 64/66 scoped Lean results accepted. **F07-B2 accepted** for the [47 and 48 Python experiments](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) at 95% simultaneous confidence. The [workspace proof](PADDING_47_48_SOURCE_MAP.md#simultaneous-storage-at-each-controller-prefix) covers every controller prefix in a fixed layout. Intermediate evaluation coverage, host proofs and final receipts remain open. The full release is OPEN with 10 work units in 9 gates, none deferred. F22/F23/F27 cover papers, curves and hosts. Challenge 56 assumes `H_RC4`. Challenge 66 assumes uniform raw words and an ideal fault-output function. [Live status](CURRENT_STATUS.md#snapshot-what-remains) · [machine ledger](LIVE_CLOSURE_LEDGER.json) · registered proof cutoff `e03362f7`.
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

The [numeric result for 66](benchmarks/fault66-scalar-domain-proofs.json) covers all scalars in `[2^124, challenge60Order)` at the concrete base. The uniform finite source has mass one. The complete wrong-or-missing probability is at most `2^-128` under the uniform raw-word and ideal fault-output assumptions. The host version requires the sampler and controller return contracts. F27 repeats the native checks on frozen sources.

The [combined proof replay](benchmarks/fault66-scoped-replay-proofs.json) checks 31 exact names across seven proof groups, including the intervening completed-candidate module. Lean 4.35.0-rc3 rebuilt 23 modules with prebuilt dependencies, no warnings and a maximum working set of 2,072,088,576 bytes. The [scoped result](benchmarks/challenge66-scoped-result.json) cites the numeric theorem and the separate deterministic host contract. Repeat with `python scripts/check_lean_components.py docs/benchmarks/fault66-scoped-replay-proofs.json`.

## Dependency replay

The [fresh dependency replay](benchmarks/fault66-supported-fresh-closure.json)
covers all seven proof groups and their project dependencies. The first
phase rebuilt 310 project modules for the numeric result. The second
verified the hashes of all 310 new compiler objects before and after
adding the other 15 modules. Only external package objects were prebuilt.
The [package check](PROOF_COVERAGE.md#external-sources-and-project-checks)
records the local Mathlib compatibility edit.

Lean checked 1,629 names in the first phase and 28 in the second.
The 11 shared names had identical axiom lists, giving 1,646 distinct
names in total. All 31 conclusions in the earlier receipt matched.
The union inventory would generate 13 supplemental batches. Running the
two phases separately used 13 plus one, for 339 compiler jobs overall.

Compiler time totaled 3,611.109 seconds. Peak working set was
2,088,603,648 bytes (1.95 GiB), with no memory retries. All three warnings
were unused `one_nsmul` simplifier arguments in `Solution8_66.lean`
at lines 109, 184 and 230. An isolated copy compiled with warnings as
errors after dropping those arguments. The archived replay keeps the
original source so its hashes agree with prior evidence.

Repeat both phases together from the repository root with the pinned
toolchain and installed package dependencies.

```text
python scripts/forecast_tracked_lean.py verify --emit-plan
python scripts/replay_tracked_lean.py 66-supported
```

The [ledger checker](../scripts/check_live_closure_ledger.py) checks the
archived receipt digest, project source hashes, compiler results and
agreement with the earlier axiom lists. Only the replay invokes Lean.
The uniform raw source and ideal function remain assumptions.

## Historical component evidence

**Exact reached-cell fiber (2026-12-11):** [Four audited Lean names](benchmarks/fault66-actual-prior-index-fiber-iff-proofs.json) prove the two-way raw/output agreement criterion for index equality and identify each nonempty reached cell with a witness's fixed old coordinates. The conditional distribution of the unqueried outputs is the next obligation.

**Finite-cell mass partition (2026-12-11):** [Four exact-name Lean proofs](benchmarks/fault66-actual-prior-cell-partition-proofs.json) establish the disjoint prior-index cells and sum the measure of the actual reached event over them. The per-cell fresh-output law is not supplied by this partition.

**F21-A1 checked component (2026-12-11):** [Six exact-name Lean proofs](benchmarks/fault66-consumed-path-query-coverage-proofs.json) cover every fixed-path point by a strict prefix, include its proposed inputs in the path query set, identify the first-success consumed prefix, and derive its observations from that set. Equal full traces under fixed frames/keys then imply equal completed paths. The actual earlier raw/revealed-output fiber still must force trace-prefix agreement and cross-world completed-history equality; fresh-output mass, counted-child inclusion and both native hosts remain open. No result or gate closes.

**F21-A1 stronger checked component (2026-12-11):** [Three exact-name Lean proofs](benchmarks/fault66-completed-prefix-output-fiber-proofs.json) show that, for fixed stage frames and keys, agreement on the first run's consumed query pairs forces equal trace prefixes, first-success stopping points and completed paths. The unread trace suffix need not agree. The all-stage earlier raw/revealed-output fiber must still preserve selected keys and regenerated frames, then support the reached-history mass theorem and counted-child join. Challenge 66 and every F21 gate remain open.

**F21-A1 indexed-stage receipt (2026-12-11):** [One exact-name Lean theorem](benchmarks/fault66-indexed-completed-stage-fiber-proofs.json) proves a stage's completed path is fixed by the prior raw view and revealed outputs even when two worlds regenerate keys and global-prior frames separately, provided they share the supplied completed-history array. The remaining whole-run step must identify that supplied array with both actual arrays at every earlier stage and factor the reached event. F21-A1, fresh-output mass, counted-child inclusion and both native hosts remain open.

**F21-A1 actual-array receipt (2026-12-11):** [Two exact-name Lean proofs](benchmarks/fault66-actual-completed-array-fiber-proofs.json) identify actual completedHistory with its direct first-success trace and show that a stage-indexed family of equal prior raw views and revealed outputs on actual consumed prefixes forces equality of both actual 123-stage completed-history arrays. One reached-history prior projection must still imply that family; the whole reached-event factorization, fresh-output mass, counted-child inclusion and literal hosts remain open. No result or gate closes.

**F21-A1 reached-earlier-stage receipt (2026-12-11):** [Seven audited Lean names](benchmarks/fault66-reached-earlier-completed-fiber-proofs.json) prove that a single reached prior raw/output projection fixes every strictly earlier actual completed history across two source worlds. This discharges the earlier-stage part of the preceding note. Current-stage consumed-prefix causality at an arbitrary reached count, whole reached-event factorization, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**F21-A1 actual current-prefix receipt (2026-12-11):** [Three audited Lean names](benchmarks/fault66-actual-current-trace-prefix-proofs.json) make the current trace-prefix event equivalent across two raw/output source worlds using their separately regenerated keys, completed histories and global frames. Fixed-world reached predicates are invariant under global-prior frame installation. The cross-world stopping count and entire reached event, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**F21-A1 current stopping receipt (2026-12-11):** [Five audited Lean names](benchmarks/fault66-actual-current-stopping-fiber-proofs.json) prove prefix-local first-success reachability for the on-demand scan and equivalence of the combined current trace-prefix/consumed-count event under one reached raw/output projection. The generic list proofs pass at `-M 2048`; the actual source-world theorem passes at `-M 4096`. Cross-world earlier-stage success, the entire reached-event factor, fresh-output mass, counted-child inclusion and literal host joins remain open. No result or gate closes.

**Indexed prior-query-set refinement:** [Seven audited Lean names](benchmarks/fault66-indexed-prior-query-set-proofs.json) factor the actual sampled-key-dependent prior pair set and installed frame prior through earlier raw tables when completed histories are supplied. F21-A still needs to reconstruct those actual histories and revealed output values in the finite past fiber, prove fresh-output mass, and join the counted child event. This receipt does not accept Challenge 66.

**Current-stage output-causality refinement:** [Three further audited names](benchmarks/fault66-indexed-output-prefix-causality-proofs.json) prove that equal earlier raw-table views and agreement on the computed key-dependent prior output query set preserve the current trace-prefix event, for supplied completed histories and fixed first-raw-derived frames. This is a deterministic component of F21-A1. The actual earlier-stage histories, whole reached-history output fiber, fresh-output law, counted-child inclusion and literal hosts remain open.

**Actual completed-history refinement, 2026-12-11:** [Ten audited names](benchmarks/fault66-actual-completed-history-proofs.json) define each modeled completed earlier history as the bounded first-success consumed trace prefix and prove that installing these histories into global-prior frames leaves the traces, points, consumed lists and histories unchanged. The current-prefix theorem also permits both worlds to regenerate their own frames from distinct raw sources when the completed history is shared. F21-A1 still needs to prove equality of those actual completed histories across worlds in the earlier raw/revealed-output fiber and factor the whole reached-history event. Fresh-output mass, counted-child inclusion, sampler abort and both native hosts remain open.

**Consumed-observation refinement, 2026-12-11:** [Ten audited names](benchmarks/fault66-proposed-observation-invariance-proofs.json) prove candidate classifier/victim results depend only on conservative proposed input pairs, first-success stopping depends only on the first run's consumed points, and equal traces/points plus those consumed observations imply equal completed histories. F21-A1 still must derive those hypotheses for every earlier stage from the actual raw/revealed-output fiber and factor the whole reached-history event; the source-specific probability and native joins remain open.

**Latest F21-B transfer:** [The checked synthetic-abort theorem](benchmarks/fault66-synthetic-abort-transfer-proofs.json) proves that a native result agreeing with the indexed model on clean reserved tables inherits its conditional ?2^-128 wrong-or-missing bound. The model may declare failure on unvisited exhausted tables, so exact native/synthetic abort equality is unnecessary. Full Python/C# clean-run correspondence and F21-A adaptive source law remain open.

**Modeled whole-loop proof:** [The indexed 123-stage counted-loop receipt](benchmarks/fault66-full-loop-counts-proofs.json) checks that the recovery stops at first missing stage, returns the same scalar or absence as the existing Lean route, and counts only reached stages, with ≤52,899,840 candidates and oracle queries ≤ candidates. Actual Python/C# counter/terminal/sampler-abort mapping and adaptive source law remain open; challenge 66 is not accepted.

**Current gate, 2026-12-09:** [Closure ledger](CURRENT_STATUS.md). The corrected 123-stage state-dependent adaptive theorem includes an explicit sampler `live` event and gives a conditional whole-result bound. It still needs an actual reached-history counted-event source certificate, host trace inclusion and full 125-bit native run. Earlier fixed-frame or marginal-source statements below are historical components, not closure of this gate.

**2026-12-10 component:** [Curve counted-source proof](benchmarks/fault66-curve-counted-source-law-proofs.json) constructs the state-dependent certificate's positive denominator and curve-specific count bound. Its reached-history probability equality and good-child inclusion are explicit premises. No actual SHA/OS source-law or host-coverage claim follows from this component.

Status: **open**. This document concerns the maximal 125-bit scalar domain.
Python and C# expose a bounded 125-bit route with no offline fallback, while
their default challenge entry points still run the fixed 32-bit fixture.
The seven-result dashboard is **6/7**; only this full-width result is open.

## Checked mathematical results

- `Fault66FullWidthOfflineCompletion.partial_scan_125bit_offline_total`
  proves exact recovery from any sound prefix for a canonical 125-bit scalar
  if bounded discrete logarithm is allowed after exhaustion.
  `offline_baby_table_width` bounds the worst-case table by `2^62` entries.
  This is a correctness fallback, not a practical full-width work bound.
- `Fault66FullWidthAcceptedResult.full_123_stage_result_at_limit` joins a
  sound, increasing accepted-witness schedule across all 123 inferred bits,
  bounds the final cursor by the supplied limit, and resolves the final bit
  against the public point. The `2^23` and `2^26` specializations pass their
  exact-name Lean audits.
- `Fault66FullBudget.full_length_adaptive_tree_budget` proves the old
  `2^-128` union bound under a **strong cardinality premise**: at every
  history, at least one of 512 uniform choices stops. It proves no such
  property for the deterministic SHA-256 predicate.
- `Fault66FullWidthSourceCallBudget.full_width_scan_calls` proves that a
  `2^26 - 1` coordinate scan of a 125-bit scalar performs at most
  **33,285,995,552 fault-hash calls** and **33,151,777,828 curve additions**,
  provided each tested known-prefix length is in the source loop's range.
  The source uses one increasing coordinate iterator, so at most
  `2^26 - 2` candidate coordinates can be tested. The bound includes all
  rejected candidates and early returns. The companion theorem caps
  SHA-256 compression rounds at **4,260,607,430,656** using at most two
  blocks per hash.
- `Fault66FullWidthSourceEncoding.encoded_curve_pair_sha256_blocks_at_most_two`
  proves the block premise for the concrete Lean curve-point encoder:
  every field coordinate is below `2^128`, every finite point encodes to
  at most 33 bytes, and infinity encodes to one byte. This matches the
  Python/C# source-shaped framing. It does not charge the field and byte
  operations within encoding or compression.
- `Fault66SHA256Work.counted_digest_value` and `counted_digest_cost` prove
  that the counted SHA-256 route returns the existing Lean digest and charges
  its actual 48 schedule extensions, 64 compression rounds and feed-forward
  per block. The declared bit-position envelope is **26,659,475 per
  two-block hash**, including byte framing. `encoded_pair_price` applies it
  to the concrete curve encoder; `full_width_scan_hash_bit_work` bounds the
  scan's SHA-256 portion by **887,387,166,268,655,200** specified bit
  positions. This is a conservative operation-price model, not measured
  elapsed time or a proof of the host library SHA implementation.
- `Fault66FixedSHA256Work.fixed_pair_price` transfers that same audited
  two-block hash price to the injective 66-byte fixed-framing route. Its
  exact-name Lean 4.35.0-rc3 audit passes at `-M 2048` with standard axioms.
  The existing per-hash ceiling is conservative for the shorter payload;
  this theorem does not price host loop control or prove a hash-output law.
- `Fault66RandomScalarWork.sampled_all_terminal_paths_bounded` prices the
  newly adopted bounded scalar-candidate route. Unlike the old incremental
  generator subtotal, it charges one full 125-bit base-point scalar
  multiplication for each accepted candidate, up to 256 raw draws for each
  request (including an aborted request), fixed-framing hashes, classifier
  and victim additions with their membership checks, and final public-point
  checks. Under the source-shaped request/prefix trace bounds, the numerical
  cap is **6,803,420,073,274,370,555 bit-position units**, below `2^63`.
  `stage_request_count_le_cap` derives the global 52,899,840 request cap
  from the 123 per-stage caps, including a stage that aborts during sampling.
  Both exact-name Lean 4.35.0-rc3 audits pass at `-M 2048` with standard
  axioms. The OS RNG interior and host allocation/exception dispatch are
  outside this arithmetic model. Source-to-trace correspondence is
  algorithmic, not literal Python/C# AST verification.
- `Fault66CurveAdditionWork.add_cost_le` applies the existing manual affine
  point-operation price to the **same curve** as challenge 66, including
  zero, vertical, tangent and secant branches. The 128-bit bound is
  **115,332,287** specified bit positions per addition; the scan-wide
  numerical ceiling is **3,823,470,355,019,132,636**. The theorem prices
  a manual arithmetic route. Python and C# currently call their shared
  reference addition methods in `Recover`, including when the `manual`
  option is selected, so adopting and testing this route is still open.
- `Fault66PointLiftNonresidue.two_euler_nonresidue` kernel-checks that 2 is a
  quadratic nonresidue in this field, and `one_attempt_finds_nonresidue`
  certifies the one-candidate Tonelli scan. `Fault66PointLiftWork.raw_rhs_size`
  bounds the signed source cubic to 388 bits after coordinate reduction.
  `full_width_point_lift_scan_cost` prices every attempted coordinate,
  including ones that do not lift, using the existing Tonelli work model
  with a one-attempt nonresidue budget. The generic correctness theorem for
  the integer point lift still uses a much larger sufficient budget; its
  one-attempt specialization has not yet been joined to this certificate.
- `Fault66FinalPointWork.setup_and_final_cost_le` prices one manual public
  scalar multiplication and both possible final candidate checks at 125
  scalar bits. `Fault66FullWidthScanWorkJoin.full_width_candidate_scan_work`
  joins the point-lift, SHA-256 and affine-addition arithmetic subtotals for
  all x coordinates, with candidate points no more numerous than inspected
  coordinates. It intentionally excludes outer host control, point guards,
  final checks and offline completion; the final-check price is separately
  audited.
- `Fault66NoFallbackArithmeticWork.full_width_no_fallback_arithmetic_cap`
  joins the candidate scan, setup/final scalar costs and one point-guard
  allowance per inspected coordinate plus the initial public-point guard.
  It covers both success and finite exhaustion in the **specified manual
  arithmetic-core model** when the exponential offline fallback is
  disabled. Host iteration, allocation and exception dispatch are outside
  this model; the Python/C# full-width routes have not adopted it.
- `Fault66IdealTraceBound.victim_trace_length_le` proves from the actual Lean
  double-and-add trace that a 125-bit execution performs at most 248 fault
  tests. `Fault66IdealPerPointNumerics.ideal_fraction_at_least_one_in_4096`
  kernel-checks that at most 264 distinct clear requirements plus one
  independent fault requirement have ideal success fraction at least
  `1/4096`. The conditional trace theorem assumes at most four additional
  classifier clear requirements. These results concern a **valid candidate
  point** under an ideal independent-output model; they do not prove the
  deterministic source's distribution or the per-coordinate premise.
- `Fault66CofactorProjection.nonzero_projection_has_prime_order` uses the
  already certified curve cardinality `8*r` and primality of `r` to prove
  that any nonzero eightfold projection has exact order `r`.
  `projected_small_coefficients_distinct` proves injectivity for all
  coefficients below `2^124`, covering the candidate branch range. This
  supplies a rigorous low-order screen for a prospective full-width route.
  The current Python/C# candidate loops have not adopted it, and the chance
  of obtaining a nonzero projected point still needs a source-law bound.
- `Fault66ProjectedBranchRange.branch_coefficient_below_124` derives the
  branch coefficient bound from the actual prefix recurrence for all 123
  inferred-bit stages. `tested_branches_distinct` then proves the zero and
  one branch points differ after a nonzero cofactor projection. This is a
  within-candidate fact; it does not prove that the required wrong-branch
  fault input is fresh relative to every prior candidate's SHA queries.
- `Fault66GeneratorCandidates` proves that successive multiples of the
  source's certified `BASE_POINT` are valid, nonzero, pairwise distinct and
  of full prime order throughout the `2^26` range. Its successor rule needs
  only one curve addition per new candidate. `Fault66GeneratorBudgetBridge`
  proves the exact 52,899,840-point conditional allocation fits inside
  that range. `Fault66GeneratorScanWork` joins a no-fallback arithmetic-core
  cap for this alternate route without point lifting. This **solves point
  supply and low-order rejection mathematically** for a generator-based
  full-width route while retaining the existing x-scan as reference code.
  Python/C# have not adopted the generator route, and the adaptive
  fault-output law remains unproved.
- `Fault66AdaptiveFreshnessMath` proves a finite collision bound: for each
  proposed fault-input pair that is injective in a sampled candidate scalar,
  every previously queried pair excludes at most one scalar.
  `Fault66CurveInputInjective.pair_input_injective` proves this injectivity
  for actual challenge-66 curve pairs when the left coefficient is nonzero
  and below the certified prime subgroup order. With at most 496 proposed
  pairs and 52,899,840 prior trials of at most 496 pairs each,
  `Fault66AdaptiveHazardBudget.curve_fresh_success_fraction` combines the
  exact collision count with the *ideal fresh-output* success mass. A
  uniformly sampled nonzero subgroup scalar then has conditional success
  fraction at least `1/4097`, provided the proposed clear/fault requirements
  are internally consistent and their fresh outputs are independent uniform
  6-bit values. `conditional_4097_budget` proves the same 430,080 trials at
  each of 123 stages still give total exhaustion at most `2^-128`. This is a
  distinct random-scalar candidate route. Python and C# now expose bounded
  125-bit host variants; their source-to-ideal law remains an explicit premise.
- `Fault66SourcePairEnvelope.source_shaped_ideal_trial_certificate` joins the
  source-shaped pair list, clear/fault consistency, and conditional `1/4097`
  per-trial fraction for admitted 125-bit scalars. The list has at most 496
  proposed pairs and 264 distinct clear requirements; the wrong-branch
  target pair is absent from the required-clear set.
- `Fault66IdealOutcomeCount.ideal_mass_is_exact_count` proves the finite
  sample-space count behind the ideal fraction: exactly `63^safe` assignments
  satisfy `safe` independent 6-bit clear outputs and one distinct zero fault
  output among `64^(safe+1)` total assignments. This is a combinatorial
  theorem, not an assertion that deterministic SHA-256 supplies those draws.
- `Fault66DigestProjection.sample_eq_mod` matches the host's first-eight-byte
  big-endian word modulo 64 to the six-bit sample, and
  `sample_fiber_count` proves exactly `2^58` preimages per outcome among the
  `2^64` possible words. Its exact-name Lean 4.35.0-rc3 audit passes at
  `-M 2048` with standard axioms only. This yields a uniform six-bit sample
  if the 64-bit word is uniform; it supplies no SHA-256 or adaptive
  independence law.
- `Fault66ActualPairOutcomeCount.actualIdealEquiv` is an explicit bijection
  between assignments on a finite clear-pair set plus a separate fault pair
  and the indexed ideal model. `Fault66CurvePairEncoding` proves that the
  source's bounded coefficient pairs encode injectively as actual curve-point
  pairs for each nonzero prime-order candidate. Its source theorem preserves
  the clear-set cardinality and keeps the fault target separate after curve
  encoding. `Fault66SourceOutcomeMass.source_curve_pair_assignment_count`
  therefore proves the exact `63^safe` and `64^(safe+1)` counts on the
  source-shaped **curve-point pair** domain. The serialized SHA-256 payload
  encoding and deterministic SHA distribution remain separate obligations.
- `Fault66PayloadAmbiguity` kernel-checks a structural counterexample for the
  current variable-width, zero-separated payload:
  `encodePair 1 0 4 256 = encodePair 256 4 1 0`, with both sides equal to
  `040100000400040100` in hex. The coordinate tuples differ. They are **not
  asserted to be valid points on the challenge curve**, so this does not
  demonstrate an actual challenge-run collision. It rules out a generic
  injectivity proof for that serializer. A source route should use explicit
  length framing or fixed-width coordinates, or prove injectivity on the
  restricted curve-point domain before treating distinct pairs as distinct
  SHA-256 inputs.
- `Fault66FixedPairFraming` proves that a tagged 33-position point record
  using two fixed 16-digit base-256 coordinates is injective, and that a
  pair occupies exactly 66 positions. `Fault66CurvePairFixedFraming` lifts
  this to every actual challenge-curve point, including infinity: distinct
  point pairs have distinct 66-position encodings. The byte-conversion
  theorem proves that all digits are below 256 and that conversion to
  eight-bit bytes preserves injectivity. The resulting 66-byte payload has
  at most two SHA-256 padded blocks. Both exact-name audits pass Lean
  4.35.0-rc3 at `-M 2048` with standard axioms only. This is a mathematically
  valid replacement encoding. Python and C# now expose selectable fixed-
  framing fault predicates on the same bytes. Each emits 33 zero bytes for
  infinity; a finite point emits tag `04` followed by two zero-padded,
  16-byte big-endian coordinates. This is the reverse of Lean's padded
  base-256 digit lists. Both concatenate left and right point records,
  then take the first eight SHA-256 digest bytes as a big-endian integer
  modulo 64. A cross-language fixture checks the bytes, manual/reference
  SHA parity and no-fallback recovery of a three-bit scalar with matching
  query/candidate counts. This is an algorithmic source correspondence,
  not a literal AST proof. The default 32-bit source route and its pinned
  receipt still use the old variable-width encoding. The new 125-bit route
  selects fixed framing; only its small deterministic control-flow fixture
  has been executed. A separate complete 125-bit Python reference-route
  recovery is recorded below; it does not validate the SHA-output law.
- `Fault66AdaptiveComposition.full_length_adaptive_weighted_budget` proves
  that any fixed finite trial space with conditional failure fraction at most
  `4096/4097` at **every reached history** meets the 123-stage `2^-128`
  exhaustion budget. The induction permits the continuation predicate to
  depend on the complete prior history; it does not assume independent
  trials.
- `Fault66VariableChoiceComposition.full_length_variable_choice_budget`
  removes the fixed-cardinality restriction: each reached history may have
  a different positive finite number of uniform choices. A conditional
  `4096/4097` continuation bound at each history still gives the same
  123-stage `2^-128` exhaustion budget. This is the appropriate tree shape
  for source trials whose clear-pair count changes with the known prefix.
  It does not derive that conditional bound from the actual source sampler.
- `Fault66JointSourceTrialMass.source_joint_assignment_counts` counts one
  source-shaped trial's joint nonzero subgroup-scalar choice and its ideal
  output assignments. `source_joint_conditional_fraction` combines that
  count with the collision bound: the total joint choice count is at most
  `4097` times the count of fresh keys with a correct clear/fault assignment.
  This is an exact conditional `1/4097` **ideal-model** result on the actual
  curve-point pair inputs. The host's candidate-selection law, serialized
  deterministic SHA-256 law are still open. Payload injectivity is now proved
  for the selectable fixed-framing route, not for the original fixture route.
- `Fault66IndexedSourceHazard` embeds every fresh correct assignment into
  the joint choice space and counts its image as an explicit success set.
  `Fault66AbstractTrialTree` packages a finite per-history hazard without
  expanding its dependent curve-point assignment type in the recursion.
  `Fault66SourceTrialBridge.full_length_source_ideal_budget` then proves the
  full 123-stage `2^-128` exhaustion bound for **any history-dependent family
  of admitted source-shaped ideal trial frames**. Each frame carries the
  124-bit source trace, canonical scalar and prior-query cap; each trial draws
  a uniform nonzero subgroup scalar and independent fresh six-bit outputs.
  This is a complete adaptive ideal-model theorem, not a law for the current
  deterministic SHA-256 host or its sequential x-coordinate sampler.
- `Fault66HalfBudgetNumerics`, `Fault66HalfBudgetTree` and
  `Fault66HalfBudgetSource` sharpen that source-shaped ideal result to
  `2^-129` for all 123 stages and 430,080 trials per stage. The numerical
  step checks the stronger finite inequality; the tree step permits
  history-dependent finite choice spaces.
- `Fault66UniformScalarSampler` specifies 256 raw 125-bit draws per scalar
  request, accepts the first value below the challenge subgroup order minus
  one, and proves that accepted labels are equiprobable under a uniform raw
  table. It bounds one request's exhaustion by `2^-256`.
  `Fault66SamplerExhaustionBudget` unions over all 52,899,840 request slots
  without assuming independence between requests and proves a total bound
  of `2^-129` under a uniform raw-table law at each slot.
  `Fault66CombinedFailureBudget.ideal_plus_sampler_at_most_target` joins
  these two charges at `2^-128`. Its exact-name Lean 4.35.0-rc3 audit passes
  at `-M 2048` with standard axioms. This is a bound on an ideal failure
  mass plus sampler exhaustion probability. It does not assert that the
  deterministic SHA-256 outputs obey the ideal reached-history law. The
  Python/C# full-width routes now implement this bounded raw-draw sampler;
  OS uniformity and adaptive freshness remain explicit premises.
- `Fault66ScalarSamplerChoice` proves that accepted raw labels and the
  ideal trial's `Fin(order−1)` key space correspond exactly, and that every
  accepted key has the same number of first-hit raw tables. Its focused
  `-M 2048` axiom audit passes. The host entropy and independent fault-output
  premises remain necessary for the complete joint-choice law.
- `Fault66ReachedHistoryLaw.continued_failure_le_mass` proves a genuine
  event bound from a local premise: each child reached-history event has at
  most one uniform share of its parent event's probability. The recursive
  continuation event is then bounded by the existing adaptive
  `failureMass`; the theorem does not assume the final result bound.
  `Fault66SourceStageEventBudget` specializes this to 123 potentially
  different source-shaped stages and bounds their exhaustion-event union by
  `2^-129`. `Fault66SourceEventTotal.wrong_or_missing_at_most_target`
  combines that event with bounded scalar-sampler exhaustion at `2^-128`,
  under explicit local joint-choice, uniform raw-table and operational
  failure-coverage premises. All three exact-name Lean 4.35.0-rc3 audits
  pass at `-M 2048` with standard axioms only. The remaining coverage proof
  must map Python/C# wrong-or-missing outcomes to the modeled stage/sampler
  events. The joint-choice law requires independent fresh fault outputs at
  reached histories; deterministic SHA-256 alone does not establish it.
- `Fault66BoundedStageControl` models the bounded per-stage list scan,
  composes 123 stages, and resolves the final bit against the public point.
  `wrong_or_missing_requires_empty_stage` proves that, for a canonical
  125-bit secret and sound accepted observations, a wrong or missing result
  forces a particular stage's finite scan to return no accepted candidate.
  `empty_scan_forces_all_choices_continue` then proves every modeled good
  choice in that candidate list was absent, provided each good choice would
  yield the classifier/victim observation. Its exact-name Lean 4.35.0-rc3
  audit passes at `-M 2048` with standard axioms only. The remaining
  operational bridge maps Python/C# prefix-dependent targets, sampled
  candidate lists and sampler aborts to this stage model and the
  `Fault66SourceEventTotal` reached-history events.
- `Fault66FiniteHostCoverage` removes the arbitrary failure-coverage set
  premise for a bounded host-shaped scanner. An empty recorded candidate
  list scan yields a full continuation path when the trace has the declared
  length and choice ranges, its points are exactly the recorded points, and
  every *recorded* good assignment gives an accepted classifier/victim
  observation. The trace obligations apply only to worlds without sampler
  exhaustion; hypothetical assignments for the same key are not assumed to
  match deterministic host outputs.
  The path is proved to belong to the existing `stageFailure` event. Its
  `modeled_host_failure_at_most_target` theorem combines this coverage with
  the 123-stage and sampler event budgets to bound wrong-or-missing results
  by `2^-128`. The exact-name audit passes Lean 4.35.0-rc3 at `-M 2048`
  with only standard axioms. The theorem still assumes the local choice law,
  uniform raw tables, the recorded-trace correspondence and observation
  semantics. It is not a proof of deterministic SHA-256 independence.
- `Fault66ConcreteObservationLaw.source_observation_is_sound` instantiates
  the bounded scanner's soundness premise with the actual classifier and
  full victim oracle for a fixed 124-bit post-leading-one scalar list.
  Stages outside the 123-step recovery are inert. Its
  `source_host_failure_at_most_target` theorem removes the abstract
  observation-soundness premise from the conditional `2^-128` result.
  Both exact-name checks pass Lean 4.35.0-rc3 at `-M 2048`, with standard
  axioms only. The fixed bit-list decomposition, recorded source trace and
  local source laws remain premises; no distribution law is inferred from
  deterministic SHA-256.
- `Fault66PostLeadingBits.full_width_stage_decomposition` proves that one
  fixed 124-bit post-leading-one list splits into the known prefix, current
  bit, next bit and suffix at every one of the 123 recovery stages.
  `Fault66FixedBitsSourceTotal.fixed_bits_host_failure_at_most_target`
  applies that split to the conditional `2^-128` theorem, eliminating the
  separate stage-decomposition premise. Its Lean 4.35.0-rc3 exact-name and
  axiom audit passes at `-M 2048`. The scalar encoding, host trace and source
  laws remain explicit premises.
- `Fault66LazyCandidateScan.recover_scalar_lazy_eager_agree` proves that a
  123-stage on-demand scanner returns exactly the same recovered scalar as
  its complete bounded candidate tape: after a stage succeeds, unread
  candidates cannot affect its result; a stage without success consumes its
  full budget. `Fault66LazySourceTotal.lazy_fixed_bits_failure_at_most_target`
  transfers the conditional `2^-128` wrong-or-missing bound to the lazy
  result, requiring tape completion only in worlds where scalar sampling
  has not exhausted. Both Lean 4.35.0-rc3 exact-name audits pass at
  `-M 2048` with standard axioms only. This closes the lazy-versus-eager
  mathematical mismatch, but host-to-tape correspondence and the source
  distribution laws remain open.

## Python/C# bounded-loop correspondence

The selectable full-width entry points are
`Python/Set8/Solution8_66.py::solve_full_width` and
`CSharp/Set8/Solution8_66.cs::SolveFullWidth`. Both admit a canonical
125-bit scalar below the base-point order and pass a fixed-framing fault
predicate to a victim that keeps the scalar private. Their bounded candidate
loops have the same control shape:

| Source step | Python | C# | Mathematical interpretation |
| --- | --- | --- | --- |
| Raw scalar | `sample_nonzero_scalar` tries at most 256 unsigned 125-bit words and returns the first admitted word plus one. | `SampleNonzeroScalar` uses the same bound and rejection rule; its default provider masks a 16-byte word to 125 bits. | A nonzero scalar below the base-point order or a sampler-exhaustion event. Uniformity remains an OS-provider premise. |
| Candidate | `WEIERSTRASS.scale(BASE_POINT, scalar)` | `Curves.Weierstrass.Scale(Curves.BasePoint, scalar)` | A point in the base-point subgroup. The non-infinity result uses the admitted scalar range and curve-order theorem. |
| Stage | The `for` loop makes at most `TRIALS_PER_STAGE = 430_080` candidates. Only an identified branch with a fault-free victim call appends its complement and breaks. | The `for` loop has the same cap, acceptance test, complement, and break. | The bounded `scan` result; a successful consumed prefix ignores the unread tape by `Fault66LazyCandidateScan`. |
| Counters | `candidates += 1` follows point construction; `FaultOracle.multiply` increments `queries` once, and the short-circuit `and` calls it only when a target is present. | `candidates++` follows point construction; `FaultOracle.Multiply` increments `Queries` once, and `||` skips it when no target is present. | `Fault66FirstSuccessCost.scanWithCounts` charges exactly these control-flow points. [The modeled receipt](benchmarks/fault66-indexed-scan-cost-proofs.json) proves queries ≤ candidates and ≤52,899,840 candidates over 123 stages. A formal correspondence with both source loops remains F21-B. |
| Exhaustion | Sampler or stage exhaustion raises `RuntimeError`. | The corresponding paths raise `InvalidOperationException`. | Either exception is a missing result. Invalid caller inputs and platform/library failures are outside the admitted mathematical route. |
| Final bit | Compare the two completions of the 124-bit prefix with the public point. | The same two public-point comparisons. | `finalBitFromPublic` after 123 recovered stages. |

The focused cross-language fixture `tests/test_fault66_sampled.py` passed
(`2 passed`) after checking one draw for an early success, exactly two draws
for a failed two-trial stage, an unclassified skip (two candidates, one query),
a classified victim fault before success (two candidates, two queries), the
named stage-exhaustion exception, bounded sampler exhaustion, and no offline
fallback. This is a controlled three-bit fixture; it does not validate the
SHA-output law or the complete 125-bit native route.

A reproducible full-width Python run is in
`scripts/check_fault66_full_width.py`; its JSON result is in
`docs/benchmarks/fault66-full-width-python.json`. The matching C# command is
`dotnet run --project CSharp/Cryptopals.Education.csproj --no-build -- --fault66-full-width`;
its JSON result is in `docs/benchmarks/fault66-full-width-csharp.json`. The fixed secret
`(BASE_ORDER + 2^124) // 2` is a canonical 125-bit scalar. The reference
fixed-framing route recovered it through all 123 stages without an offline
fallback: 116,126 candidate points, 1,390 oracle queries, and 437.484 seconds
elapsed on this machine. C# independently recovered the same secret through
all 123 stages without fallback, using 115,335 candidate points and 1,095
oracle queries in 540.331 seconds. These are two functional runs. They neither estimate
the rare exhaustion probability nor proves the conditional distribution of
the deterministic SHA-256 predicate.

The control-flow review and lazy/eager theorem settle the early-stop and
stage-cap shape. The remaining source-to-tape proof must identify each
consumed scalar and its fixed-framed SHA outputs with one indexed
`FullChoice` assignment at the reached history, including reused point-pair
inputs. Its conditional distribution law must then be justified or retained
as an explicit hypothesis. No full-width result is accepted on this
control-flow review alone.
- `Fault66SourceObservationSemantics` proves that clear values on the
  source-shaped required-pair list make the full group-operation victim run
  fault-free, and that those clear values plus the designated wrong-branch
  fault make the classifier return that branch. `Fault66GoodAssignmentSemantics`
  interprets each counted good six-bit assignment as a Boolean fault
  function on its actual curve-point pairs and proves the accepted
  classifier/victim observation recovers the actual bit. Thus the ideal
  success set has the required deterministic meaning; the host's sampling
  law and payload serialization remain separate obligations.
- `Fault66GoodIndexObservation.indexed_stop_forces_host_acceptance` now opens
  the *indexed* counted success set. If an index encodes the sampled scalar
  and the host's actual six-bit pair outputs, a stopped index has a fresh
  scalar and forces the classifier target plus a fault-free victim call.
  The theorem assumes the Boolean fault predicate agrees with those six-bit
  outputs on the queried pairs; it does not assume their distribution.
  Its exact-name Lean 4.35.0-rc3 audit passes at `-M 2048` with standard
  axioms only. The remaining coverage step is to identify every consumed
  Python/C# candidate with such an index at its reached history. The
  reached-history source law is still a separate premise.
- The direct indexed route avoids Lean's expensive projection of the
  proof-carrying `Trial` record. `Fault66DirectChoiceTree.full_length_half_budget`
  proves the same source-shaped 123-stage exhaustion allocation at
  `2^-129`; `Fault66DirectStageEvent` turns it into a reached-history event.
  `Fault66DirectConsumedPath.empty_scan_is_direct_valid_path` requires
  scalar/output realization **only for candidates actually consumed** by a
  failed stage. `Fault66DirectHostCoverage.modeled_host_failure_covered`
  derives the wrong-or-missing event inclusion from that trace, the actual
  classifier/victim semantics and final public-point check.
  `Fault66DirectHostResult.modeled_host_failure_at_most_target` joins this
  with the separate `2^-129` sampler-exhaustion budget to give `2^-128`
  for the modeled recovered scalar under explicit reached-history and raw
  table laws. `Fault66DirectConstructedTrace.host_trace_realized` constructs
  every indexed scalar/output choice from an adaptive scalar function and
  one fixed six-bit output function, without a probability assumption.
  The joint exact-name audit passes Lean 4.35.0-rc3 at `-M 2048` with only
  standard axioms. The Python/C# to constructed-trace correspondence and
  the reached-history law for their deterministic SHA-256 predicate remain
  open; this is a conditional mathematical host model, not an unconditional
  source guarantee.
  `Fault66DirectSampledTrace.successful_sampled_candidate` now connects
  every in-range stage/trial slot to its bounded 256-word table: outside the
  existing sampler-exhaustion event, the first admitted raw word equals the
  constructed trace scalar minus one. Its `sampled_trace_realized` theorem
  supplies the consumed-choice realization with those sampled keys. The
  separate exact-name axiom audit passes Lean 4.35.0-rc3 at `-M 2048` with
  only `propext`, `Classical.choice`, and `Quot.sound`. This is a deterministic
  sampler/trace bridge; it does not establish a distribution for the fixed
  SHA-256 outputs or by itself verify the complete Python/C# host loop.
  `Fault66DirectWeightedStageEvent` replaces the stronger equal-share law
  for **every** indexed child with a bound on the sum of continuing child
  masses at each reached history. It proves the same `2^-129` bound for all
  123 stage exhaustions. `Fault66DirectTotalEvent` and
  `Fault66DirectHostResult` now use that weighted law and retain the combined
  `2^-128` conditional result. Their exact-name audit passes at `-M 2048`
  with only standard axioms. The weighted law remains an explicit premise:
  its intended derivation must track the actual prior queried pairs, show
  which new candidate inputs are fresh, and justify the conditional output
  distribution on those fresh inputs. Repeated inputs are counted as
  continuing choices; fixed SHA-256 alone does not provide this law.
  The weighted-law premise now applies only to histories shorter than the
  430,080-candidate stage cap. `Fault66FreshGoodMassLaw` derives it from
  (a) a child-event mass partition and (b) the uniform conditional share of
  **fresh successful** indexed choices; it uses the already proved
  4097/4096 finite count and assigns no uniform share to collision choices.
  `Fault66PrefixChildPartition` proves (a) for any measurable choice tape,
  along with terminal-prefix membership. Both new exact-name audits pass
  Lean 4.35.0-rc3 at `-M 2048` with standard axioms only. The remaining
  probabilistic obligation is (b) for the actual source-shaped tape and a
  prior set that records every earlier queried pair. This has not been
  established for fixed SHA-256; host-to-tape correspondence also remains.
  `Fault66FreshFunctionFibers` proves the exact finite conditional count
  underlying (b): prescribing any one assignment on a fresh set gives the
  same number of total six-bit functions compatible with fixed prior
  values, and its fraction is the reciprocal of the number of fresh
  assignments. `Fault66CurveFreshFunctionLaw` proves that a scalar outside
  `priorCollisions` makes the actual required clear and target curve-point
  pairs disjoint from the prior set, then instantiates that fraction for
  the candidate's assignment domain. `Fault66FreshGoodFunctionMass` extends
  the count to any predicate on fresh assignments. The curve specialization
  now proves that the actual good-output event has exact conditional mass
  `63^safe / 64^(safe+1)` and at least `1/4096` for each fresh scalar,
  because `safe ≤ 264`. These exact-name audits pass Lean 4.35.0-rc3 at
  `-M 2048` with standard axioms only. This does not yet
  establish the adaptive key/output law at a reached history: it still
  needs the prior-query invariant, the joint source distribution, and
  host-to-tape correspondence. Fixed SHA-256 remains an explicit hypothesis.
  `Fault66ProposedHistoryPairs` now constructs the conservative union of all
  earlier proposed candidate inputs and proves each trial set is included.
  Its cardinality is at most `history.length * 496`, hence within the
  `allocatedTrials * callsPerTrial` collision budget for bounded histories.
  Its Lean 4.35.0-rc3 exact-name audit passes at `-M 2048` with standard
  axioms. The adaptive frame's prior set and actual host queries still need
  to be identified with this construction.
  The same oracle output function is reused across stages. The new
  `Fault66GlobalPriorPairs` construction unions all proposed inputs in
  completed earlier stages with prior inputs in the current stage. It
  proves both inclusions and the total cardinality cap
  `allocatedTrials * callsPerTrial` when each stage has at most 430,080
  candidates. The actual frame must still be identified with this global
  prior set.
  `Fault66GlobalPriorFrames` now constructs bounded-history frames with
  that prior and proves a self-consistency equation: the prior built from
  the resulting frames equals the prior built from their templates,
  because proposed inputs do not depend on the prior field. It also
  preserves the host's known-prefix and full-bit equations. A completed
  previous-stage transcript is fixed within this construction, whereas
  the actual transcript is random.
  `Fault66PriorStateStageBudget` partitions a measure by any finite
  previous-transcript state. If each conditional state has the weighted
  continuation law, summing over states leaves the stage rate unchanged.
  It proves the all-stage `2^-129` bound and the joined `2^-128` bound with
  sampler exhaustion. `Fault66ChoiceUpperBound` proves a uniform finite
  alphabet for every source choice. `Fault66FinitePriorTranscript` embeds
  valid bounded completed histories in finite tapes, while
  `Fault66FinitePriorPartition` proves this encoding lossless, its observed
  state fibers disjoint and covering, and the weighted stage bound on
  those fibers. The measurable observed host-state map, measured joint
  raw-table/oracle law, and host-event coverage remain open.
  `Fault66AdaptiveFreshEvent` proves a stronger adaptive conditional law:
  any event determined solely by outputs on a prior pair set is unchanged
  when the fresh candidate outputs are overwritten. Consequently the good
  event retains its exact `63^safe / 64^(safe+1)` fraction at that reached
  history. `Fault66FreshKeyMixture` averages over a uniform nonzero scalar;
  after discarding all collision keys, the conditional trial success is at
  least `1/4097`. This supplies the full *ideal finite random-function*
  calculation for an output-determined history, not a distributional fact
  about deterministic SHA-256 or the host's raw tables. Source-to-history
  and host-to-tape correspondence remain open.
  The bounded scalar sampler has an exact finite conditional law too:
  `Fault66ScalarSamplerChoice.accepted_key_exact_conditional_count` proves
  that, conditional on a 256-word table containing an accepted raw word,
  each of the `order-1` nonzero scalar labels has the same share. The
  previously proved sampler-exhaustion bound remains a separate event.
  `Fault66AcceptedTableMixture` proves accepted tables exist and exactly
  reweights any scalar success-mass function by those table counts. Its
  `1/4097` theorem shows that the accepted-table model preserves the
  fresh-key average lower bound. These finite counts do not establish
  independence across host requests or between raw tables and the
  oracle-output function.
  `Fault66CurveFreshFunctionLaw.source_adaptive_accepted_table_good_at_least_one_in_4097`
  instantiates the table-weighted count with the curve's required
  clear/target pair assignments and an event determined by prior outputs.
  This closes the ideal finite-source sampler/fresh-output combination;
  the measured host prefix event and fixed SHA-output law remain separate.
  `Fault66HostTraceQueryInvariance` proves the missing pathwise fact for
  the constructed ideal trace: each candidate index depends only on its
  proposed pair outputs, and agreement on the union of pairs proposed
  along one adaptive trace forces the same trace. That union is contained
  in the global prior set. For the self-consistent bounded frame family,
  the fixed reached-trace event is therefore determined by its actual
  `SourceFrame.prior` field. The remaining bridge is the measured product
  source and the adopted host's prefix-trace identification.
  `Fault66CurveFreshFunctionLaw.source_reached_trace_accepted_table_good_at_least_one_in_4097`
  then applies the accepted-table fraction to that exact reached event
  for each reachable bounded trace. This discharges the finite ideal
  source's per-history rate, still expressed as a cardinal fraction. It
  does not yet prove the corresponding measured prefix-child mass or an
  output law for deterministic SHA-256.
  `Fault66FiniteProductMeasure` proves a generic exact count and uniform
  measure formula for disjoint table fibers in a finite product.
  `Fault66JointTableMeasure` specializes those fibers to the 256-word
  accepted-scalar tables. The curve-specific theorem
  `Fault66CurveMeasuredJointSource.reached_measured_good_at_least_one_in_4097`
  now proves a measured `1/4097` bound for each reachable bounded trace in
  the ideal conditional product of an accepted table and a prior-consistent
  uniform output function. This is the count-to-measure bridge on the
  ideal source. Identifying that measure with the actual `P.real`
  prefix-child event, and justifying the host raw-table/SHA joint law,
  remain open.
  `Fault66FreshGoodMassLaw.weighted_of_good_total_mass` consumes an
  aggregate good-child mass of at least `parent/4097` and the existing
  child partition to prove the weighted continuation law. This matches the
  finite joint-key calculation directly. The remaining bridge is an
  equality/inclusion between that finite good event and the measured
  reached-child events on the adopted host trace.
  `Fault66PrefixChildPartition.source_prefix_weighted_of_good_total` now
  supplies the prefix-trace version, deriving its child partition from
  disjoint prefix events. The only probabilistic premise in that bridge is
  the aggregate good-prefix mass at each reachable history.
  `Fault66PrefixHostResult.modeled_prefix_host_failure_at_most_target`
  fixes `reached` to that recorded prefix trace in the final conditional
  host theorem. Prefix terminal membership and the weighted stage law are
  derived; the `2^-128` conclusion still depends on the explicit measured
  aggregate good-prefix law, the raw-table source law, and the listed
  source-to-host correspondence premises.

All new exact-name checks used Lean 4.35.0-rc3, `-M 2048`, warnings as
errors and only standard axioms.

## Why the old hazard premise cannot be inferred from uniform hashes

`Fault66IdealHazardCounterexample` certifies that
`2^124 + (2^9 - 1)` is a canonical 125-bit scalar and that its source-shaped
trace executes **133 fault tests**. In an ideal model where the required
tested pairs have distinct independent uniform 6-bit fault outcomes, a
candidate accepted by the no-fault oracle needs those 133 outcomes clear
and a specified wrong-branch fault. Its success probability is at most

`63^133 / 64^134 < 1/512`.

The final inequality is kernel checked as `512 * 63^133 < 64^134`.
Additional classifier requirements can only reduce success. This is a
counterexample to deriving a universal `1/512` per-candidate lower bound
from an ideal uniform-hash story. It does **not** establish the actual
distribution of SHA-256 on the source's curve-point inputs. The old
cardinality premise is stronger still: independent random outputs do not
guarantee that every group of 512 choices contains a success.

## A conditional allocation with more slack

`Fault66RebudgetedFullWidth` proves that, **if** at every reached history
at most 4,095 of 4,096 uniform choices continue, then 430,080 trials per
stage across 123 stages give a combined exhaustion probability at most
`2^-128`. The exact allocation is **52,899,840** coordinates, within
`2^26 - 1`. Its generic adaptive-tree theorem proves the bound under the
stated premise. This is a mathematical budget, not evidence that the actual
source meets the premise. It exceeds the current host limit of `2^23`.

## Remaining acceptance gate

1. Establish **host-to-trace correspondence** for the adopted Python/C#
   bounded loops. Lean now derives failure coverage from a recorded
   candidate list: the remaining bridge must show that each host run's
   prefix-dependent target, sampled point, bounded abort and final comparison
   match that list and its trace, and that each recorded good indexed
   assignment gives the host's actual classifier/victim observation.
   Classifier/victim soundness and the fixed-list decomposition are checked
   for all 123 stages. Lazy scans are proved equivalent to full bounded
   tapes. The Lean model proves the resulting wrong-or-missing event
   inclusion.
2. State and justify the **reached-history source law** on that same route.
   The ideal joint scalar/fault-assignment model, the `2^-129` stage bound,
   and the `2^-129` raw-sampler bound are checked. OS random-word uniformity
   and independence of fresh fixed-framed SHA-256 outputs are still
   hypotheses for the host. A deterministic SHA-256 implementation alone
   cannot establish the independent-output law; no unconditional host
   `2^-128` claim follows from the existing theorem.
   `Fault66MeasuredPrefixBridge.reached_good_total_of_joint_law` now proves
   the exact measure-to-prefix transfer under an explicit conditional
   accepted-table/output law and a fresh-good-event inclusion into the
   successful recorded children. The remaining work is to derive those two
   premises for the full adaptive source; the transfer itself is checked at
   `-M 2048` with standard Lean axioms.
   `Fault66AdaptiveJointSourceLaw` additionally proves the exact finite
   product identity for a fixed prior state and the `1/4097` lower bound
   after mixing a finite family of reached prior states. Its local premises
   still need instantiation with the concrete 123-stage trace fibers and
   the counted good event. It does not certify the host's OS/SHA law.
   `Fault66FullWorldFiberLift` proves the subtype-to-full-function count,
   and `Fault66CurvePriorStateMixture.local_curve_fiber_bound` proves the
   corresponding `4097` count for every nonempty reached event determined
   by the frame's prior outputs. Both exact-name audits pass at `-M 2048`.
   A checked single theorem over all concrete prior states is still needed;
   the direct all-state specialization expanded the huge finite function
   type during elaboration, so only its generic mixture and curve-local
   inputs are currently checked.
3. Join the coverage and source-law premises to the already checked
   all-terminal-path arithmetic cap below `2^63` bit-position units, and
   retain the completed 125-bit Python/C# reference-route fixture checks.
   Host allocation,
   exception dispatch and OS RNG internals are outside that mathematical
   arithmetic account and must be described separately.

The 125-bit result remains open until these steps are proved on the same
domain. No inference from the fixed 32-bit fixture or an unrelated signed
producer is used as a substitute.

## Visible closure checkpoints

| Step | Mathematical deliverable | Status |
| ---: | --- | --- |
| 1 | Correct the old `1/512` inference and exhibit an exact conditional `2^-128` allocation | Done; the latter assumes a `1/4096` reached-history hazard. |
| 2 | Count every candidate's fault-hash/curve-add calls and bound encoded SHA-256 blocks | Done under the source loop's prefix and coordinate limits. |
| 3 | Price point construction, hashing, curve operations and every terminal path in one specified bit-work convention | The adopted sampled route now has a Lean-checked all-terminal-path arithmetic cap of 6,803,420,073,274,370,555 bit-position units, below `2^63`, under explicit request/prefix trace bounds. OS RNG internals and host allocation/exception dispatch remain outside this mathematical model; source-to-trace correspondence is algorithmic rather than literal AST verification. |
| 4 | Establish the actual source's reached-history success law, including point availability and no-fault acceptance | In progress: the source-shaped pair envelope, exact curve-point-pair assignment count, explicit joint success set, good-assignment-to-classifier/victim observation bridge and full adaptive ideal-model `2^-129` bound are checked. Python/C# now sample nonzero base scalars with 256 raw 125-bit draws per candidate, generate prime-order points, and use the Lean-proved injective fixed framing. Lean checks the accepted-key law under uniform raw tables and bounds sampler exhaustion by `2^-129` over every trial. OS entropy and the reached-history independent SHA-output law remain explicit premises. |
| 5 | Join the full-width result, law and work to adopted Python/C# full-width routes | Host routes and conditional Lean event/work theorems exist. Complete 125-bit Python and C# reference-route recoveries passed. Host failure coverage and the reached-history source laws remain premises. |
