# Remaining mathematics: execution rounds

Checkpoint: 2026-11-05. This is the detailed execution plan for
[PURE_MATH_NEXT.md](PURE_MATH_NEXT.md), not a replacement objective.
The complete 1–66 goal remains active. This workstream is mathematics
only; protocol/recovery implementations and distribution-law work assigned
to the other agent are separate. The source gates and their original
identifiers remain in [MATHEMATICAL_GAPS.md](MATHEMATICAL_GAPS.md).

## Fixed scope and completion rule

Finish the actual arithmetic algorithms and their mathematical guarantees,
not literal Python/C# ASTs, compilers, allocators or library internals.
Keep efficient reference routes and the manual proof route. Reuse the
proved M01–M16 and A1–A5 results and existing finite-field geometry;
reopening a closed item requires a concrete counterexample, changed source
or a missing premise encountered in the new composition.

Every price theorem must start from original input parameters and cover
all reached failures, rejected candidates, discarded attempts, retries,
early returns and exhaustion. Successful transcripts, ideal caches,
unpriced callbacks or favorable auxiliary types are not cost premises.
All signs and complete finite candidate sets remain mandatory.

For the deterministic curve-order mathematics, the target is the actual
cardinality and an empty wrong-or-no-result event on the stated valid-input
domain. An optional fast path returning None is a priced transition to the
proved fallback. No claim that a fast path is always available follows
from its accepted-return theorem. Prime-field and geometric premises must
be derived at their actual entry points. Whole-challenge randomness and
primality risk must eventually compose with the separately tracked total
2^-128 budget; they are not silently absorbed into a conditional theorem.

One round is one complete mathematical exit, often several modules. A
short helper proof or a passing source file is progress inside a round,
not a completed round. Theorem counts inventory evidence; they are not
completion percentages. A round closes only after its full exit passes
source checks, exact-name axiom inspection, source/prerequisite hashing,
documentation and an isolated Git commit.

## Schedule and dependencies

R0 is source-closed in [91 endpoints across 20 modules](SEA_ATKIN_EQUAL_DEGREE_WORK.md).
R1 is source-closed in [74 endpoints across 13 modules](SEA_ATKIN_CANDIDATES_WORK.md).
There are **ten remaining planned rounds**, R2–R11, with two limited contingencies
described below. Execute the first unfinished round in order. Read-only
preparation for later rounds is useful while a confirmed live build runs;
it must not replace the current exit. No extra permission is needed to
continue authorized local pure mathematics.

| Round | Mathematical exit | Existing gap | Main dependency | Initial focused-work estimate |
| --- | --- | --- | --- | --- |
| R0 | Complete equal-factor-degree routine, all outcomes and computed cache | A6d.2e.4d | Closed matrix/divisor/cache packages | Source-closed; receipt linked above |
| R1 | Complete signed Atkin candidate traversal and exact membership | A6d.2e.4e | R0, closed matrix/divisor work | Source-closed: 74 endpoints, 13 modules |
| R2 | Complete Atkin parent from original curve inputs | A6d.2e.4f | R1, existing relation/root/domain proofs | 2–4 hours |
| R3 | Complete observation collection and mathematical controller entry | A6d.2e.5, first part | R2 and closed Elkies/Schoof returns | 2–4 hours |
| R4 | Balanced CRT partitions and full candidate-combination construction | A6d.2e.5, CRT part | R3 | 2–4 hours |
| R5 | Actual point generation, group prechecks and table construction | A6d.2e.5, group/table part | R4, existing group correctness | 3–5 hours |
| R6 | Complete signed matching, collision buckets and bounded scans | A6d.2e.5, matching part | R5 | 3–5 hours |
| R7 | Ambiguity refinement, exact fallback and whole-controller cost | A6d.2e.5, final composition | R6, existing exact completion | 3–5 hours |
| R8 | Actual auxiliary-prime selection under both stopping policies | A6e.1, prime part | R7; all earlier per-prime budgets | 4–8 hours |
| R9 | Degree, precision, height, cache and accumulated-modulus bounds | A6e.1, parameter composition | R8 | 3–6 hours |
| R10 | Supported classical/SEA/fallback asymptotics from proved budgets | A6e.2 | R9 | 2–4 hours |
| R11 | Fresh combined registration, axiom audit and mathematical handoff | Separate publication gate | R10 and every source receipt | 2–4 hours |

Initial remaining estimate after R0: **28–53 focused agent-hours**, plus
build waits. After R1, the remaining round allocations sum to **26–49
focused agent-hours**, plus build waits. These are the original allocations
for R2–R11; the planned evidence-based re-estimate is due after R2.
This is an engineering forecast, not a calendar promise;
import I/O and the prime-bound proof are the largest uncertainties.
Re-estimate after R2 and R7 from actual exits, remaining source loops and
compiler measurements. Report changed obligations explicitly rather than
silently adding more rounds. Routine formalization can use medium
reasoning; new number-theoretic bounds, difficult invariant design and
whole-budget composition warrant stronger reasoning. No repeated broad
reaudit of unrelated closed challenges is part of these estimates.

## Minimal context packets for each round

Read the current queue, the applicable proof map/receipt and the listed
entry points first. Expand into direct dependencies only when a proof
obligation requires it; do not reload the whole repository or conversation.

| Rounds | Actual arithmetic source entry | Reuse before adding proofs |
| --- | --- | --- |
| R1 | [sea_atkin.py](../Python/Set8/sea_atkin.py), `atkin_candidates_from_projective_order`; [SeaAtkin.cs](../CSharp/Set8/SeaAtkin.cs), `CandidatesFromProjectiveOrder` | [matrix/power](SEA_ATKIN_MATRIX_WORK.md), [actual divisors](SEA_ATKIN_DIVISOR_WORK.md), existing `SEAAtkinCandidateScan`/order semantics |
| R2 | Same files, `atkin_restriction` / `TraceRestriction`; relation and whole-fiber guards | R0/R1 receipts, [Elkies parent composition](SEA_ELKIES_PARENT_ATTEMPT_WORK.md), [unit-domain map](SEA_UNIT_DOMAIN.md) |
| R3–R7 | [sea.py](../Python/Set8/sea.py), `_certify_observation`, `_combine`, `_single_and_atkin`, `_combinations`, `_two_list_matches`, `count_points_sea`; [SeaPointCount.cs](../CSharp/Set8/SeaPointCount.cs), matching methods | [controller proof map](SEA_CONTROLLER.md), R2, the `SEAController*` source/correctness modules named below |
| R8 | [schoof_primes.py](../Python/Set8/schoof_primes.py), `trial_prime`, `next_prime`, `select_odd_auxiliaries`; [SchoofPrimes.cs](../CSharp/Set8/SchoofPrimes.cs), `TrialPrime`, `NextPrime`, `SelectOdd`; controller stopping loops | Existing selected-prefix/CRT/Hasse theorems and `SEAElkiesPrimeBound` |
| R9–R10 | Complete original-input budgets from R0–R8; [eta_modular.py](../Python/Set8/eta_modular.py) / [EtaModular.cs](../CSharp/Set8/EtaModular.cs), plus actual quotient/series schedules where a bound needs it | Original-parameter Elkies/Atkin/coefficient receipts, prime bound and declared arithmetic-price definitions |
| R11 | [mathematical verifier](../scripts/check_mathematical_proofs.py), Lean package registration and mathematical configuration tests | Every passed source receipt and exact dependency/name/hash inventory |

Keep a per-round handoff containing only: the current contract, proved
endpoints and source hashes, unproved obligations, live process handle,
exact failure diagnostic, and the next concrete action. Preserve existing
mathematical modules instead of refactoring them merely for uniform names.

## R0 — completed equal-degree package

Deliver the actual shape rejection, derivative, squarefreeness gcd, fresh
quotient/initial power, first fixed-root rejection, all orders 2..ell+1,
actual shrinking divisor enumeration, every proper-suborder gcd and the
immediate failed-proper-check return. Keep powers and reciprocal state
across all reached calls. Derive one global cache-extension allowance and
at most one factorization/proper-suborder phase. Include raw comparison,
division, indexing, normalization, output-copy and terminal work.

Prove literal refinement of the existing source controller for Some and
None, both arithmetic schedules' value agreement, separability and exact
Frobenius orbit of every root for accepted output. Connect this to the
degree of every irreducible factor, rather than just an lcm of degrees.
The public cost theorem covers malformed canonical arrays and every
rejection/exhaustion branch, without an accepted-result premise.

Exit: complete source/axiom receipt, proof map, current-gap update and
commit. Do not call this complete Atkin or complete SEA.

## R1 — completed signed trace candidates

1. Model the actual traversal of every trace 0..ell-1 and its discriminant
   and Legendre test, preserving the two arithmetic schedules.
2. Use the already proved raw companion matrix and binary-power models;
   include the full-order scalar check and every reached prime-divisor
   quotient check, including early rejection and repeated tests.
3. Use the actual shrinking divisor list, not a supplied factorization or
   ideal generator. Bound all exponents, cells, counters and copies from
   the original auxiliary prime and proposed projective order.
4. Prove exact membership in the complete signed trace set, no omissions,
   range, duplicate behavior and literal host/reference agreement.
5. Compose an all-outcome original-input budget for the complete scan.

Exit: A6d.2e.4e source-closed with both sign classes retained and every
rejection priced. No accepted order or favorable generator as cost input.

## R2 — complete Atkin parent

1. Start from original curve/field/auxiliary arguments. Price shape,
   primality/characteristic, discriminant and special-j guards, including
   rejected/unsupported arguments and every manual inverse.
2. Compose actual eta relation generation and specialization under both
   coefficient routes and Newton schedules, retaining original bounds.
3. Execute R0's whole factor-degree routine, the separately executed
   all-roots/unit-domain guard, and R1's complete candidate generation.
4. Derive the accepted ordinary/geometric interpretation from the actual
   available premises. Squarefreeness alone must not be used to infer
   ordinary reduction. Keep any genuinely required premise explicit and
   discharge it at the controller entry where the source establishes it.
5. Return exactly the actual restriction or deferral and derive the
   complete original-input all-outcome price. Preserve both trace signs.

Exit: **Atkin source gate A6d.2e.4 closed**. Reuse, do not re-prove, the
already certified eta norm, torsion-line geometry and guarded handoff.

## R3 — controller entry and observations

1. Inventory the actual Python/C# mathematical controller schedule and
   align it with `SEAFastObservation59`, `SEAControllerObservations59`,
   `SEAControllerCertifiedObservations` and the complete native-count model.
2. Prove the original curve/field domain at each call. Account for both
   backend/coefficient choices, skipped characteristics and failed attempts.
3. Compose every attempted Elkies/Atkin observation and exact Schoof
   replacement, carrying the actual retained caches and previous work.
4. Derive observation moduli, complete candidate lists and actual trace
   retention, including the ordinary-domain handoff where needed.
5. Bound the actual collection loop from its original selected-prime
   list. Prime-list-size substitution into field bit size waits for R8.

Exit: complete original-parameter observation-collection theorem, with
all deferrals and source call schedules priced. No selected-prime or
successful-observation transcript supplied to the public entry theorem.

## R4 — balanced CRT and candidate construction

1. Preserve the source partitioning policy, including ties and empty or
   singleton partitions; retain both signs and candidate order.
2. Compose manual composite inverses and each CRT update. Bound every
   unreduced product, representative, modulus and duplicate/copy operation.
3. Prove complete left/right combination lists and exact lengths from
   actual observation candidate counts; include normalization and repeats.
4. Connect actual partitions/inverses to `SEAControllerPrimePartition59`,
   `SEAControllerCompositeInverse59`, `SEAControllerCombinationList`,
   `SEAControllerCombinationLengths` and `SEAControllerTwoList`.
5. Produce a complete arithmetic budget for both lists and all setup.

Exit: priced, complete, signed CRT inputs for the actual matching stage;
neither a proposed trace nor an ideal balanced table is an input.

## R5 — points, group prechecks and actual tables

1. Derive every reached point-generation candidate, manual square root,
   sign choice, rejection and retry from the original curve and finite
   point/search parameters. Do not assume a point is found cheaply.
2. Compose the actual group operations and prechecks, including infinity,
   opposite points, exceptional denominators, rejected points and copies.
3. Construct actual baby/giant or signed-group entries and their canonical
   keys; preserve repeated keys and insertion/collision behavior.
4. Derive table lengths and scalar sizes from R4's computed combinations,
   retaining every abandoned attempt.
5. Price the entire preparation, including empty/failed preparations.

Exit: actual reached tables and prechecks with field/group meaning and
original-input all-outcome costs. No generic cheap-point or unit-group-
operation callback is left as a public budget premise.

## R6 — complete matching and scan budgets

1. Model actual key lookup/bucket construction and every left/right row,
   repeated-key collision, sign, emitted representative and Hasse check.
2. Price unsuccessful lookups, overfull buckets, duplicates, comparisons,
   copied matches and budget-exhausted prefixes, not only true collisions.
3. Connect to the existing complete-collision, signed-index and bounded
   scan theorems; derive their arithmetic premises from R4/R5 outputs.
4. Prove that a partial budget return cannot certify an incomplete trace
   set and that the actual sufficient full budget enumerates every match.
5. Bound actual bucket/scan work by original combination sizes and curve
   parameters, rather than assuming uniform hashing or collision sparsity.

Exit: exact complete-match meaning and full/partial arithmetic prices for
the actual scan. No hash-uniformity or unique-collision assumption.

## R7 — refinement, fallback and whole controller

1. Preserve the source ambiguity-resolution schedule, repeated points,
   filtering passes, disagreements and all discarded work.
2. Derive every retained ambiguity state and its finite decreasing measure;
   reuse `SEAControllerRefinement59` and `SEAControllerResolve59`.
3. Compose all exact Schoof fallback residues and the final CRT/Hasse
   completion. Include a fast budget of zero and exhausted fast attempts.
4. Sum R3–R6 and all retries into one original-input controller budget,
   with no successful transcript or unpriced fallback premise.
5. Prove actual cardinality and zero wrong-or-no-order events on the valid
   mathematical domain; identify separately any external probabilistic
   premises needed by the whole challenge.

Exit: **controller/fallback source gate A6d.2e.5 closed**, with full budget
and result meaning from original inputs under both supported policies.

## R8 — auxiliary primes and stopping

1. Model every tested prime candidate, trial/remainder division, excluded
   prime and characteristic skip; retain both selection/stopping policies.
2. Derive primality of each emitted auxiliary, strict order, distinctness
   and termination, plus an original-field-bit bound for the largest
   tested/emitted auxiliary and number of candidates/divisions.
3. Prove accumulated product coverage for the actual Hasse/CRT threshold,
   including the last overshoot and excluded/characteristic primes.
4. Derive the kernel's strict ell<p domain where its divisions require it;
   handle small-field boundary cases through the actual supported route.
5. Use a proved quantitative prime-product estimate, reusing an applicable
   theorem when available. A prime stream or an accepted prime certificate
   cannot replace the actual selector's mathematical bound.

Exit: actual auxiliary schedules and their complete arithmetic/count
bounds as functions of original field bit size, for both stopping policies.

## R9 — all remaining parameter substitutions

1. Substitute R8 into all selected-prime prefix and per-prime budgets.
2. Bound eta/kernel/quotient degrees, series precision, original raw
   coefficient heights, relation sizes and both coefficient-route schedules.
3. Bound retained reciprocal, Frobenius, coordinate and controller caches
   and every unreduced CRT/table integer by original field bit size.
4. Include the last selected prime, failed branches, rejected roots,
   characteristic exclusions, copies and deterministic fallback parameters.
5. Discharge every public intermediate-size/callback-price premise left
   in the original-input whole-controller theorem.

Exit: **parameter gate A6e.1 closed**. The resulting explicit finite
budget depends only on declared original inputs and public engineering
parameters, not observed successful execution statistics.

## R10 — supported asymptotics

1. Substitute the proved R9 bounds into complete manual arithmetic prices.
   State the integer-operation model and actually used multiplication and
   polynomial-reduction algorithms.
2. Derive explicit eventual constants/thresholds and formal asymptotic
   bounds for classical Schoof and the whole controller with its fallback.
3. Audit the faster SEA/paper claims against actual proved prime-type,
   root-availability, coefficient-height and point-search premises.
4. Prove every supported bound and label any heuristic/conditional faster
   claim by its exact premise. Do not promote average-case or heuristic
   availability into an unconditional worst-case statement.
5. Reconcile research-paper scope and errata with the final mathematical
   statements. Do not invent an optimal exponent if the actual manual
   implementation supports a larger proved one.

Exit: **asymptotic gate A6e.2 closed**, with both precise supported claims
and explicit limits. No silent replacement of the requested actual
algorithm by a friendlier ideal algorithm.

## R11 — combined publication and handoff

1. Register every wrapper, Elkies-parent and Atkin/controller/parameter
   module since the published 8,691-endpoint baseline. The earlier intended
   9,062-endpoint wrapper aggregate is still a pending intermediate count.
2. Generate the exact unique endpoint inventory and dependency closure;
   check no missing imports, stale generated audits, duplicate names,
   `sorry`, `admit` or new nonstandard axioms.
3. Run a fresh combined mathematical source build and exact-name axiom
   audit from pinned sources, not just existing olean artifacts. Preserve
   failed-cap evidence and source/prerequisite/toolchain hashes.
4. Validate mathematical configuration and completeness of all receipts,
   remove only verified temporary query resources, and commit the release
   evidence. Do not overwrite or compile unfinished delegated drafts.
5. Update status/research/gap documents to one consistent current state,
   with self-contained proof maps and the exact remaining delegated work.
   Run existing GitHub checks after authorized publication; new remote
   exports are not assumed authorized by older snapshot approvals.

Exit: fresh combined mathematical publication with a reproducible module,
endpoint, axiom and memory inventory. Full 1–66 completion still requires
the separately delegated implementation/probability acceptance checks;
mathematical publication alone is not the whole project goal.

## Execution discipline and bounded contingencies

- Reuse the thin proved computation/cost interfaces. Keep imported
  computations and budgets locally opaque when irrelevant unfolding
  increases elaboration memory. Give report fields explicit local types
  and use `change` before arithmetic automation so aliases agree in the
  goal and hypotheses. Use one integer-charge definition with explicit
  natural-to-integer casts for index arithmetic. Unfold guarded input
  propositions before simplifying their literal source conditions; target
  the intended side when rewriting nested conditionals. These practices
  reduce mechanical proof retries without changing the algorithm.
- Use Lean 4.35.0-rc3, one owned compiler at a time. Start at 2048 MiB.
  Keep exact source-hash memory-limit evidence before a justified 3072 MiB
  retry. Keep imported computation/budget definitions opaque where it
  prevents irrelevant elaboration; do not change the mathematical model
  to fit the cap. Memory is an operational preference, not a correctness
  gate. Preserve unrelated processes and the delegated source hashes.
- Read the current round's thin entry/proof map and direct dependencies.
  Use focused source/axiom batches while developing; run the expensive
  combined audit once at R11 unless a dependency regression requires it.
- Commit verified progress within long rounds and a final isolated commit
  at each exit. Record current endpoint evidence, exact remaining
  obligations, live build handle, and next action before a context handoff.
- An observation timeout is not a failed build. Re-poll the same live
  process; never launch duplicate builds merely because output is quiet.
- R8 contingency C1: if a needed quantitative prime-product theorem is
  absent, use one additional named round for that theorem and its finite
  excluded-prime corollaries. State the precise missing inequality before
  starting; do not replace it with an assumed prime stream.
- R9/R10 contingency C2: if a concrete raw-height or source-cost bound
  cannot support the claimed asymptotic, use one additional named round
  for that mathematical bound or an identified pure-arithmetic correction.
  Do not reopen unrelated geometry or invent unsupported paper claims.
- Any further expansion requires a concrete new obligation with evidence,
  affected round, remedy and revised estimate. A difficult proof alone
  does not justify changing the objective or relabeling it complete.

After each round report: what closed; tests/axioms/hashes/caps; commit;
next round; R1–R11 checklist status; changed estimates or newly evidenced
obligations. Continue in order without asking for routine permission.
