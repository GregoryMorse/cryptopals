# Remaining mathematics: execution rounds

Updated 2026-11-13 after the complete R7.2 packet. This is the
authoritative execution plan for the **pure mathematics** workstream.
[PURE_MATH_NEXT.md](PURE_MATH_NEXT.md) is its short dispatch page;
[MATHEMATICAL_GAPS.md](MATHEMATICAL_GAPS.md) retains the original gap IDs.
The complete 1–66 goal remains active and has separate delegated obligations.

## Current position and fixed order

**Five rounds remain: R7 → R8 → R9 → R10 → R11, with five ordered packets
per round. R7.1 and R7.2 are source-closed; 23 packet exits remain open.**
The resolve, collection and refinement packages are checked; R7.3 is the
next packet. Complete R7 has not closed.
Finish each whole round without waiting for another user instruction.
A helper file, compiler run or intermediate commit is not a new round.

| Order | Round and final deliverable | Source gate | Current uncertainty |
| --- | --- | --- | --- |
| 1 | R7: actual first-return/refinement controller, deterministic cardinality and total arithmetic cost | A6d.2e.5 | Final singleton/certification completion and whole-prefix price |
| 2 | R8: actual auxiliary-prime tests, selection and stopping bounds | Prime portion of A6e.1 | Quantitative prime-product estimate and small-field/native integer boundaries |
| 3 | R9: every original-input size substitution and one explicit finite budget | Complete A6e.1 | Raw coefficient heights and retained-state accounting |
| 4 | R10: supported complexity theorems and every scoped paper/erratum reconciled | A6e.2 and paper coverage | Which faster bounds the actual arithmetic supports; any precisely evidenced paper omission |
| 5 | R11: fresh combined mathematical source/name/axiom/hash audit and consistent handoff | Mathematical publication | Build duration and registration consistency |

There is no evidence-based calendar ETA yet. The old R7–R11 allocation
was 14–27 focused hours plus builds; earlier composition work exceeded
short allocations, so that historical sum is **not a current estimate**.
R7.5 must reforecast the remaining packets from measured work and actual
statements. Record proof development, failed checks and final build waits
separately. Theorem counts and unequal packet counts are not percentages.

## Evidence already available: reuse it

| Closed round | Checked source package | Exact-name endpoints / modules |
| --- | --- | --- |
| R0 | [Equal-factor-degree execution](SEA_ATKIN_EQUAL_DEGREE_WORK.md) | 91 / 20 |
| R1 | [Complete signed Atkin candidates](SEA_ATKIN_CANDIDATES_WORK.md) | 74 / 13 |
| R2 | [Complete Atkin parent](SEA_ATKIN_PARENT_WORK.md) | 155 / 38 |
| R3 | [Original entry, certification and collector](SEA_OBSERVATION_COLLECTION_WORK.md) | 231 / 28 |
| R4 | [Singleton CRT, partition and complete signed lists](SEA_CRT_PREPARATION_WORK.md) | 95 / 10 |
| R5 | [Actual point scan, group prechecks and tables](SEA_POINT_TABLE_WORK.md) | 95 / 16 |
| R6 | [Complete signed matching and bounded scans](SEA_MATCHING_WORK.md) | 81 / 15 |

The [partial R7 resolve map](SEA_RESOLVE_WORK.md) and
[receipt](benchmarks/sea-resolve-source-checkpoint.json) cover 70 endpoints
in thirteen modules, zero-diagnostic source checks, a fresh standard-axiom
query, 1,441 prerequisite pins and 384 C# / 768 Python controller checks.
All current component sources/query pass at 2048 MiB. Source checkpoint:
`64a69f98`. Per-call price, accepted actual trace and enabled exact-singleton
completion are checked. The [new 63-endpoint collection package](SEA_COLLECTION_SCHEDULE_WORK.md)
closes R7.1: actual interleaving/first returns, generated domains, exact
collector prefixes, manual-root/Hasse entry and reached-transition prices.
The [80-endpoint refinement package](SEA_REFINEMENT_WORK.md) now closes
R7.2: actual pending indices/order, cached/fresh residues, slot isolation,
generated traversal, exact counters and reached-transition prices. The
accumulated R7 inventory is 213 endpoints in 39 modules. Final completion
and total controller price remain open.

Reuse closed M01–M16 and A1–A5 mathematics: CRT/sign completion, finite
selection, linear algebra, lattice reduction, roots/coordinates and scalar
arithmetic. Reopen a closed result only for a concrete counterexample,
changed source or missing premise encountered in composition. Retain
efficient reference implementations beside the manual proof route.

## Scope of the entire remaining mathematics

| Obligation family | Required treatment |
| --- | --- |
| Classical Schoof and SEA geometry, eta/Elkies/Atkin arithmetic | Reuse exact-source receipts; compose their domains and complete prices in R7–R9. |
| Actual controller, complete signs, refinement and cardinality | R7, including both policies and every failed/discarded fast attempt. |
| Auxiliary search, degree, precision, heights, caches and raw moduli | R8–R9, derived from original field/coefficient inputs. |
| Complexity of both implemented order algorithms | R10, with actual arithmetic schedules and explicit premises for faster claims. |
| Wang/Naito, curve-order, lattice/linear-algebra and every other scoped paper | R10.4 checks every required mathematical subset and erratum against exact endpoints. Required missing mathematics must be repaired before paper coverage closes. |
| Accumulated unpublished mathematical sources | R11 registration and a fresh combined source audit, not just this week's modules. |
| RC4 distribution, oracle/protocol laws, recovery/host-runtime composition and whole-challenge probability budgets | Preserve the explicit delegation boundary in MATHEMATICAL_GAPS. The accepted conditional RC4 statement stays conditional. These are outside this workstream. |

The deterministic curve-order target is termination with the actual
cardinality on the valid mathematical domain: the wrong-or-no-result
event is empty there. Fast-path exhaustion must lead to priced exact
completion. Prime-field validity is a mathematical input until the
delegated primality/recovery work establishes it. This does not silently
discharge the mixed parent challenges' total 2^-128 requirement.

## R7 — actual refinement, fallback and whole controller

Read the R7 resolve map first. Reuse `SEAResolveProgramWork`,
`SEAResolveCompleteWork`, `SEAResolveMeaning`, R3's collector interfaces,
`SEAControllerRefinement59`, `SEAFastCount59` and the R4–R6 reports.
Follow `count_points_sea` in [sea.py](../Python/Set8/sea.py) and the
matching C# `SeaPointCount` branches. Do not restart CRT or group geometry.

### R7.1 — interleaved collection and first return

**Source-closed:** [63 new endpoints, eleven modules and packet receipt](SEA_COLLECTION_SCHEDULE_WORK.md).
Reuse this completed contract; continue R7.2. The tasks below record the
proved packet scope, not new work to repeat.

1. Finish root resolve counter/host agreement and the exact cheap
   verified-mode deferral, reusing the checked per-call contracts.
2. Execute collector `advance` → resolve → optional `finish` at each
   reached prefix. Carry the actual observation/cache/ordinary state,
   matching counter, retained work and first return.
3. Derive canonical curve transport, observation readiness/canonicality,
   trace retention and point annihilation from R3/R5 entry invariants.
4. Settle unchecked fast-call error branches: prove their guards
   unreachable on the generated valid domain, or repair a concrete
   arithmetic defect in both hosts and its Lean model. Sound accepted
   returns alone do not establish completion.

**Acceptance:** the executed prefix schedule refines both hosts, preserves
the actual trace and prices every reached branch. The point scan runs once
at entry; repeated/skipped resolves reuse its result. No successful
transcript or supplied error-free callback is a premise.

### R7.2 — actual ambiguity-refinement loop

**Source-closed:** [80 new endpoints, fifteen modules and packet receipt](SEA_REFINEMENT_WORK.md).
Reuse this completed contract; continue R7.3. The tasks below record the
proved packet scope, not new work to repeat.

1. Construct pending indices from exactly the ambiguous observations.
   Preserve source order in verified mode and stable descending candidate
   count in unchecked mode; price index construction, sorting and copies.
2. Read a verified residue only from a cache entry established by the
   collector; otherwise execute and price the fresh manual Schoof core.
3. Replace the selected observation in place by its exact singleton,
   preserving all moduli, indices, trace membership and canonical arrays.
4. Execute every subsequent resolve and early return. Prove termination
   by the finite pending list/decreasing ambiguous-state measure.

**Acceptance:** actual states and pending order are generated, not supplied;
fresh/cached calls, counters, discarded matching attempts and all fees are
bounded. Both hosts follow the same value/first-return semantics.

### R7.3 — exact final completion and finish

1. Prove the exhausted refinement state is entirely singleton and retains
   the actual trace, with the original selected product unchanged.
2. Apply sufficient CRT width and Hasse centering. Enable the final
   verified call with `certifiedComplete=true` exactly where the source does.
3. Prove the final interval and literal restriction checks pass; execute
   and price the finish loop and `p+1-trace` arithmetic.
4. Link the returned integer to the actual finite curve cardinality.

**Acceptance:** completion includes zero matching budget, no usable point,
all aborted scans and all ordinary deferrals. The final source error is
unreachable on the valid domain with a sufficient selected prefix.

### R7.4 — one complete controller theorem and budget

1. Compose once-only R3/R5 entry, every collector prefix, repeated resolve,
   pending preparation, exact refinement and final finish.
2. Bound reached states using the original selected auxiliaries and public
   limits, rather than summing favorable observed execution statistics.
3. Include all rejected, deferred, discarded and error-check work; derive
   concrete subcall prices from their implementations and retained potentials.
4. Export termination, actual cardinality, host value agreement and a
   complete finite arithmetic budget. Keep precisely the selected-prefix
   premises for R8 and size substitutions for R9 visible.

**Acceptance:** the theorem covers every valid route of the actual
controller; no point availability, prime-type frequency, cheap group
callback, exact-residue oracle or successful-match premise remains.

### R7.5 — complete exit and mandatory reforecast

Run the common evidence gate below, retaining boundary evidence for both
policies and early/final returns. Save `SEA_CONTROLLER_WORK.md` and
`benchmarks/sea-controller-source-checkpoint.json`, close A6d.2e.5 and
commit. Reforecast R8–R11 packet by packet from the actual remaining
statements, measured proof work, failures and build waits. Continue R8.

## R8 — actual auxiliary primes and stopping policies

Start with [schoof_primes.py](../Python/Set8/schoof_primes.py),
[SchoofPrimes.cs](../CSharp/Set8/SchoofPrimes.cs), the classical controller
and `SchoofAuxiliaryPrefix` / `SEAElkiesPrimeBound`. Distinguish the
manual odd-prefix proof route from the retained probable-prime reference
route. Cover Hasse and elementary stopping bounds, the leading-two
classical policy and the odd-prefix policy where implemented.

### R8.1 — manual primality tests

Model every divisor visit, first rejection and below-two input. Prove
accepted iff prime. Connect Python's `d*d <= value` and C#'s
`d <= value/d` guards on their valid domains; price their distinct
multiplication/division/comparison schedules and failed tests.

**Acceptance:** exact emitted primality and complete raw-input cost,
without randomness or an external primality library in the proof route.

### R8.2 — bounded next-prime traversal

Execute every tested integer in `(previous, 2*previous]`. Reuse Bertrand,
including `previous=1`, for existence and the first/least accepted return.
Bound all rejected candidates and divisor loops. Derive C# checked
doubling/increment representability on the supported original-input domain;
do not silently replace bounded counters by unbounded integers.

**Acceptance:** a finite complete search price and host value agreement;
the source's terminal search error is unreachable on the stated domain.

### R8.3 — generated stopping prefixes

Execute each source product rule, odd-prefix fuel and characteristic skip.
Prove distinctness, exclusion rules, sufficient CRT width and termination.
Bound prefix length, largest tested/emitted prime and the final product
overshoot in original field size. Include a source next-prime call made
after the last residue even if the following guard ends the loop.

**Acceptance:** both stopping targets/prefix policies have explicit
generated bounds; no ideal prime stream or prime-density assumption.

### R8.4 — domains and complete selector cost

Substitute the generated prefixes into R3/R4/R7 and the classical route.
Derive readiness, coprimality and each fast kernel's strict `ell<p` domain
at its actual guard. Handle small fields and late rejection through the
actual route. Sum every tested/skipped candidate, append and product fee.
If the quantitative prime-product inequality is absent, invoke C1 below
with its exact statement before adding a contingency round.

**Acceptance:** selected-prefix correctness/size premises are discharged
from original inputs; no valid small-field case is removed for convenience.

### R8.5 — complete selector exit

Run the common evidence gate; compare finite boundary cases for both hosts
and policies. Save `CURVE_AUXILIARY_PARAMETERS_WORK.md` and
`benchmarks/curve-auxiliary-parameters-source-checkpoint.json`, including
all numeric-domain restrictions and explicit inequalities. Commit; continue R9.

## R9 — all original-input parameter substitutions

Use `n=p.size` and `h=max a.natAbs.size b.natAbs.size`. The original
signed coefficients matter: raw discriminant arithmetic precedes modular
reduction. A field-bit-only specialization needs a separately established
canonical-input premise. Reuse all passed per-component budgets.

### R9.1 — auxiliary substitutions

Replace selected-list length, auxiliary widths, tested candidates, skips
and final overshoot in both order algorithms using R8. Prove the budget
monotonicity needed for these substitutions. Remove externally supplied
successful prime-type counts and observed selected sizes.

### R9.2 — degrees, precision and raw heights

Derive eta/kernel/quotient degrees and actual series precision under both
coefficient-generation routes and Newton schedules. Bound every integer
coefficient before reduction, raw discriminant and rejected root/kernel
attempt. A small modular output is not a raw intermediate-height bound.
Record a precise missing recurrence/inequality before invoking C2.

### R9.3 — retained state, tables and unreduced integers

Bound reciprocal/Frobenius/coordinate caches and their actual extensions,
generated relation sizes, CRT products, signed lifts, scalar operands,
combination lists and table copies. Use retained potentials globally:
neither omit extensions nor charge every reused cache as a fresh build.
Cover abandoned fast attempts and exact fallback as well as accepted work.

### R9.4 — public finite budgets for both algorithms

Compose all substitutions into explicit finite functions of original
`p,a,b` and declared public settings/limits. Price signed integer and
polynomial operations according to the proved schedules. Eliminate
successful-output sizes, observed lengths and free callback prices.
State the mathematical arithmetic model and environmental exclusions.

### R9.5 — complete parameter exit

Audit every premise and substitution chain, including general signed-input
and supported canonical-input specializations. Run the common evidence
gate. Save `CURVE_COUNTER_PARAMETERS_WORK.md` and
`benchmarks/curve-counter-parameters-source-checkpoint.json`; close A6e.1,
commit and continue R10. Acceptance for R9.1–4 is that their substituted
operands appear in this complete original-input theorem, not just isolated
size lemmas.

## R10 — complexity and every research-paper obligation

### R10.1 — fixed implemented cost model

Declare the signed-integer, polynomial and retained-work functions used
by R9. Supply explicit thresholds/constants or formal eventual witnesses
for each asymptotic conversion. Match the actual multiplication/reduction
schedules; do not advertise FFT exponents for slower implemented arithmetic.

### R10.2 — classical Schoof complexity

Derive a Lean bound for the complete classical selector, every torsion
calculation, all sign/component tests, retry/guard work and final CRT.
Reuse its closed cardinality theorem. State the size variable and model;
correctness and a finite cost formula alone are not an asymptotic proof.

### R10.3 — controller and faster SEA claims

Derive supported deterministic controller/fallback complexity from R7–R9.
Separately name every faster SEA claim and its auxiliary-type/density,
root/nonresidue, coefficient-height or point-search premise. Discharge what
is proved; retain genuinely conditional literature claims explicitly.
An accepted fast return or an empirical speed observation does not prove
worst-case fast-path availability.

### R10.4 — complete paper and errata reconciliation

Inspect **every scoped entry** in [RESEARCH_PAPERS.md](RESEARCH_PAPERS.md),
including Wang/Naito, Schoof/SEA and the lattice/linear-algebra material.
For each required algorithm, probability or complexity subset record:

1. Paper version, section/result and exact subset required by the challenges.
2. Manual Python/C# routes and exact Lean endpoints/receipts implementing it.
3. Proven domain and assumptions, empirical support and delegated obligations.
4. Every known paper/challenge erratum, correction, evidence and effect on
   the implemented theorem or algorithm; distinguish suspected from confirmed.

Required missing **pure mathematics** becomes a named subtask with its
statement, dependency, affected gate and remedy; repair it before calling
that required subset covered. Do not reopen accepted RC4 distribution
work or manufacture new literature claims to hide a conditional premise.

### R10.5 — complete complexity/paper exit

Run the common evidence gate and audit eventual witnesses, theorem
signatures, assumptions and paper mappings. Save
`CURVE_COUNTER_ASYMPTOTICS_WORK.md` and
`benchmarks/curve-counter-asymptotics-source-checkpoint.json`; update the
paper/errata and cost ledgers, close A6e.2 and commit. Required paper
mathematics must be evidenced; a list of unresolved requirements is not
paper closure. Continue R11.

## R11 — fresh combined publication and handoff

### R11.1 — register accumulated mathematical sources

Inventory all unpublished mathematical roots/endpoints since the 8,691
published baseline, including packages older than R7. Register intended
modules and dependencies in the mathematical verifier. Exclude unfinished
delegated drafts; preserve the six reserved hashes and exact scope boundary.

### R11.2 — unique inventory and complete proof boundary

Check endpoint/name uniqueness, source and import closure, receipt pins,
toolchain/configuration, conditional theorem premises and absence of
proof placeholders/custom axioms. Compile definition-only dependencies
without adding dummy endpoint theorems. Reconcile claimed source coverage
with the actual inventory before starting the expensive combined build.

### R11.3 — fresh complete mathematical source audit

Build the registered mathematical closure from the pinned source state
and run the exact-name standard-axiom audit. Retain source/compiler/name/
dependency hashes, diagnostics, caps, timing and any justified memory
retry evidence. Cached component receipts guide the build; they do not
substitute for this fresh combined publication check.

### R11.4 — release checks and reproducible evidence

Run mathematical configuration/completeness checks and the isolated native
arithmetic checks appropriate to changed sources. Reuse unchanged native
receipts only by matching their entire compiled/imported source closure.
Verify the six delegated hashes again. Save final evidence and an isolated
commit. Do not compile protected drafts through a global challenge runner.

### R11.5 — consistent final mathematical handoff

Update `PURE_MATH_NEXT`, this plan, `MATHEMATICAL_GAPS`,
`SCHOOF_COUNTER_COST_GAPS`, `REMAINING_GAPS`, `RESEARCH_PAPERS` and current
reliability/status ledgers to the same checked state. Report the new
combined count only after R11.3 passes. List remaining delegated parent
rows, their missing premises and exact reusable mathematical contracts.
Mathematical publication alone does not mark the complete 1–66 goal done.

## Common evidence gate and economical execution

- Use Lean **4.35.0-rc3**, one owned compiler at a time, initially 2048 MiB.
  Memory is a soft preference. Retain exact-hash failure evidence and the
  reason before a larger-cap retry; report the cap actually used.
- Never edit a compiling source. A quiet process remains live: poll the
  same confirmed handle rather than launching duplicate builds. Independent
  documentation/next-packet inspection may proceed while it compiles.
- Use thin checked interfaces and targeted changed-source builds. Avoid
  reopening geometry or unfolding unrelated expensive computations.
  Routine formalization can use medium reasoning; new inequalities and
  difficult invariant/cost composition need appropriate stronger reasoning.
- Keep Python/C# values and actual arithmetic schedules connected at every
  composition. Isolated arithmetic tests corroborate general Lean proofs;
  finite fixtures are not the theorem. No global protocol/recovery run.
- Each packet records its public contract, exact source/prerequisite pins,
  zero-diagnostic checks, exact-name standard-axiom results, native evidence
  if changed, toolchain/configuration, caps and isolated commit. Keep draft,
  checked component, full round and combined publication states distinct.
- After substantial verified work, commit it and save a short handoff:
  current packet, missing theorem/premise, next proof step, checked receipt,
  protected hashes and any live compiler handle. Continue the same round.
- A round closes only after **all five packet exits** and the common gate
  pass. Report what closed, commit, evidence, next round and revised work
  estimates; continue in order without routine permission requests.

## Bounded contingencies and scope changes

**C1, after R8.3 if needed:** one additional round for the exact missing
quantitative prime-product inequality and finite excluded-prime corollaries.
State that inequality, existing library/theorem search result and intended
proof before activating it. Bertrand's finite search bound alone must not
be presented as the stronger field-size estimate required for an exponent.

**C2, during R9/R10 if needed:** one additional round for a specifically
missing raw-height/source-cost inequality or identified pure-arithmetic
correction needed by the claimed complexity. State its recurrence/domain,
affected source and final consequence; do not reopen unrelated geometry.

The base schedule is **five rounds**; the two named contingencies would
make it **six or seven** only if their recorded triggers occur. Any other
new obligation requires concrete evidence, a named statement, placement in
the affected round and an explicit count/forecast revision. A hard proof
does not justify weakening the target or calling an open exit complete.
