# SEA observation collection: R3 work in progress

R2 is source-closed. **R3 is not closed.** Follow the five R3 packets in
[the complete mathematics plan](PURE_MATH_ROUNDS.md#r3--controller-entry-and-observations).
The complete plan contains nine remaining rounds and 45 ordered packets.

## Fast schedule and validated controller route

The current C# controller and certificate verifier use the existing manual
`Schoof.TraceModPrime` core after their own field/curve entry validation and
actual auxiliary selection, matching Python's direct `_trace_mod_prime`
route. The standalone `Schoof.TraceResidue` wrapper keeps its full field,
curve and auxiliary validation. Count and certificate verification each
perform their own initial field validation once. Source selector correctness
supplies prime/distinct auxiliaries; its size and search price remain R8.

This removes redundant randomized field tests from the controller's exact
residue loop. It does not infer primality from a probable-prime result:
the mathematical prime-field domain remains explicit. The initial field
predicate's actual fee and its separately assigned rejection/error law
still have to be composed. The earlier R3.3 receipt records the prior
native call sites; its mathematical core proofs remain unchanged.

[The isolated route check](../scripts/check_sea_validated_residues.py)
passes **186 core/standalone residue comparisons** on every smooth curve
over fields 5 and 7, plus **36 controller cases per language** covering
both coefficient routes and checked/unchecked modes. Cases include special
j, small characteristics, signed coefficient representatives and larger
ordinary curves. Standalone validation rejects five invalid argument
fixtures; controller entry and certificate tamper rejection are checked.
The [route receipt](benchmarks/sea-validated-residue-routes.json) pins the
sixteen C# mathematics sources and test script. No challenge 57 source or
global C# runner is compiled by this isolated build.

The new fast-program package composes the actual closed Elkies and Atkin
parents: first Elkies, then ordinary and host-specific boundary checks,
then Atkin only on the reached deferral branch. Verified mode converts
represented argument/arithmetic exceptions into exact fallback; unchecked
mode propagates them. Its original-input work bound covers every rejected
prefix and coefficient/Newton route, with no accepted-output premise.
Accepted-parent provenance is extracted from the outer return. The
original-curve ellipticity needed for the Atkin/cardinality trace equality
is derived from the executed successful prelude. Complete signed Atkin
candidate meaning is carried to the integer observation, including both
trace signs and all candidates. **R3.2 is source-closed:** all 19 exact-name
endpoints pass source and standard-axiom inspection. See the
[fast-observation checkpoint receipt](benchmarks/sea-observation-fast-source-checkpoint.json).

| Module | Endpoints | Complete contract |
| --- | --- | --- |
| [SEAObservationFastProgram](../lean/SEAObservationFastProgram.lean) | 8 | Actual call order, first success/deferral stops, exception policy and extraction of accepted parent calls. Verified mode never propagates a represented fast error. |
| [SEAObservationFastWork](../lean/SEAObservationFastWork.lean) | 5 | Original-input all-outcome price, preserved Elkies prefix and full paid Atkin prefix. Catch policy never erases executed arithmetic work. |
| [SEAObservationFastMeaning](../lean/SEAObservationFastMeaning.lean) | 6 | Original actual-trace singleton, complete integer Atkin candidate iff, derived original-curve ellipticity, both signs and canonical/distinct/nonempty output observations. |

All three sources and their 19-name query pass at 3072 MiB after
matching-source 2048 MiB memory exceptions. The receipt distinguishes
superseded draft failures and pins 2,257 unchanged local prerequisites
against prior arithmetic and historical geometry receipts. Those are
reused evidence, not a new combined rebuild. WIP commit `597f9c7b` already
preserved the tested implementation and proof sources; the final receipt
and plan close only this packet. No owned compiler remains live.

## Complete certifier and original-curve composition

The complete manual certification pass is now source-checked, including
the successful branch's full second normalization/stable deduplication pass
and the corrected singleton on a miss. The package has **59 component
endpoints across six modules**, comprising the earlier 11 membership
endpoints and **48 new endpoints**. All 59 component endpoints and 14
separately counted support endpoints pass the exact-name standard-axiom
audit. See the [complete certification checkpoint receipt](benchmarks/sea-observation-certification-source-checkpoint.json).
**R3.3 is source-closed; R3 as a whole remains open.**

| Module | Endpoints | Mathematical contract | Source cap |
| --- | --- | --- | --- |
| [SEAObservationMembershipWork](../lean/SEAObservationMembershipWork.lean) | 11 | Both host membership schedules, exact visited prefix and first hit, and all-outcome price. | 2048 MiB; unchanged earlier source check reused |
| [SEAObservationDedupWork](../lean/SEAObservationDedupWork.lean) | 12 | Executed manual distinct-key scan, exact first-occurrence `eraseDups` order, complete membership, no duplicates, length and quadratic worst-case price. | 2048 MiB |
| [SEAObservationCanonicalWork](../lean/SEAObservationCanonicalWork.lean) | 12 | Every candidate is normalized again; exact ordered canonical distinct output and full normalization/deduplication price. | 2048 MiB |
| [SEAObservationCertificationWork](../lean/SEAObservationCertificationWork.lean) | 10 | Both mathematical source branches refine the existing certifier exactly; independent exact residues imply actual-trace membership; canonical/distinct outputs, length and complete price. | 2048 MiB |
| [SEAObservationCurveEntry](../lean/SEAObservationCurveEntry.lean) | 6 | Original field-size/discriminant guard, all-outcome guard work, input heights and fresh Schoof curve/auxiliary domains; ellipticity follows on the prime-field domain. | 3072 MiB after matching-source 2048 MiB memory exception |
| [SEAObservationExactCertificationWork](../lean/SEAObservationExactCertificationWork.lean) | 8 | Execute fresh manual Schoof on that original curve, then certify arbitrary proposed candidates. Derive actual canonical trace membership and host mathematical-output agreement, carrying work plus retained retry-tree potential. | 3072 MiB after matching-source 2048 MiB memory exception |

The manual distinct-key scan gives the same ordered mathematical result
as Python's `dict.fromkeys` and C#'s `Distinct`. Its price is a conservative
comparison-based route without a favorable hash/collision assumption.
Host container/runtime implementations are outside this arithmetic proof.

The new `computed_result` and `actual_retained` theorems generate the exact
residue by manual Schoof; no supplied residue, successful transcript or
soundness premise about the proposed fast candidates is used. Failed
fresh retry work and retained tree potential are covered by the reused
complete fresh-core theorem. This is a post-entry fresh-core composition:
the caller pays the once-only entry, and the actual repeated native
validation/fast-attempt/controller schedule still requires composition.

Two older support modules lacked reusable source pins in the applicable
receipts. They were freshly source-checked at 2048 MiB:
`SEAControllerCertifiedObservations` (10 endpoints) and
`SEAElkiesProductFactorCertificate` (4). Their 14 endpoints are included
in the 73-name audit and are counted separately from the 48 new endpoints.
All other prerequisites are pinned against the existing arithmetic and
historical clean-build receipts; those are reused evidence, not a fresh
combined rebuild. Combined registration remains R11.

The final 73-name query passed at 3072 MiB after a matching-source
2048 MiB memory exception. The receipt retains all cap evidence and
distinguishes superseded draft hashes from the final sources. All six
delegated hashes are unchanged; the published combined baseline remains
8,691. No owned compiler remains live at this checkpoint.

## Source-checked membership component

[SEAObservationMembershipWork.lean](../lean/SEAObservationMembershipWork.lean)
models the short-circuit membership test in Python's
`sea._certify_observation` and C#'s `SeaPointCount.CertifyObservation`.
The mathematical host flag is `false` for Python and `true` for C#.

Python normalizes the independently computed residue once before scanning
the candidates; C# normalizes that residue again for each visited
candidate. Each candidate is normalized when visited. Both stop at the
first match. The report records the visited prefix and arithmetic work;
the trace is generated by the computation, not supplied as a premise.

All **11 exact-name endpoints** pass source checking and standard-axiom
inspection with Lean 4.35.0-rc3 at **2048 MiB**, with zero source diagnostics.
The [membership checkpoint receipt](benchmarks/sea-observation-membership-source-checkpoint.json)
retains source/compiler results and axiom sets. Its 1,090 local
import/build prerequisites match the existing R2 receipt; those are reused
dependency evidence, not a fresh combined rebuild. The published combined
baseline remains 8,691 endpoints. All six delegated source hashes match.

The public input domain is an arbitrary signed residue/candidate list and
a positive natural modulus. No prime, elliptic-curve, candidate-soundness,
successful-match or hash-distribution premise is needed for this component.
Bit bounds are explicit intermediate inputs for composition with the
original-curve parent results. R9 substitutes original-input bounds.

| Endpoint in `Cryptopals.SEAObservationMembershipWork` | Proved contract |
| --- | --- |
| `scan_found` | Internal scan succeeds exactly on normalized membership. |
| `compute_found` | Either host succeeds exactly when the residue modulo ell occurs among the candidate residues. |
| `scan_visited_prefix` | The executed scan visits an actual prefix of the original candidate list. |
| `scan_visit_bound` | At most the original candidate count is visited. |
| `scan_miss_visits_all` | An unsuccessful scan visits every original candidate. |
| `scan_last_hit` | A successful visited prefix ends in a matching candidate and every earlier visited candidate fails. |
| `compute_visited_prefix` | The complete host computation preserves the executed-prefix property. |
| `row_complete_cost` | One reached normalization/comparison row is bounded in modulus and supplied operand bit size. |
| `scan_complete_cost` | The complete scan price includes every reached row, short-circuit return or exhausted tail. |
| `complete_cost` | The whole membership computation is bounded, including Python's once-only normalization. |
| `host_found_agreement` | Both actual normalization schedules return the same Boolean decision. |

The charge model is the existing signed schoolbook arithmetic model;
comparisons, normalization and terminal/list-control work are included.
This component prices membership only. The new canonical/certification
modules above now compose its complete second pass.

## Exact remaining R3 obligations

The incremental collector work is in progress in seven new modules:
`SEAObservationStepContext`, `SEAObservationStepProgram`,
`SEAObservationStepMeaning`, `SEAObservationStepWork`,
`SEAObservationCacheWork`, `SEAObservationOrdinaryWork` and
`SEAObservationCollectionProgram`. Their 49 endpoint statements cover
the generated one-prime step, exact-call reuse/cache result, uniform step
price, manual map update/lookup, first-witness policy and literal prefix
control. Context and step-program source checks pass; the remaining
sources are being checked. This is WIP, not a closed R3.4 packet or an
axiom-audited checkpoint. Full state/lookup invariants and the complete
collection price still require composition.

The collector exposes one transition for R7's interleaved resolver.
Progress callbacks are outside this mathematical core; an enabled host
callback needs its own state-preservation and actual-work contract. No
arbitrary callback is assumed cheap or allowed to invalidate the model's
state silently.

1. **Rest of R3.1:** complete the once-only original entry and initial
   primality-predicate fee accounting. The original curve guard and fresh
   Schoof domain are proved above; redundant C# validation has now been
   removed from the controller's exact-call loop. Keep the prime-field
   mathematical domain explicit until the separately assigned
   caller/primality work supplies it.
2. **R3.4:** each reached collector prefix, exact cross-check cache,
   ordinary flag, returned observations and accumulated/retained work.
   Verified mode calls Schoof exactly once per observation: reuse fallback
   output, or compute an independent fresh cross-check of fast output.
3. **R3.5:** full collector theorem, exact-name source/axiom/dependency
   receipt and round commit. Selected-prefix size/domain remain explicitly
   assigned to R8; interleaved resolution/first return remains R7.

Saving this component does not close A6d.2e.5, complete SEA, the combined
publication gate or any delegated whole-challenge probability obligation.
