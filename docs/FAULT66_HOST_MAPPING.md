# Challenge 66 full-width host correspondence

The [scoped result](benchmarks/challenge66-scoped-result.json) now cites the [numeric statement](../lean/Fault66ScalarDomain.lean). The [joint replay](benchmarks/fault66-scoped-replay-proofs.json) checked all seven groups with one Lake configuration and matched four previously checked host inputs by hash. These inputs are evidence of the mapping. The theorem still assumes the two return contracts and the stated finite source model.

The [completed-candidate receipt](benchmarks/fault66-raw-completed-candidates-proofs.json)
proves that a reached sampler-abort table is recorded for source accounting
but is not a completed candidate. The accepted-output prefix supplies the
completed points, paired in order with each accepted raw output and its
scalar label, has the same modeled terminal result, and inherits the
whole `2^-128` bound. The default Python/C# algorithmic mapping is audited
below; literal language semantics remain outside Lean.
The modeled candidate counter is now proved equal to the accepted-output
count even when a later sampler abort records a final rejected table.
The audited `host_wrong_or_missing_of_completed_agreement` theorem gives the
final transfer with no separate indexed-coordinate law premise; its
pointwise host-result agreement is the source-level contract reviewed below.

The [whole native-loop join](benchmarks/fault66-raw-native-whole-join-proofs.json)
now supplies a pathwise indexed witness for every controller-terminated
sequential raw run. Its native loop has exactly the raw report's visited
tables and the same scalar, candidate count and query count as the completed
point stream. This closes the missing *modeled* clean-run composition;
mapping literal Python/C# interpreter semantics and primitive source laws
remains outside the scoped theorem and belongs to the final F27 audit.

The [abort-side join](benchmarks/fault66-raw-native-abort-proofs.json) supplies
the corresponding pathwise witness for every sampler-terminated raw run. Its
reached rejected table occupies a reserved indexed slot, belongs to the
budgeted sampler-exhaustion event, and makes the source-shaped native host
return no scalar. The clean and sampler-abort terminal paths are now both
covered by checked modeled joins.

The [concrete full-width theorem](benchmarks/fault66-concrete-full-width-result-proofs.json)
constructs the stage templates from the admitted secret bits and proves the
whole sequential modeled wrong-or-missing bound `≤ 2^-128`. Its companion host
transfer displays exactly two remaining path-agreement premises. The fixed
SHA-256 ideal-function and physical OS raw-word laws are explicit source
assumptions, not consequences of the deterministic fixtures.

The [canonical input theorem](benchmarks/fault66-canonical-full-width-result-proofs.json)
also proves that the 123 recovered positions and final public-point bit encode
the scalar represented by all 124 post-leading bits. Thus no independent
terminal-encoding equation is required of an admitted secret.

**Numeric domain.** The [scalar-domain proof](../lean/Fault66ScalarDomain.lean)
starts with any natural number in `[2^124, challenge60Order)`. It derives the
124-bit suffix, reconstructs the scalar and specializes the base and public
point. Lean proves the finite uniform source has mass one. The host version
assumes the two return contracts below. The [six-name receipt](benchmarks/fault66-scalar-domain-proofs.json)
records the replay command and source hashes.

**Live status:** Challenge 66 has an accepted **scoped, conditional** result. The finite ideal-source modeled host
has a Lean-checked whole wrong-or-missing bound of at most `2^-128`. The
[actual-frame transfer receipt](benchmarks/fault66-actual-source-host-transfer-proofs.json)
proves that the source-shaped 123-stage Lean loop returns the same result and
counts the same visited candidates. It requires a clean-source agreement when
applied to a separate host result.

The [point-result and summary join](benchmarks/fault66-point-result-summary-join-proofs.json)
now reconstructs the indexed modeled scalar and both counters from the
visited points. It identifies the indexed controller's complete transcript
with the native visited tables and, when sampler exhaustion is absent, with
the stopped causal summary. The full raw-tape source law transports every
event of that replayed result for each fixed ideal world. The default Python
and C# algorithmic mapping is audited below; F27 repeats it on frozen bytes.

The [joint raw-source result bound](benchmarks/fault66-joint-raw-result-bound-proofs.json)
now checks the whole sequential raw-word modeled host event at `≤ 2^-128`,
including bounded sampler exhaustion, for a uniform raw tape and finite ideal
outcome world under the theorem's displayed coordinate and curve premises.
It is a theorem about the model, not a proof of the physical OS random source,
fixed SHA-256 fault predicate, or literal Python/C# program semantics.

The [uniform-coordinate refinement](benchmarks/fault66-uniform-coordinate-bound-proofs.json)
derives the indexed table coordinate law from that finite uniform product
source. The final modeled raw-word bound therefore no longer takes the
coordinate law as a separate premise.

The [raw-host transfer contract](benchmarks/fault66-raw-host-transfer-proofs.json)
states the remaining algorithmic obligation exactly. A host returns no scalar
when its reached bounded sampler exhausts; on every other terminal path it
returns the causal point-stream scalar. Under those two conditions, its
wrong-or-missing probability inherits the checked `2^-128` bound. The theorem
proves that implication, not that either language implementation satisfies
its two premises.

## Source review

| Host action | Python | C# | Lean evidence | Boundary |
| --- | --- | --- | --- | --- |
| Draw a 125-bit raw word and reject values outside `[0, BASE_ORDER-2]`, at most 256 times per candidate | `Solution8_66.py`, `sample_nonzero_scalar`, line 266 | `Solution8_66.cs`, `DrawRawScalar` and `SampleNonzeroScalar`, lines 196 and 210 | `Fault66UniformScalarSampler`, `Fault66NativeStreamWindows`, `Fault66ActualNativeStreamCoupling` | The physical `secrets.randbits` and `RandomNumberGenerator.Fill` distributions are not proved by Lean. The ideal raw-table law is a displayed premise. |
| Build a candidate point and count each visited candidate, including an unclassified one | `recover_with_scalar_candidates`, line 287 | `RecoverWithScalarCandidates`, line 227 | `Fault66NativeConcreteAffineScalar`, `Fault66NativeConcreteManualAffineScale`, `Fault66ActualNativeResult.actual_native_candidate_count_eq_visited_tables` | The host integer/field implementations are source reviewed and paired-route tested; a literal language-semantics proof is not present. |
| Classify the branch, then query the victim only for a classified candidate; append the complement on a no-fault response | `_advance`, `_discriminating_branch`, `FaultOracle.multiply`, lines 121, 141, 104 | `Advance`, `Discriminating`, `FaultOracle.Multiply`, lines 129, 144, 32 | `Fault66NativeConcreteObservationBridge`, `Fault66NativeLoopSchedule`, `Fault66ActualNativeResult.actual_native_host_eq_ideal` | The classifier/victim functions are modeled over a shared ideal fault function. Fixed SHA-256 behavior is not proved to have that ideal law. |
| Stop after 123 recovered stages and resolve the final bit against the public point; return result and counters, or fail on stage exhaustion | `recover_with_scalar_candidates`, lines 287–329 | `RecoverWithScalarCandidates`, lines 227–263 | `Fault66NativeLoopSchedule`, `Fault66ActualHostEventCoverage`, `Fault66ActualSourceResultTransfer` | The default host mapping is supported by the induction and paired fixtures below; F27 repeats it on frozen bytes. Literal language semantics remain outside Lean. |

The host constants agree: `FULL_WIDTH_BITS = 125`, `TRIALS_PER_STAGE =
430080`, and `RAW_DRAWS_PER_TRIAL = 256` in Python; the C# constants have the
same values. Python's `randbits(125)` and C#'s mask of the high three bits of
16 random bytes both expose a 125-bit word under their stated uniform-source
assumptions. Both full-width entry points use fixed 66-byte point-pair framing.
Neither full-width route has an offline fallback.

Python's `manual=True` full-width route now selects the project's manual
Euclidean-inverse affine curve for victim multiplication, candidate scaling,
branch classification and final-bit checks, as well as manual SHA-256. Its
reference route retains the standard Python modular inverse. C# uses its
project-owned `WeierstrassCurve.Add` and `Scale` implementation on both routes;
its `manual` switch chooses the project's SHA-256 implementation.

## Algorithmic host correspondence argument

The public full-width entry points construct a 125-bit canonical secret,
derive its public point, create an oracle with that same secret, and call the
bounded scalar-candidate loop with the default 430,080 trials per stage. The
C# full-width call has no progress callback. The Python and C# samplers take
one raw 125-bit word at a time, accept precisely `raw < BASE_ORDER - 1`, return
`raw + 1`, and fail after 256 rejections. Thus each completed candidate uses
the first accepted raw word of its reached table; an exhausted candidate
uses all 256 words. The default source callbacks do not produce invalid
unsigned words under their displayed raw-word contracts.

Induct on the stage number `s` from 0 to 123. Before stage `s`, both hosts'
prefix is the leading bit `1` followed by the `s` recovered bits, the raw
cursor has consumed exactly the words charged to earlier visited candidates,
the candidate counter is the number of visited points, and the oracle-query
counter is the number of classified candidates sent to the victim. A trial
scales the base point by the accepted nonzero scalar, increments candidates,
then classifies the two next branches. Both implementations query the victim
only if classification returns a branch. A no-fault response appends the
complement of that branch and ends the stage; all other responses continue to
the next candidate. These are the `scanWithCounts` transitions proved by
`Fault66NativeLoopSchedule`, with the point/observation inputs supplied by
the concrete bridge modules. The loop guard is true for exactly 123 stages.

After those stages, both hosts assemble the same prefix integer and try its
two final-bit scalars against the public point, returning the matching scalar
with the accumulated counters. A reached 256-word sampler exhaustion raises
an exception, interpreted as no result; a full stage with no advancing
candidate and an unresolved final bit do likewise. The current Lean
point-stream and stopped-summary
theorems cover those modeled terminal paths. Invalid public points, a
nonpositive caller-supplied trial cap, malformed injected raw words, a thrown
custom callback, or an arithmetic implementation defect fall outside the
default full-width source contract and require a separate native audit. The
fixed SHA-256 predicate equals the ideal random outcome function only under
the explicitly stated ideal-function premise.

This is a source-level inductive argument, supported by the paired branch
fixtures below. It does not constitute a Lean proof of Python or C# language
semantics or certify their primitive field implementations on every input.

## Reproducible local checks

The paired source hashes and command are pinned in the
[full-width native-path receipt](benchmarks/fault66-full-width-native-paths.json).

On 2026-12-12, Lean 4.35.0-rc3 compiled the thirteen point/result names and
ten new joint-bound names in their linked receipts at `-M 2048
-DwarningAsError=true`; their axiom output contained only
`propext`, `Classical.choice`, and `Quot.sound`.

With `DOTNET_CLI_HOME` set to the workspace for the sandboxed run, `dotnet
build CSharp/Cryptopals.Education.csproj -c Release --no-restore` succeeded
with zero warnings and errors. `python -m pytest -q -p no:cacheprovider
tests/test_fault66_sampled.py` passed **3/3**, including Python's manual curve
route against the same C# result vector. The paired fixtures cover a
classified success, an unclassified candidate, a classified but faulted
query, two sequential stages with a rejected raw word, stage exhaustion,
sampler exhaustion, malformed raw input, and four controlled full 123-stage,
125-bit runs: zero or alternating interior bits, each with both terminal-bit
values. The mixed-bit runs reject one raw word before acceptance at every
stage, charging 246 draws for 123 candidates; the zero-bit runs charge 123.
For each interior pattern, an additional controlled run exhausts the sampler
after 60 completed stages and confirms 316 draws and no further oracle query.
Two further runs exhaust the candidate stage after 60 completions, checking
61 draws and 60 queries. Two final-bit runs complete all 123 stages against
a deliberately mismatched valid public point and check the unresolved-result
exception after 123 draws and queries.
These are deterministic path checks, not statistical failure tests.

These are functional checks of the generic loop and source handling, not a
proof of the physical source law. The full-width route has a deliberately
enormous certified worst-case budget, so a single fixture run would not
establish its `2^-128` guarantee.

## Scoped source-audit conclusion

For the default full-width entry points, the source-level induction above
establishes the two algorithmic contracts displayed by
`canonical_full_width_host_wrong_or_missing_at_most_target`: a reached
256-rejection sampler abort yields no scalar, and every other terminal path
uses the same sequential accepted points, branch observations, 123-stage
prefix rule and final public-point comparison as the checked causal replay.
Candidate and victim-query counters agree with the source-shaped native loop.
The paired Python reference/manual and C# fixtures confirm representative
success, sampler-abort, stage-exhaustion and terminal-failure paths; their
source hashes remain pinned in the native-path receipt.

This is an algorithmic source review. It does not formalize Python or C#
language semantics, OS entropy, or the deterministic SHA-256 predicate as a
uniform ideal function. The scoped result uses those explicit source/model
assumptions. F27 must repeat the native/source audit against the final frozen
checkout before the project-wide release is accepted.

## Historical F21-B work list (before scoped acceptance)

The full-budget uniform raw-tape law, the clean indexed modeled-result join,
and the complete raw-word modeled wrong-or-missing bound now pass. The
[source-law receipt](benchmarks/fault66-full-raw-source-equivalence-proofs.json),
[point-result receipt](benchmarks/fault66-point-result-summary-join-proofs.json),
and [joint bound](benchmarks/fault66-joint-raw-result-bound-proofs.json) are
separate checked components. Overlapping 256-word lookahead windows are
handled by a measure-preserving splice; they are not treated as independent
raw tables. These theorems are conditional on the displayed ideal-world and
uniform raw-word laws.

1. Match the literal Python and C# sequential raw draws and adaptive visited
   slots to the indexed model on clean runs. Prove that each native sampler
   abort has an exhausted represented slot, or charge any other abort cause
   to the final bad event.
2. Match both hosts' integer and field point construction, classifier and
   victim observations, 123-stage control, final public-point bit, outputs,
   exceptional branches and exact candidate/query counters to that same run.
3. Join those correspondences to the checked raw-host transfer theorem;
   state its physical-source and ideal-function premises, audit exact names
   and allowed axioms, and publish the final Challenge 66 receipt. Until that
   receipt passes, Challenge 66 remains open.
