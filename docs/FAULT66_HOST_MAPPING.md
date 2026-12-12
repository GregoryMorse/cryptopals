# Challenge 66 full-width host correspondence

**Live status:** Challenge 66 remains open. The finite ideal-source modeled host
has a Lean-checked whole wrong-or-missing bound of at most `2^-128`. The
[actual-frame transfer receipt](benchmarks/fault66-actual-source-host-transfer-proofs.json)
proves that the source-shaped 123-stage Lean loop returns the same result and
counts the same visited candidates. It requires a clean-source agreement when
applied to a separate host result.

## Source review

| Host action | Python | C# | Lean evidence | Boundary |
| --- | --- | --- | --- | --- |
| Draw a 125-bit raw word and reject values outside `[0, BASE_ORDER-2]`, at most 256 times per candidate | `Solution8_66.py`, `sample_nonzero_scalar`, line 256 | `Solution8_66.cs`, `DrawRawScalar` and `SampleNonzeroScalar`, lines 196 and 210 | `Fault66UniformScalarSampler`, `Fault66NativeStreamWindows`, `Fault66ActualNativeStreamCoupling` | The physical `secrets.randbits` and `RandomNumberGenerator.Fill` distributions are not proved by Lean. The ideal raw-table law is a displayed premise. |
| Build a candidate point and count each visited candidate, including an unclassified one | `recover_with_scalar_candidates`, line 277 | `RecoverWithScalarCandidates`, line 227 | `Fault66NativeConcreteAffineScalar`, `Fault66NativeConcreteManualAffineScale`, `Fault66ActualNativeResult.actual_native_candidate_count_eq_visited_tables` | The host integer/field implementations are source reviewed and small-route tested; a literal language-semantics proof is not present. |
| Classify the branch, then query the victim only for a classified candidate; append the complement on a no-fault response | `_advance`, `_discriminating_branch`, `FaultOracle.multiply`, lines 117, 134, 100 | `Advance`, `Discriminating`, `FaultOracle.Multiply`, lines 129, 144, 32 | `Fault66NativeConcreteObservationBridge`, `Fault66NativeLoopSchedule`, `Fault66ActualNativeResult.actual_native_host_eq_ideal` | The classifier/victim functions are modeled over a shared ideal fault function. Fixed SHA-256 behavior is not proved to have that ideal law. |
| Stop after 123 recovered stages and resolve the final bit against the public point; return result and counters, or fail on stage exhaustion | `recover_with_scalar_candidates`, lines 277–315 | `RecoverWithScalarCandidates`, lines 227–263 | `Fault66NativeLoopSchedule`, `Fault66ActualHostEventCoverage`, `Fault66ActualSourceResultTransfer` | The actual host to indexed-source clean-run equality and all exceptional-path charging remain the F21-B exit. |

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

## Reproducible local checks

On 2026-12-12, Lean 4.35.0-rc3 compiled the nine exact names in the linked
receipt at `-M 2048 -DwarningAsError=true`; their axiom output contained only
`propext`, `Classical.choice`, and `Quot.sound`.

With `DOTNET_CLI_HOME` set to the workspace for the sandboxed run, `dotnet
build CSharp/Cryptopals.Education.csproj -c Release --no-restore` succeeded
with zero warnings and errors. `python -m pytest -q -p no:cacheprovider
tests/test_fault66_sampled.py` passed **2/2**, including Python's manual curve
route against the same C# result vector. The paired fixture covers a
classified success, an unclassified candidate, a classified but faulted
query, two sequential stages with a rejected raw word, stage exhaustion,
sampler exhaustion, and malformed raw input. The workspace-local .NET
first-run directory created for this check was removed afterward.

These are functional checks of the generic loop and source handling, not a
125-bit full execution or a proof of the physical source law. The full-width
route has a deliberately enormous certified worst-case budget, so a single
fixture run would not establish its `2^-128` guarantee.

## Exact remaining F21-B work

1. Transport the source law from sequential raw words to the adaptive indexed
   table model. The [causal raw-run proof](benchmarks/fault66-causal-raw-run-proofs.json)
   now gives a deterministic online parser for an arbitrary finite raw-word
   stream, including exact sequential consumption, first sampler abort,
   controller stop, raw-word accounting, and finite replay of every visited
   table at a distinct reserved slot. It does not show that the replayed
   indexed source has the required uniform product distribution under an
   i.i.d. raw-word stream. In fact, its `rawWindow` stores 256 words of
   lookahead, while an accepted candidate consumes only through the first
   accepted word. If that first word succeeds, the next table starts with the
   first table's second word; the two represented tables overlap and cannot
   themselves have an independent product law. The [generic transcript count](benchmarks/fault66-adaptive-transcript-count-proofs.json)
   gives the exact `1/|RawTable|^m` mass for a fixed full, distinct transcript
   *when the indexed tables are independent*. The [Challenge 66 specialization](benchmarks/fault66-causal-transcript-mass-proofs.json)
   now applies that count to every concrete parser transcript at its actual
   finite reserved slots. The [fresh-filler run proof](benchmarks/fault66-fresh-filled-run-proofs.json)
   replaces unread lookahead by arbitrary filler and proves the *entire*
   observable run unchanged: outputs, remaining words, charged words, stop
   reason and visited points. The remaining source-law theorem must show that
   independent uniform raw words plus independent filler induce independent
   uniform indexed tables at the adaptive visited slots. The [stopped-word swap](benchmarks/fault66-stopped-word-swap-proofs.json)
   is an involution for one full request and preserves the uniform pair law.
   The [variable splice sequence](benchmarks/fault66-variable-splice-sequence-proofs.json)
   strengthens this to a bijection for any fixed number of requests: an
   independent tape plus a vector of fresh filler blocks maps to a vector of
   full tables plus a residual tape, with exact finite uniform-measure
   transport despite each data-dependent stopping position. The
   [whole-sequence observation proof](benchmarks/fault66-splice-observed-sequence-proofs.json)
   now shows that every table's selected raw word or exhaustion outcome
   matches the sequential sampler, and the original unread raw tape remains
   a prefix of the residual tape throughout the full request sequence. The
   remaining join assigns this table vector to the causal controller's
   distinct adaptive slots and identifies its early-stop result and counters
   with both literal hosts. A [finite transcript law](benchmarks/fault66-sequential-transcript-law-proofs.json)
   now gives exact equal source proportions for **every** terminal table
   transcript at the concrete distinct indexed slots. Impossible and
   overlength transcripts have zero mass on both sides; early controller
   stops are included. The [terminal event transport](benchmarks/fault66-terminal-event-transport-proofs.json)
   sums those fibers and proves equal rational source fractions for **any**
   predicate of the terminal table transcript. The [full-table agreement](benchmarks/fault66-splice-table-agreement-proofs.json)
   identifies the entire measure-preserving spliced table vector with lazy
   filled tables drawn from the actual sequential raw-prefix requests. The
   [stop-aware ordered-fill proof](benchmarks/fault66-causal-stopped-source-proofs.json)
   now proves that the first exhausted table is the last visited table,
   transports every predicate of that stopped table transcript exactly from
   uniform ordered tables to the distinct indexed slots, and identifies the
   sequential raw parser's visited candidate points with the stopped
   transcript of the measure-preserving spliced table vector. It also proves
   the raw parser and ordered-fill run have identical outputs, remaining raw
   stream, raw-word count, stop reason, and visited points, and that this
   complete causal summary is a deterministic function of the stopped
   transcript. The [summary law](benchmarks/fault66-causal-summary-law-proofs.json)
   gives exact equal finite fractions for every predicate of that summary.
   The [full raw-source equivalence](benchmarks/fault66-full-raw-source-equivalence-proofs.json)
   now gives exact equal finite probabilities for every such summary event
   between a uniform raw tape alone and indexed uniform tables at the full
   reserved budget, for each fixed world. The remaining join reconstructs
   recovered bits, oracle-query count and terminal result from visited
   points and connects both literal hosts. The overlapping
   lookahead tables cannot be taken as independent.

2. Show that Python and C# candidate point, classifier, victim, stage stop,
   final-bit, and counter behavior instantiate that same source-shaped loop,
   including every exceptional branch that can occur on admitted inputs.
3. Apply the checked `actual_result_wrong_or_missing_at_most_target` theorem
   to both host results, record the exact source assumptions, and publish the
   Challenge 66 acceptance receipt. Until then, the challenge remains open.
