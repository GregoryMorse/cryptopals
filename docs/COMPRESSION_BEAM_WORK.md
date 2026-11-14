# Compression scoring, bounded beam and finite certificates

**R10.4a2 is source-closed.** The [full acceptance receipt](benchmarks/compression-beam-source-checkpoint.json)
checks **267 distinct public names in 134 mathematical modules**, with 18
unchanged prerequisites. All 44 suffix stages / 2,860 structural alignment
conditions are kernel checked. The actual manual compressor yields strict
complete scores, every singleton prefix, accepted full certificate and
recovery for both stream and CBC length channels on the stated teaching
domain. Cached absolute profile lengths and prefix survival are not premises.

Retained exact-hash source checks total **5,960.171 compiler seconds**;
the fresh complete literal-name standard-axiom query takes **7.895 seconds**.
The 44 suffix checks total 5,470.007 seconds and pass an OS-enforced 2048 MiB
budget, peaking at 1,156.879 MiB. The final recovery and combined query each
retain an actual failed 2048 MiB attempt before a 3072 MiB retry. Their
successful peaks are 2,288.684 and 2,348.570 MiB. Lean's separate internal
flag remains 2048 MiB. All source checks have zero diagnostics; the query
contains precisely the expected standard-axiom reports. No custom axioms,
placeholder proofs, native execution or protected-source changes are used.

This full query reuses exact-hash component source checks; it is not R11's
fresh combined mathematical source build. The published baseline remains
8,691. Eleven acceptance rounds / 35 work units remain, beginning at
R10.4a.1. The provisional remaining allowance is 7.25-16 focused hours plus
build waits. A6e.2, all-paper acceptance and the full goal remain open.

## Full actual-source recovery composition

| Layer | Checked result and scope |
| --- | --- |
| [Manual LZSS](LZSS_PROGRAM_WORK.md) | The actual cache, greedy maximal/oldest-tie matching, overlapping decode, byte encoding and all-finite-input round trip; 70-name prerequisite package. |
| [Source-derived suffix/header theory](COMPRESSION_SUFFIX_WORK.md) | Two-byte replacement gap, all 52 required header lengths, 88 header conditions, layout/score transport and stage admission; 110-name checkpoint. |
| [Actual-score/certificate composition](COMPRESSION_RECOVERY_WORK.md) | Strict full 67-field scores, raw and CBC length-channel transport, singleton beam induction and full certificate construction; 30-name checkpoint. |
| `CompressionSuffixAdmission01` through `44` | All 44 x 65 finite structural conditions, proved using kernel reduction, assembled by `CompressionSuffixAdmissionAll.exact_all`. |
| [Final recovery](../lean/CompressionFinalRecovery.lean) | `every_prefix`, `complete_certificate_accepted`, `both_length_channels_recover`, `reference_scores_recover`, and `wrong_or_none_impossible`, with the finite admission premise discharged. |

The accepted teaching domain uses the explicitly defined request, alignment
bytes, alphabet, 44-byte secret and cap eight. General selection, certificate
soundness and compressor results retain their displayed parameters. This
specific input domain has a strict unique minimum at every position; the
proof does not assert universal identifiability of arbitrary secrets or
inputs. On the certified domain the deterministic wrong-or-none event is
empty, hence satisfies every nonnegative failure tolerance. Outside it,
missing candidates, empty beams, tied truncation and unresolved final beams
retain their explicit rejection/counterexample statements.

The manual mathematical route includes the actual request/compressor
program; no host oracle or runtime behavior is inferred. The C# reference
`List.Sort` tie-order handoff below remains explicit. Unique-minimum
permutation safety applies to this certified trace.

## Earlier 80-name component: retained evidence

The original [component receipt](benchmarks/compression-beam-component-source-checkpoint.json)
checks 80 names in 18 modules, including eleven numerical profile chunks.
Its source checks and full query use 2048 MiB. It was a partial checkpoint;
the source-derived layers above now close its former parent obligation.
The cached-data discussion below retains the exact limits of those earlier
numerical checks. They are additional evidence, not premises of final recovery.

## General mathematical results

| Module | Names | Result |
| --- | ---: | --- |
| [CompressionMinima](../lean/CompressionMinima.lean) | 12 | For every linearly ordered score and positive cap, the one-pass incumbent/collector equals complete minimum filtering followed by ordered truncation. |
| [CompressionRank](../lean/CompressionRank.lean) | 8 | Exact first-occurrence membership by earlier-minimum rank, bounded selection, empty-input behavior, and kernel counterexamples showing loss of a ninth tied minimum. |
| [CompressionScore](../lean/CompressionScore.lean) | 12 | Actual insertion ordering, permutation/sortedness, fused sum/maximum/sort loop and equality with the reference score for every finite length list; 65 observations give all 67 score fields. |
| [CompressionBeam](../lean/CompressionBeam.lean) | 21 | Complete ordered alphabet extension, prefix widths, finite beam bounds, empty/tie rejection, exact certificate checker, every intermediate prefix and final recovery. Includes a complete query bound. |
| [CompressionLengthModel](../lean/CompressionLengthModel.lean) | 8 | The certificate theorem instantiated with the actual manual LZSS compressed bytes and exact stream/CBC length channels; manual/reference score equality. |
| [CompressionFixtureChecks](../lean/CompressionFixtureChecks.lean) | 2 | Soundness of the finite profile-shape and strict-total-separation checker. |
| Eleven `CompressionFixtureChunk00`-`10` modules | 11 | Kernel checks of every stored profile and both channels' strict numerical separation for all 44 rows. |
| [CompressionSeparation](../lean/CompressionSeparation.lean) | 6 | Strict first-score field implies strict full score; unique minima survive arbitrary input permutations; tied reordering can change retention. |

The certificate checker verifies the complete ordered extension, target
occurrence, exact claimed score, every candidate's lower-bound comparison
and the number of earlier minima. It then checks each stage and final
singleton completion. It does not assume target-prefix survival or return
the supplied target by fiat. `checked_trace_prefixes` proves every prefix
along the actual mathematical beam execution. `certificate_recovers`
proves the result from successful checking; the checker is executable.

`actual_manual_certificate_recovers` applies that result to the actual
`LZSS.compress` function, not an unspecified token list. The public request
assembler and alignment byte strings remain explicit parameters. The
score includes the sum, maximum and entire sorted observation list. No
randomness or compression-bias premise is needed for the checker theorem.
On its accepted input domain the wrong-or-no-result event is empty. The
existence/admission of a certificate is a separate obligation.

For 65 alphabet entries, 65 alignment observations and cap eight, at most
**33,800 length queries per position** are made, including every score
computation. The bound is general and conservative. Empty alphabets/caps
and zero target length retain explicit rejection behavior. Nonempty
alphabets with positive cap give nonempty beams; unresolved final ties
still reject.

## Static teaching data and what the kernel checks

The isolated mathematical generator reads the published toy constants as
data, evaluates the handwritten compressor on static request bytes, and
compares both manual/reference score arithmetic. It does not load the
challenge module, an encryption routine, a service or a recovery runner.
Manual SHA-256 and the reference digest agree on all alignment material.
This generation takes **32.802 seconds** on the retained run.

There are **44 rows, 2,860 candidate profiles and 185,900 raw lengths**.
Each row has exactly 65 candidates and each candidate exactly 65 alignment
lengths. Stream and CBC channels each use 185,900 length observations;
CBC padding is derived from the same raw data. The target is a unique
minimum at every stage, with earlier-minimum rank zero. The smallest
strict total-score gaps are **130 stream bytes** and **112 padded bytes**.

All 185,900 stored raw values are present in the eleven generated Lean
chunks. `decide +kernel` checks shapes, valid target-column bounds and
strict total-score separation against every other column in both channels.
The checks do not use native reduction axioms. Their general checker
soundness and the first-field lexicographic theorem justify the score
inequalities of the stored table.

**These kernel checks do not prove the table's origin.** The Python
generator's successful finite computation is evidence about the handwritten
implementation, not a Lean equality between each stored value and the
computed manual request/compressor profile. Keep those two claims separate.
No empirical observation is promoted to an unconditional population law.

## Reference-route tie ordering

The Python reference selector filters in enumeration order, as do the
Python/C# manual collectors. The C# reference selector uses `List.Sort`
before taking eight. That API may reorder equal scores, as documented by
[Microsoft](https://learn.microsoft.com/en-us/dotnet/api/system.collections.generic.list-1.sort?view=net-10.0).
Consequently generic first-eight equivalence cannot be asserted for that
route. `tied_reordering_changes_cutoff` gives a kernel counterexample to
permutation-invariant retention; `unique_best_permutation` proves the
precise safe case. The measured teaching rows have unique minima, so this
particular finite trace is insensitive to tie order. That does not repair
generic native-reference behavior. No native source was changed here;
the required native handoff is stable minimum filtering or an explicitly
equivalent stable selection route.

## Verification and next acceptance round

```text
python -X utf8 outputs/research/mathematics/checkpoint_compression_full_round.py verify
python -X utf8 outputs/research/mathematics/checkpoint_compression_recovery.py verify
python -X utf8 outputs/research/mathematics/checkpoint_compression_suffix.py verify
python -X utf8 outputs/research/mathematics/checkpoint_compression_beam.py verify
```

All four receipts remain valid; only the full receipt closes this round.
Next is the P1-P15 result-level audit, R10.4a, using the actual-source P15
result above and the checked MT-observation and integer-Newton repairs.
The [round plan](PURE_MATH_ROUNDS.md) retains every remaining task and exit.
