# Compression scoring, bounded beam and finite certificates

R10.4a2 has a checked **80-name component in 18 modules**, including eleven
kernel-checked profile chunks. **The complete round remains open.** The
remaining exit is concrete full-certificate admission/transport to the
actual computed request/compressor profile, as described below. No round
count or estimate is retired by this component.

The [component receipt](benchmarks/compression-beam-component-source-checkpoint.json)
pins exact names, source/import hashes, all compiler records, raw data,
generators, kernel chunks and protected hashes. All new sources and the
full axiom query use **2048 MiB**. Sources have zero diagnostics; the query
must contain only the expected standard-axiom reports. Seventeen unchanged
project prerequisites reuse the checked codec/foundational sources.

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

## Exact remaining R10.4a2 exit

1. Instantiate the exact request/alignment layout and assemble the full
   44-stage certificate from the retained row positions and profiles.
   Prove its layout and certificate/score-table transport, reusing all
   current general minima/beam/checker results.
2. Close the admission/transport to the **computed actual manual profile**.
   `actual_manual_certificate_recovers` still takes its computable acceptance
   premise. A theorem about the cached numeric table cannot silently replace
   that premise. The accepted algorithmic proof route avoids huge literal
   replay where appropriate; it still needs a proved program/representation
   transport and accurately labeled concrete computation evidence.
3. Re-run only changed proofs and the complete final component query,
   reconcile the domain and native-reference handoff, then create the full
   planned `compression-beam-source-checkpoint.json`. Until then keep
   `completeR104a2=false`, twelve rounds remaining and A6e.2 open.

```text
python -X utf8 outputs/research/mathematics/checkpoint_compression_beam.py verify
```

This work changes the mathematical state substantially but does not close
the full recovery gate. The [round plan](PURE_MATH_ROUNDS.md) remains the
authority; no hidden new acceptance round has been added.
