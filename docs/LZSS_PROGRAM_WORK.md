# Actual manual LZSS program

R10.4a1 is source-closed on the stated mathematical domain: **70 exact
theorem names in seven modules** pass a fresh full standard-axiom audit.
All new sources compile at **2048 MiB** with zero diagnostics. Eleven
unchanged project prerequisites reuse the pinned fresh foundational build.
The [receipt](benchmarks/lzss-program-source-checkpoint.json) retains exact
sources, import graph, native source hashes, compiler records, development
failures, query and protected hashes. This does not close R10.4a, A6e.2,
the challenge-51 secret-selection guarantee or the complete 1-66 goal.

## Mathematical program and source correspondence

The manual routes are [Python](../Python/Set7/lzss_manual.py) and
[C#](../CSharp/Set7/LzssManual.cs). Both cache every eligible consumed
position, scan earlier equal triples oldest first, skip distances over
255, extend matches from length 3 up to 255 or the remaining input, and
replace the incumbent only for a strictly longer match. Every token is
two bytes: `00 value` or `length distance`.

The proof represents the dictionary by its lookup function. Appending to
one key's ordered position list has the same algorithmic semantics as the
native dictionary update. A complete cache contains exactly all earlier
eligible positions, including stale entries. Distance filtering happens
in the scan, as in the source. No abstract assumed cache-completeness law
replaces the update loop.

| Source | Mathematical program and principal exact endpoints |
| --- | --- |
| [LZSSCache](../lean/LZSSCache.lean) | `cacheRange`, `cache_range_exact`, `cache_complete`: every consumed position, exact triple membership and ordered sublist of the complete range |
| [LZSSMatch](../lean/LZSSMatch.lean) | `extendFrom`, `extend_first_mismatch`, `match_length_maximal`, `match_at_valid`: bounded comparisons, maximal common prefix, valid source distance and representable length |
| [LZSSSelection](../lean/LZSSSelection.lean) | `scan_eq_choose`, `choose_dominates`, `choose_first_maximum`: exact strict-improvement scan, maximality and first maximum on ties |
| [LZSSProgram](../lean/LZSSProgram.lean) | `full_enumeration_scan`, `best_longest_match`, `selected_step_valid`, `complete_input_consumption`, `actual_compressed_length`: actual cache/selection/emission loop and full consumption |
| [LZSSDecoder](../lean/LZSSDecoder.lean) | `copy_back_prefix`, `decode_loop_complete`, `generated_tokens_lossless`: growing-output reads, including self-overlap, and complete token decode |
| [LZSSWire](../lean/LZSSWire.lean) | `parse_encoded_tokens`, `decompress_compress`, `odd_stream_rejected`, `actual_otp_length`, `actual_cbc_padding_length`: actual byte serialization, all-input round trip and length channels |
| [LZSSInterfaces](../lean/LZSSInterfaces.lean) | `triple_bytes_slice`, `shifted_key_eq_packed`, `cache_oldest_first`, `decompress_native_loop`, `native_compress_roundtrip`, `loop_fuel_independent`: both key encodings, numeric oldest order, exact pair decoder and sufficient-fuel independence |

Every endpoint above belongs to `Cryptopals.LZSS`. The receipt lists all
70 literal names, including the supporting invariants, rather than counting
names inferred from filenames.

## General guarantees and boundaries

For **every finite byte list** `input`, the proved mathematical program
satisfies `decompress(compress(input)) = some input`. It needs no sampling,
score-separation, compression-ratio or oracle hypothesis. The codec's
wrong-or-no-result event is empty on this domain. This result concerns
lossless coding; it supplies no secret-recovery guarantee for the beam.

The compressor consumes the full input, emits at most one token per input
byte and has exact length `2 * tokens.length`, hence at most
`2 * input.length`. Fuel counts tokens. The original `input.length` fuel
is sufficient, and every larger sufficient fuel value gives exactly the
same token stream. This supplies the finite model of the source while-loop,
rather than leaving correctness conditional on an assumed stopping time.

For each emitted backreference, the length lies in `[3,255]`, the distance
lies in `[1,255]` and does not exceed the already consumed prefix, and the
match lies inside the remaining input. The maximum-length theorem ranges
over every allowed source position and every bounded matching prefix.
Strict improvement and increasing cache order retain the oldest source on
ties. Literal fallback covers short remaining suffixes.

Overlapping matches are decoded by reading from the growing output each
iteration. The proof permits distance 1, distance smaller than match length,
both upper endpoints 255 and arbitrary byte values. It does not impose the
incorrect non-overlap condition `length <= distance`.

Malformed streams are treated independently of compressor output. Odd
length is rejected up front. A nonliteral pair is rejected exactly when
its length is below three, its distance is zero or its distance exceeds
the current output length. `invalid_pair_stops` proves immediate failure
regardless of following bytes. Parsing to tokens and the native pair loop
are proved equal, including rejection paths.

The Python three-byte slice and C# shifted/OR key are connected to the same
triple. Both encodings are injective; the packed key is below `2^24`.
This is algorithm-level mathematics. Native AST semantics, allocation,
runtime exceptions and overflowing host indices are outside this theorem;
native use requires its supported non-overflowing representation domain.
No native source was changed or executed in this mathematical round.

OTP length preservation and exact CBC padding are now applied to the
**generated compressed bytes**. The zlib reference remains a separate
implementation; no zlib behavior is attributed to this handwritten codec.

## Evidence and next obligation

The seven successful source checks total **9.073 compiler seconds** and
the fresh 70-name query takes **1.075 seconds**, all at 2048 MiB. These are
compiler times, not measured hands-on development time. Development errors
and style warnings are retained separately under
`outputs/research/mathematics/lzss-development`; final source diagnostics
are zero. The query contains exactly the intended axiom reports and no
unexpected text. Only `propext`, `Classical.choice` and `Quot.sound` are
allowed. R11 still owns the fresh complete combined publication.

```text
python -X utf8 outputs/research/mathematics/checkpoint_lzss_program.py verify
```

Continue **R10.4a2**, exact first-eight minimum-score beam selection,
tie-overflow/final-ambiguity cases and recovery under a checked finite
score/rank certificate. Its mathematical input domain must be justified;
codec correctness alone does not prove that the true prefix survives.
