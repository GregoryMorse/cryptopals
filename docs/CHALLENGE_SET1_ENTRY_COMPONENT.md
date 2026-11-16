# Set 1 entry component: codecs and the complete line detector

The [component receipt](benchmarks/challenge-set1-entry-math-component.json)
accepts E1 and E4 of [S1-R1](CHALLENGE_SET1_ENTRY_WORK.md). **117 exact names**,
including **11 new entry-composition results**, pass a joined standard-axiom
query. Sixteen source/query checks pass; the unchanged manual AES/AESLinear
sources reuse accepted exact-hash evidence. This is a component, not the
complete Set 1 repair, 66-challenge ledger or fresh combined publication.

| Entry result | Exact mathematical scope |
| --- | --- |
| `hex_conversion_lossless` and rejection iff | For every successful strict hex parse, the actual manual Base64 entry returns an output whose manual decoder recovers precisely the parsed bytes. Invalid hex is rejected exactly. |
| `fixed_xor_formatted`, losslessness, inverse and rejection | The complete manual hex-format/parse/XOR route returns exactly the bytewise XOR for equal-length byte lists, reverses under the same mask and rejects unequal lengths. |
| `recovered_integer_score_maximal`, `recovered_mean_score_maximal` | The actual 256-key byte scan maximizes both raw integer score and the same-line normalized mean, including empty lists as a mathematical edge case. |
| `detect_lines_whole` | On every nonempty list without empty lines, actual `detectLines` returns, constructs its own candidates, originates from an input line/key and dominates every byte key on every line. No winning candidate list is supplied. |
| `detect_lines_rejection_iff` | The full line entry returns none exactly for no lines or an empty line. These are specified invalid inputs, not hidden search exhaustion. |
| `detect_lines_recovers_unique` | The actual entry returns the unique true candidate under the displayed whole-data score-separation model. The key is a correctness-theorem parameter, never an execution input. |

The existing general key enumeration, XOR stream/offset laws, selection
theorems and separate official examples remain intact. An integer language
score does not identify every English plaintext; the unique-score domain is
explicit. A fixed example is not substituted for these general algorithms.

Most measured checks fit within a 2048 MiB Windows job and `-M2048`.
The finite Challenge 3 certificate needs a 3072 MiB job, peaking at 2076.004
MiB while retaining `-M2048`. The literal Challenge 8 collision certificate
needs `-M3072` and a 4096 MiB job, peaking at 2611.305 MiB. Exact identical-
source lower-cap failures are retained. The joined query uses `-M2048` and
a 2048 MiB job. OS and internal caps are distinct measurements.

The source/name checks of Challenge 6-8 support the ordered review; they
do not accept their complete challenge dispositions. **Next is E6:** the
actual repeating-XOR size ranking, finite column/key/candidate program and
exact-period normalization. Its existing Hamming/transpose lemmas are
checked inputs, not a proof of that still-missing whole entry.

```text
python -X utf8 outputs/research/mathematics/checkpoint_set1_entry_component.py verify
```
