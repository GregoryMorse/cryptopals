# Set 1: implementations and proof scope

All eight challenges have individual Python, C# and Lean files. The reviewed
runner uses the new files; the original set files remain archived in `Legacy`.
The existing films for 1.1 and 1.2 continue to use their original source markers.

```sh
python -m Python.Set1 1.6
python -m Python.Set1 --all
dotnet run --project CSharp -- 1.6
dotnet run --project CSharp -- --set 1 --all
dotnet run --project CSharp -- --set 1 --test
python scripts/check_proofs.py
python scripts/check.py
```

The launchers choose the repository's virtual environment. When invoking Python
modules directly, use that environment (`.venv/Scripts/python.exe` on Windows).
Lean is pinned to **4.35.0-rc3**. The Set 1 modules import only Lean's
standard library; the workspace also requires pinned Mathlib for later sets.

| Challenge | Python / C# / Lean | Verified result |
|---|---|---|
| [1: Hex to Base64](https://cryptopals.com/sets/1/challenges/1) | [Python](../Python/Set1/Solution1_1.py), [C#](../CSharp/Set1/Solution1_1.cs), [Lean](../lean/Solution1_1.lean) | Complete official conversion |
| [2: Fixed XOR](https://cryptopals.com/sets/1/challenges/2) | [Python](../Python/Set1/Solution1_2.py), [C#](../CSharp/Set1/Solution1_2.cs), [Lean](../lean/Solution1_2.lean) | `the kid don't play` |
| [3: Single-byte XOR](https://cryptopals.com/sets/1/challenges/3) | [Python](../Python/Set1/Solution1_3.py), [C#](../CSharp/Set1/Solution1_3.cs), [Lean](../lean/Solution1_3.lean) | Key `0x58`, `Cooking MC's like a pound of bacon` |
| [4: Detect single-byte XOR](https://cryptopals.com/sets/1/challenges/4) | [Python](../Python/Set1/Solution1_4.py), [C#](../CSharp/Set1/Solution1_4.cs), [Lean](../lean/Solution1_4.lean) | Index 170, key `0x35`, `Now that the party is jumping\n` |
| [5: Repeating-key XOR](https://cryptopals.com/sets/1/challenges/5) | [Python](../Python/Set1/Solution1_5.py), [C#](../CSharp/Set1/Solution1_5.cs), [Lean](../lean/Solution1_5.lean) | Complete official `ICE` vector, including its newline |
| [6: Break repeating-key XOR](https://cryptopals.com/sets/1/challenges/6) | [Python](../Python/Set1/Solution1_6.py), [C#](../CSharp/Set1/Solution1_6.cs), [Lean](../lean/Solution1_6.lean) | Hamming distance 37; key `Terminator X: Bring the noise` |
| [7: AES-128 ECB](https://cryptopals.com/sets/1/challenges/7) | [Python](../Python/Set1/Solution1_7.py), [C#](../CSharp/Set1/Solution1_7.cs), [Lean](../lean/Solution1_7.lean) | Complete raw plaintext, with its four trailing `0x04` bytes |
| [8: Detect ECB](https://cryptopals.com/sets/1/challenges/8) | [Python](../Python/Set1/Solution1_8.py), [C#](../CSharp/Set1/Solution1_8.cs), [Lean](../lean/Solution1_8.lean) | Index 132; six unordered equal-block pairs |

For Challenge 1, Lean additionally proves that every successfully decoded hex
value is a byte, the four Base64 sextets recover every three-byte block, and
encoding any byte list emits exactly `4⌈length/3⌉` characters. The official
input-to-output theorem is checked directly. Python and C# now each expose a
complete manual hex-decoding and Base64-encoding route corresponding to that
model. Their library routes remain as efficient references. The challenge
checks exercise both routes, including the RFC 4648 vectors, the official
input, arbitrary binary data, mixed-case hex, and malformed input.

Challenge 2 likewise keeps its standard-library hex input/output route as a
reference and now has a complete manual route in Python and C#. Lean proves
that the manual lowercase-hex formatter and parser round-trip every byte list,
in addition to the XOR laws and the official fixed-XOR answer. The executable
checks compare both routes on the official vector and arbitrary binary data.

Challenge 3 retains its ranked library reference and adds a direct 256-key
scan in Python and C#. Both use the same explicit integer score and lowest-key
tie rule. Lean proves global score maximality for the scan and, in
[Solution1_3Certificate.lean](../lean/Solution1_3Certificate.lean), verifies that
`0x58` strictly out-scores each of the other 255 keys on the official input.
Keeping this finite certificate separate lets the Set 1 audit run under
`-M 2048`. The score is a deterministic heuristic, so the proof concerns this
input and scoring rule rather than all possible English ciphertexts.

Challenge 4 extends the direct scan across all lines. The manual routes compare
mean scores by exact cross multiplication and retain the earlier line on ties;
the library routes use rational scores as references. Lean proves that these
comparisons agree for nonempty lines and that the selected candidate has
maximal mean score. Both executable routes check the complete official file.

Challenge 6 now also has a complete manual route in each language, including
canonical Base64 decoding, explicit eight-bit population counts and exact
distance comparisons. The reference routes retain the library conversions and
sorting. [Base64Inverse.lean](../lean/Base64Inverse.lean) proves decode after
encode for every byte list; the Challenge 6 model proves the bit-distance,
column-transposition and score-normalization mathematics. Both executable
routes recover the full official plaintext and key.

Challenge 7 now has standalone [Python](../Python/Set1/aes128_manual.py) and
[C#](../CSharp/Set1/Aes128Manual.cs) AES-128 implementations matching the Lean
round model. The maintained cipher libraries remain the efficient reference
routes. The manual and library paths agree on FIPS and NIST vectors, random
binary blocks, and the complete challenge ciphertext, including its raw
trailing padding bytes.

Challenge 8 now also exposes direct pairwise block comparison and manual hex
decoding alongside the efficient hash-table implementations. Its Lean model
counts every unordered equal-block pair and proves that AES under one key
preserves those counts. The full challenge file is checked by both executable
routes.

Indices are zero-based: indices 170 and 132 are editor lines 171 and 133.

## Uniform runners and audit

The C# [Program.cs](../CSharp/Program.cs) delegates to the shared
[Runner.cs](../CSharp/Runner.cs), with this set's catalog in
[Set1/Runner.cs](../CSharp/Set1/Runner.cs). All reviewed challenges use the same
registration, verification and output path. Default selection is 1.1;
`--all`, `--test` and `--json` cover all reviewed sets. Prefix these flags with
`--set 1` to select only Set 1. The JSON report contains
one result object per challenge. All algorithm checks, including the original
Base64 and fixed-XOR checks, live in [Checks.cs](../CSharp/Set1/Checks.cs).

Lean's models define namespaced `run` examples and share one
[Runner.lean](../lean/Runner.lean). Each reviewed set has one audit;
[AuditSet1.lean](../lean/AuditSet1.lean) covers this set:

```sh
cd lean
lake env lean --run Runner.lean 1.2
lake env lean --run Runner.lean --set 1 --all
lake env lean AuditSet1.lean
```

The examples run the documented proof-model fixtures. For 1.4 and 1.8 they use
the winning input; for 1.6 they demonstrate Hamming distance; for 1.7 they use
the FIPS 197 vector. The Python and C# runners solve the complete official
datasets. Film source cards and terminal commands use these shared entry points.

## Bytes, scoring and search

Hex and Base64 decoding happen at the boundary. XOR primitives operate on arbitrary
bytes, return fresh buffers, and preserve their inputs. Repeating XOR rejects an
empty key and accepts an offset so separately processed chunks keep the same
keystream position.

The single-byte attack evaluates every key from 0 through 255. Its integer
English score is identical in Python, C# and Lean: case-insensitive letter
weights, an explicit space weight, and penalties for other byte classes.
Letter weights are rounded natural-log scores, scaled by 100, using the
conventional English frequencies and a 0.75 letter mass. The space weight is
approximately `100 * ln(0.20)`; the remaining penalties are teaching heuristics.
This is a ranking model, not a claim that every English message is recoverable.
Ties choose the lowest key. Challenge 4 compares exact mean scores per byte,
then prefers the earlier line.

Challenge 6 ranks sizes 2 through 40 using all unordered pairs among the first
eight **complete** blocks. Its denominator is pair count times key size.
A trailing partial block is excluded from this estimate but remains in the
decryption and transposed columns. The best eight sizes are tried; the final
plaintext score chooses among them. Exact rational comparisons avoid floating
point tie drift. Exact repeated key periods are reduced to their smallest form.

These choices recover the official datasets. Short, non-English, adversarial or
binary messages can defeat the scoring heuristic. Trying several key sizes
also helps avoid selecting a multiple of the true period.

## AES and ECB contracts

Python uses `cryptography==50.0.2`; C# uses .NET's `Aes` implementation.
Both APIs require a 16-byte key and complete 16-byte blocks. They add or remove
no padding. Empty block sequences are valid. Padding validation is a separate
operation in the reviewed [Set 2](SET2.md) implementations.

The Lean [AES model](../lean/AES.lean) includes the S-box and inverse table,
column-major state, ShiftRows, MixColumns over the AES reduction polynomial,
AddRoundKey, AES-128 key expansion, nine ordinary rounds and the final round.
It proves decryption undoes encryption for every key and block, then lifts that
result to ECB lists. The encryption known-answer test is the FIPS 197 example:
key `000102030405060708090a0b0c0d0e0f`, plaintext
`00112233445566778899aabbccddeeff`, ciphertext
`69c4e0d86a7b0430d8cdb78070b4c55a`.
The runtime tests independently use all four ECB blocks in NIST SP 800-38A,
sections F.1.1 and F.1.2, and re-encrypt the entire challenge 7 plaintext.

The references are [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final) and
[NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final).
The MixColumns proof decomposition follows the linearity approach in
Gregory Morse's CryptoQUBO formalization; see
[provenance](../lean/THIRD_PARTY.md).

Challenge 8 counts unordered equal pairs at aligned block boundaries, including
nonadjacent occurrences. Four appearances of one block contribute six pairs.
Under a fixed AES key, equal ciphertext blocks correspond exactly to equal
plaintext blocks. A positive count establishes repetition; it is evidence for
ECB in this challenge, not a universal mode classifier. ECB can encrypt
distinct blocks without producing any repetitions.

## What Lean proves

The files model the algorithms as pure operations. Their proofs do not certify
the Python interpreter, .NET, OpenSSL, filesystem I/O or the correspondence
between every runtime instruction and the model.

| Model | General properties and concrete checks |
|---|---|
| 1.1 | Hex/Base64 bit arithmetic, bounds, tail handling, official conversion |
| 1.2 | XOR cancellation, symmetry, length, unequal-length rejection, official vector |
| 1.3 | Every byte key is searched; selected score is maximal; a unique scoring winner is recovered; official key and plaintext |
| 1.4 | Selection returns an input candidate with maximal mean score; conditional unique-winner recovery; official winning-line decryption |
| 1.5 | Involution, length, key periodicity, chunk-offset composition, empty-key rejection, official vector |
| 1.6 | Bit distance symmetry, zero, bound and invariance under a shared XOR mask; exact normalization denominator; transposition converts repeating XOR to single-byte columns; interleaving reconstructs the stream; official distance 37 |
| 1.7 | Concrete AES inverse operations, key-schedule length, all-key block round trip and injectivity, ECB round trip and block count, FIPS known-answer vector |
| 1.8 | Zero collision pairs iff no duplicates; injective maps preserve pair counts; concrete AES-ECB preserves repetition; partial-block rejection; official winning ciphertext has six pairs |

The runtime tests check the complete files for challenges 4, 6, 7 and 8. Lean's
challenge 4 and 8 examples certify the winning inputs, not a search over the
entire files. Challenge 6's statistical key-size and language inference are
covered by runtime tests; the Lean theorems establish the structural reduction
that makes the attack work.

[AuditSet1.lean](../lean/AuditSet1.lean) imports all eight challenges and prints
every theorem's dependencies. Each model keeps its IO example in its own
namespace; [Runner.lean](../lean/Runner.lean) provides the shared executable entry
point. There are no per-challenge audit files. [check_proofs.py](../scripts/check_proofs.py) rejects any dependency
other than `propext`, `Classical.choice` and `Quot.sound`. There are no admitted
proofs, project-added cipher axioms, or native-evaluation assumptions.

## Data and verification

The local files were compared with the official
[4.txt](https://cryptopals.com/static/challenge-data/4.txt),
[6.txt](https://cryptopals.com/static/challenge-data/6.txt),
[7.txt](https://cryptopals.com/static/challenge-data/7.txt) and
[8.txt](https://cryptopals.com/static/challenge-data/8.txt), allowing only
CRLF/LF differences. [The manifest](../data/set1-manifest.json) records hashes
after normalizing line endings to LF.

Challenge 6's entire 2,876-byte plaintext has SHA-256
`24df84533fc2778495577c844bcf3fe1d4d17c68d8c5cbc5a308286db58c69b6`.
Challenge 7's entire 2,880-byte raw plaintext has SHA-256
`368f2b80b437209451355b750181b378f425cc00af3922bcecc8d4a7d84a5198`.
Removing its four trailing padding bytes gives the challenge 6 plaintext.

The checks cover official vectors, exhaustive byte keys and byte-pair distances,
binary chunking and large offsets, malformed inputs, partial blocks,
independent NIST vectors, repeated nonadjacent blocks, and complete Python/C#
result equality. The parity check also compares all 256 individual byte scores.
