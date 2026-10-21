# Set 3: implementations and proof scope

Challenges 17–24 have individual Python, C# and Lean files. They reuse the
reviewed AES, CBC, PKCS#7 and English byte scores. Generic entropy is now shared
in [Python/entropy.py](../Python/entropy.py) and
[CSharp/Shared/Entropy.cs](../CSharp/Shared/Entropy.cs). The original set code
remains in Legacy.

```sh
python -m Python.Set3 3.17
python -m Python.Set3 --all
python -m Python --set 3 --all
dotnet run --project CSharp -- 3.23
dotnet run --project CSharp -- --set 3 --test
dotnet run --project CSharp -- --set 3 --json
python scripts/check_proofs.py
python scripts/check.py
```

Use the repository environment for direct module commands:
`.venv/Scripts/python.exe` on Windows. Scripts select it automatically.
The root runners cover all 66 reviewed challenges; `--set 3` selects this set.
The Set 3 Python entry point defaults to 3.17. Lean remains pinned to
**4.35.0-rc3**, with the standard library and no Mathlib.

| Challenge | Python / C# / Lean | Checked result |
|---|---|---|
| [17: CBC padding oracle](https://cryptopals.com/sets/3/challenges/17) | [Python](../Python/Set3/Solution3_17.py), [C#](../CSharp/Set3/Solution3_17.cs), [Lean](../lean/Solution3_17.lean) | Recover plaintext using only ciphertext, IV and a one-bit validity callback, through both maintained-library and standalone AES/CBC routes |
| [18: AES-CTR](https://cryptopals.com/sets/3/challenges/18) | [Python](../Python/Set3/Solution3_18.py), [C#](../CSharp/Set3/Solution3_18.cs), [Lean](../lean/Solution3_18.lean) | Complete official vector through library and standalone AES routes; little-endian nonce/counter; arbitrary byte offsets |
| [19: Fixed-nonce CTR substitutions](https://cryptopals.com/sets/3/challenges/19) | [Python](../Python/Set3/Solution3_19.py), [C#](../CSharp/Set3/Solution3_19.cs), [Lean](../lean/Solution3_19.lean) | All 40 complete records through both reference and manual scoring/CTR routes, with a disclosed four-byte tail crib |
| [20: Fixed-nonce CTR statistics](https://cryptopals.com/sets/3/challenges/20) | [Python](../Python/Set3/Solution3_20.py), [C#](../CSharp/Set3/Solution3_20.cs), [Lean](../lean/Solution3_20.lean) | All 53 common bytes of all 60 records through reference and manual routes, without cribs |
| [21: MT19937](https://cryptopals.com/sets/3/challenges/21) | [Python](../Python/Set3/Solution3_21.py), [C#](../CSharp/Set3/Solution3_21.cs), [Lean](../lean/Solution3_21.lean) | Standard 2002 initialization and all 624 recurrence positions, with library and explicit-shift byte serialization checked |
| [22: Timestamp seed recovery](https://cryptopals.com/sets/3/challenges/22) | [Python](../Python/Set3/Solution3_22.py), [C#](../CSharp/Set3/Solution3_22.cs), [Lean](../lean/Solution3_22.lean) | Inclusive bounded search returns all matching recent seeds; collisions remain explicit |
| [23: Clone MT19937](https://cryptopals.com/sets/3/challenges/23) | [Python](../Python/Set3/Solution3_23.py), [C#](../CSharp/Set3/Solution3_23.cs), [Lean](../lean/Solution3_23.lean) | Untemper 624 consecutive words and predict the source's continuation through map-based and explicit-loop clone routes |
| [24: MT stream and reset tokens](https://cryptopals.com/sets/3/challenges/24) | [Python](../Python/Set3/Solution3_24.py), [C#](../CSharp/Set3/Solution3_24.cs), [Lean](../lean/Solution3_24.lean) | Recover a 16-bit seed and identify a complete multiword timestamp token |

## Padding oracle: a validity bit reveals plaintext

`PaddingOracleService` owns a fixed private AES key and its message collection.
Each issue chooses a message and a fresh IV. Its validation method returns only
whether CBC decryption has valid padding. Malformed ciphertexts and IVs return
false. The attacker receives this callback and a captured packet; it receives
neither the key nor a plaintext-returning decryption operation.

For a target block `C`, define the unknown intermediate block `I = AES_K^-1(C)`.
A chosen preceding block or IV `V` makes its plaintext `I XOR V`. Recover bytes
right to left, forcing the known tail to the current padding value `p`. A valid
guess gives `I[j] = V[j] XOR p`. Finally XOR the recovered intermediate block
with the **original** preceding ciphertext or IV.

The final byte needs confirmation. A query can accidentally produce `02 02`,
`03 03 03` or another longer padding suffix. After a positive `p = 1` query,
flip the penultimate byte and query again. Real `01` remains valid; every longer
suffix fails. This removes ambiguity independently of the order in which
guesses are tried. The implementation enumerates all 256 guesses for each byte
and requires exactly one confirmed answer. The complete padded plaintext is
recovered before its final padding is removed.

Runtime checks cover all ten official messages, empty messages, binary data,
every padding length, malformed queries, input preservation, and unusable
always-true/always-false oracles. Each block needs 4,096 ordinary trials plus
confirmation queries, bounded by 4,352 total queries. Both languages compare
maintained-library and standalone AES/CBC/padding oracles on shared-key fixtures.
The manual route decodes the official message list without a Base64 library.
The [challenge-text errata](CRYPTOPALS_ERRATA.md) explains why the first
positive padding query cannot be accepted without confirmation.

## CTR: byte layout, offsets and nonce reuse

The counter block is exactly the
[challenge 18 format](https://cryptopals.com/sets/3/challenges/18):

```text
nonce:   8 unsigned bytes, little endian
counter: 8 unsigned bytes, little endian
stream = AES_K(nonce || counter)
C[i]   = P[i] XOR stream[i]
```

CTR accepts arbitrary byte lengths and adds no padding. Encryption and decryption
use the same operation. The optional absolute byte offset makes separately
processed chunks match a continuous stream, including cuts inside a block.
The final counter `2^64 - 1` is supported; a byte range beyond the `2^68` byte
capacity is rejected before counter wrap. C# uses `UInt128` offsets to express
the entire counter range. An empty slice at the endpoint is valid.

This little-endian layout differs from the big-endian counter arrangement in
the NIST CTR examples. The tests use the official Cryptopals vector, independently
constructed AES-ECB counter blocks, every byte cut across 257 bytes, several
nonces and the final counter. Both languages also build the nonce/counter bytes
with explicit shifts, encrypt them with standalone AES-128, manually decode
the official Base64 ciphertext, and compare every result with the library route. The underlying AES primitive has the independent
NIST known-answer coverage described in [Set 1](SET1.md).

For reused keystream `S`:

```text
C_1 XOR C_2 = P_1 XOR P_2
C_1 XOR guessed_P_1 = guessed_S
C_2 XOR guessed_S = guessed_P_2
```

`FixedNonceCtrService` keeps its key and nonce private and restarts CTR at offset
zero for every record. Attackers receive intercepted ciphertext rows only.
A crib propagates to every row at the same byte positions; conflicting cribs
are rejected without changing the existing assumptions.

## Statistical guesses and explicit cribs

Column scoring searches all 256 byte masks with Set 1's reproducible integer
English score. Position zero adds an explicit capitalization prior: +100 for
uppercase ASCII letters, -100 for lowercase letters, zero otherwise. This
breaks the otherwise common initial-case ambiguity. Equal scores choose the
lowest mask byte.

Columns describe the original statistical estimates; crib overrides appear in
the recovered keystream and the separate crib-position list.
The report exposes the number of contributing records and the score margin
between the best two candidates. A margin is a heuristic diagnostic, not a
calibrated probability. Language scoring does not guarantee recovery of
arbitrary short, non-English or binary plaintexts.

Challenge 19's initial statistical result correctly recovers the first 34
bytes of each available record. Only two records reach position 34, and one
reaches position 37. The remaining ambiguous ending is resolved with the
**explicit** crib `(line=37, offset=34, text=b"urn,")`: four bytes inferred from
the provisional text. These are zero-based positions, so this is editor line
38. `DEFAULT_CRIBS` is visible in both implementations; the attacker never
consults the official plaintext file or a secret service field.
The manual route decodes each Base64 record explicitly, encrypts with standalone
AES-CTR, scores all 256 masks per column with a stable two-winner scan, and
XOR-decrypts each row directly. The repository checks its ciphertexts, score
columns, keystream, crib positions and plaintexts against the reference route. The harness
compares the final result with the official dataset afterward.

Challenge 20 follows the
[official common-length reduction](https://cryptopals.com/sets/3/challenges/20). The manual route uses the explicit Base64 decoder, standalone AES-CTR,
per-key score scan and direct row XOR from challenge 19. Both routes agree on
all score columns, the 53-byte keystream and all 60 recovered prefixes.
All rows are truncated to 53 bytes, then transposed into 53 single-byte XOR
problems, each with 60 samples. The ciphertext concatenation is therefore
repeating-key XOR with **known** key length 53. There is no reason to infer
that length with Hamming distance. This statistical example needs no cribs
and reproduces every common plaintext byte. Tails are omitted because the
task's truncation deliberately excludes them.

## MT19937 and the attacks

The generator implements the
[authors' 2002 single-word initialization](https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/emt19937ar.html),
32-bit arithmetic, 624 state words, offset 397, twist constant `0x9908b0df`,
and the four standard tempering steps. It performs the in-place recurrence
one word per draw. After every 624 draws it has visited every state position;
this produces the same sequence as the reference's complete twist batches.

Every seed and state word is unsigned 32-bit. `from_state` / `FromState` requires
exactly 624 words and copies its input. The byte API emits each word in little
endian order and truncates its last word. **Separate byte calls consume whole
words**: a one-byte call discards its word's other three bytes. The stream-cipher
and token helpers each request their complete stream once.

The [reference artifact](../data/mt19937-reference.json) records 10,000-word
SHA-256 vectors for seeds 0, 1, 5489 and `0xffffffff`, with checkpoints across
the first and later twist boundaries. They were generated independently with
NumPy's legacy scalar-seeded `RandomState` and matched against CPython's
MT after injecting NumPy's initialized state. The tests require no NumPy;
they consume the recorded vectors. CPython's ordinary `random.seed` API uses
a different initialization scheme, so equal seed integers alone are not the
correct comparison. Both reviewed languages check the complete independent
vectors.

Timestamp recovery uses a simulated Unix clock and both 40–1000 second delays
from [challenge 22](https://cryptopals.com/sets/3/challenges/22), avoiding sleeps.
The attacker gets one output word and the current observation time. The search
covers `max(0, now-window)` through `now` inclusively, newest first. It reports
all matches because one 32-bit output does not prove that the seed is unique. Lean proves that colliding seeds are both reported and that
no one-output decoder can identify both distinct seeds.
The clock and seed API reject values beyond unsigned 32-bit Unix seconds
rather than silently wrapping at the 2106 boundary.

Untempering reverses each masked left shift and right shift in reverse order.
For a linear shift operation `F`, solve `y = x XOR F(x)` by iteration:

```text
x_0 = y
x_(n+1) = y XOR F(x_n)
```

Each step moves uncertainty another `shift` bits. After enough steps the
remaining shifted term lies outside the 32-bit word and is zero. The Lean
proof uses XOR linearity and this nilpotence directly for arbitrary words
and masks.

The clone reads exactly 624 consecutive complete outputs and predicts the
original generator's **future**, without restarting it. Both languages
compare the concise collection-mapping clone with an explicit 624-word
untempering loop over every tested capture phase. Runtime checks compare
10,000 future words at capture offsets 0, 1, 227, 623, 624 and 1000. The rolling
representation also supports captures that begin inside a reference twist batch.

For challenge 24, `MTStreamService` owns a private 16-bit seed and adds a random
0–255 byte prefix before the chosen plaintext. The attacker infers the known
suffix's stream offset from the ciphertext length and tests seeds **0 through
65535 inclusive**. The concise reference helper returns the first seed matching
all 14 suffix bytes. The handwritten route serializes MT words with explicit
shifts, XORs bytes directly, and returns **every** matching seed. The example
verifies that its candidate set contains only fixture seed 1337; default service
seeds come from operating-system entropy. A matching suffix certifies a candidate,
but a short suffix can collide. The checks construct two different seeds with the
same one-byte stream output and retain both rather than asserting unconditional
seed uniqueness or a universal 2^-128 failure bound.

`ResetTokenService` owns a clock and issues a default 16-byte MT token seeded
from Unix seconds. The reference and explicit-shift detectors compare the entire
token against a recent inclusive window and return every matching timestamp.
They require at least eight token bytes. This is recognition of a weak construction; neither MT
stream encryption nor these tokens provide cryptographic security, as
the [authors caution](https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/emt.html).

## What Lean proves

| Model | General properties and concrete checks |
|---|---|
| 3.17 | Flipping the penultimate byte preserves the last byte, invalidates every valid suffix of length ≥2, and confirms exactly length 1; the correct intermediate-byte guess is present and unique among all 256 guesses; the right-to-left suffix invariant recovers every intermediate byte, and induction recovers every block of any CBC ciphertext and every generated plaintext block |
| 3.18 | Stream involution, length, chunk-offset composition and truncation support; all-byte little-endian nonce/counter layout; all-key AES-derived CTR round trip; every selected counter stays inside capacity |
| 3.19 | Reused-stream cancellation, per-byte and whole-record crib recovery and propagation; exhaustive score optimality and conditional unique-winner recovery |
| 3.20 | Transposition turns each complete ciphertext column into single-byte XOR; a unique score winner recovers the true stream byte; common-width truncation and stream/truncation commutation |
| 3.21 | Concrete all-seed 2002 seed recurrence and state length, rolling history update, output count; reference seed 5489 produces first word 3499211612 by kernel evaluation |
| 3.22 | Exact membership of the clipped inclusive timestamp interval; seed-search soundness and completeness; simulated delay places the true seed in the interval; colliding seeds are both reported and no decoder of one output can identify both |
| 3.23 | Generic masked-shift linearity, nilpotence and inverse iteration; untemper reverses temper for **every** 32-bit word; capture recovery reproduces a rolling history and every future model output |
| 3.24 | All 65,536 seed words are searched; MT stream involution and length; candidate membership is exactly suffix agreement, colliding candidates are both reported, a unique candidate is recovered first; timestamp-token detection soundness and completeness |
| Shared [FiniteSearch](../lean/FiniteSearch.lean) | Candidate membership, exhaustive soundness/completeness and conditional unique first match |

The proofs certify pure Lean models, not the Python interpreter, .NET or
instruction-by-instruction runtime correspondence. The padding-oracle proofs establish the confirmed final-byte query, every
other byte query with a correct recovered suffix, exhaustive search over all
256 candidates, complete 16-byte recovery and induction over every CBC block.
Runtime tests compare the library and manual PKCS#7/AES/CBC oracle routes. The cloning
proof treats the captured words as the current rolling history; the runtime
tests independently validate that 624 observations build that history at
different capture phases. The proofs do not assert MT's maximal period,
statistical language-recovery guarantees or seed uniqueness from every output.

[AuditSet3.lean](../lean/AuditSet3.lean) lists **94** theorem dependencies.
Across Sets 1–3, every public model theorem is registered for audit.
[check_proofs.py](../scripts/check_proofs.py) checks complete audit coverage and
rejects dependencies beyond `propext`, `Classical.choice` and `Quot.sound`.
No admissions, project-added cryptographic axioms or native-evaluation assumptions
are used. [Runner.lean](../lean/Runner.lean) imports all 66 models:

```sh
cd lean
lake build
lake env lean --run Runner.lean 3.23
lake env lean --run Runner.lean --set 3 --all
lake env lean AuditSet3.lean
```

These examples run proof-model fixtures. Complete official file recovery and
runtime attack orchestration run in the Python/C# examples and checks.

## Data, checks and migration corrections

[19.txt](../data/19.txt) is the 40-record
[official challenge 19 list](https://cryptopals.com/sets/3/challenges/19).
[20.txt](../data/20.txt) matches the
[official challenge 20 file](https://cryptopals.com/static/challenge-data/20.txt).
[The manifest](../data/set3-manifest.json) records normalized hashes, sizes
and line counts after allowing CRLF/LF differences only.

[Python checks](../tests/test_set3.py) and [C# checks](../CSharp/Set3/Checks.cs)
cover official data, padding false positives, counter boundaries, random-access
cuts, sparse-column diagnostics, crib conflicts, exact common-prefix recovery,
independent MT vectors, all untemper basis bits, arbitrary masks, unknown clone
phase, inclusive seed 65535, epoch clipping and full reset tokens. Cross-language
checks compare every episode's CLI output and the full JSON report, including
ciphertexts, recovered masks, score margins and 10,000-word continuation hashes.

The migration corrects several misleading legacy behaviors:

- Guess order cannot prevent padding false positives; confirmation is required.
- The MT initializer must fill all 624 words, and the recurrence must update all
  624 positions. The archived code zeroed the last four initialized words and
  stopped the twist loop one word early.
- Cloning must predict the source's continuation; comparing with a restarted
  generator does not demonstrate that.
- The known-plaintext test in challenge 24 must compare the final 14 bytes;
  the archived Python code sliced away those bytes.
- Fixed-nonce CTR language guesses should expose their assumptions and sparse
  tails. The new code replaces challenge-specific infinite n-gram scores with
  ordinary scoring and a disclosed crib, and follows challenge 20's truncation.
