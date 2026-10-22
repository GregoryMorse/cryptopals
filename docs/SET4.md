# Set 4: implementations and proof scope

Challenges 25–32 have individual Python, C# and Lean files, uniform set runners,
private services and callback-only attackers. Shared hash compression, continuation
and timing primitives live within this set. The original files remain in Legacy.

```sh
python -m Python.Set4 4.25
python -m Python.Set4 --all
python -m Python --set 4 --all
dotnet run --project CSharp -- 4.29
dotnet run --project CSharp -- --set 4 --test
dotnet run --project CSharp -- --set 4 --json
python scripts/check_proofs.py
python scripts/check.py
```

For direct Python commands, use the repository environment
(`.venv/Scripts/python.exe` on Windows). Scripts select it automatically.
The root runners cover all **40** reviewed challenges. The Set 4 entry point
defaults to 4.25. Lean is pinned to **4.35.0-rc3**, using its standard library.

| Challenge | Implementations | Checked behavior |
|---|---|---|
| [25: CTR edit](https://cryptopals.com/sets/4/challenges/25) | [Python](../Python/Set4/Solution4_25.py), [C#](../CSharp/Set4/Solution4_25.cs), [Lean](../lean/Solution4_25.lean) | Recover every official plaintext byte through bounded edits |
| [26: CTR bitflipping](https://cryptopals.com/sets/4/challenges/26) | [Python](../Python/Set4/Solution4_26.py), [C#](../CSharp/Set4/Solution4_26.cs), [Lean](../lean/Solution4_26.lean) | One chosen encryption injects the admin marker despite quoting |
| [27: IV equals key](https://cryptopals.com/sets/4/challenges/27) | [Python](../Python/Set4/Solution4_27.py), [C#](../CSharp/Set4/Solution4_27.cs), [Lean](../lean/Solution4_27.lean) | Recover the private key from a receiver error, preserving final padding |
| [28: SHA-1 MAC](https://cryptopals.com/sets/4/challenges/28) | [Python](../Python/Set4/Solution4_28.py), [C#](../CSharp/Set4/Solution4_28.cs), [Lean](../lean/Solution4_28.lean) | Manual SHA-1 and a secret-prefix MAC; independent standard vectors |
| [29: SHA-1 extension](https://cryptopals.com/sets/4/challenges/29) | [Python](../Python/Set4/Solution4_29.py), [C#](../CSharp/Set4/Solution4_29.cs), [Lean](../lean/Solution4_29.lean) | Guess hidden prefix length and produce a verified new message/tag |
| [30: MD4 extension](https://cryptopals.com/sets/4/challenges/30) | [Python](../Python/Set4/Solution4_30.py), [C#](../CSharp/Set4/Solution4_30.cs), [Lean](../lean/Solution4_30.lean) | Manual MD4 with little-endian state and padding, followed by extension |
| [31: HMAC timing](https://cryptopals.com/sets/4/challenges/31) | [Python](../Python/Set4/Solution4_31.py), [C#](../CSharp/Set4/Solution4_31.cs), [Lean](../lean/Solution4_31.lean) | Recover a valid 20-byte tag through the 50 ms comparison model |
| [32: Noisy timing](https://cryptopals.com/sets/4/challenges/32) | [Python](../Python/Set4/Solution4_32.py), [C#](../CSharp/Set4/Solution4_32.cs), [Lean](../lean/Solution4_32.lean) | Randomized paired medians recover the 5 ms model with jitter and outliers |

## CTR edits and bitflipping

`CtrEditService` holds a private AES key and nonce. An edit overwrites a range
inside the captured ciphertext without changing its length. Empty endpoint edits
are valid; negative offsets, extension and invalid AES parameters are rejected.
CTR random access encrypts the replacement at the original absolute byte offset.

For `C = P XOR S`, requesting an all-zero replacement returns `S` in that range.
Thus `C XOR edit(C, 0, zeros) = P`. The attacker also supports bounded chunk sizes,
including cuts inside AES blocks. It receives only ciphertext and an edit callback.
The official file is first decrypted with its supplied ECB key, then re-encrypted
with the service's private CTR key. The reference route uses maintained Base64
and AES; the parallel proof route manually decodes Base64, decrypts ECB with the
standalone AES, performs CTR encryption and edits through the standalone AES,
and XORs every recovered byte explicitly. Both languages check parity on the
complete official file and bounded binary edits at cuts inside AES blocks. The
recovered raw file includes its four original PKCS#7 bytes; the complete SHA-256
matches Set 1's plaintext.

`CtrCommentService` quotes semicolon and equals sign before encrypting.
A known string of twelve `A` bytes allows injecting `;admin=true;` using
`ciphertext[i] XOR known[i] XOR desired[i]`. The attack makes one encryption query
and changes exactly those twelve ciphertext bytes at the known prefix offset.
Both languages retain the concise reference route and check a handwritten route
with explicit quoting, standalone AES-CTR, bytewise delta construction, and
manual marker scanning. The routes produce identical ciphertexts for seeded
fixtures, including direct quoted input and forged input. CTR accepts arbitrary
byte lengths and adds no padding.

## Recovering an IV reused as a key

The sender accepts ASCII plaintext and applies explicit PKCS#7 padding. The
receiver decrypts, validates padding, then deliberately exposes plaintext through
`PlaintextLeakError` / `PlaintextLeakException` if any byte has its high bit set.
The attacker receives an encryption callback and this validation callback.

Request 64 known bytes, obtaining at least five blocks. Submit:

```text
C1 || delta || C1 || original penultimate block || original final block

P1 = AES_K^-1(C1) XOR K
P3 = AES_K^-1(C1) XOR delta
K  = P1 XOR P3 XOR delta
```

Keeping the final ciphertext pair preserves the original final plaintext block,
so the forged message has valid padding even when padding is checked first.
The reference sender and receiver use the maintained AES implementation. Their
manual counterparts use standalone AES-CBC and explicit PKCS#7 padding and
validation; the manual attacker reconstructs each key byte by direct XOR.
Python and C# check that both routes recover the same key across zero, all-ones,
ascending and ASCII keys, and that their ciphertexts agree.

Try a zero delta first. If that causes no plaintext error, retry with sixteen
`0x80` bytes. The third block's high bits invert, guaranteeing an error on at
least one attempt for an honest challenge receiver. One encryption query and
at most two validation queries recover the key without reading a service field.

## Hashes, padding and length extension

[hashes.py](../Python/Set4/hashes.py) and [Hashes.cs](../CSharp/Set4/Hashes.cs)
implement SHA-1 and MD4 compression, incremental buffering, copying and
nonmutating digest finalization. Continuation accepts an explicitly supplied
public state and a processed byte count aligned to 64 bytes. State lengths,
word ranges and digest lengths are checked.

SHA-1 follows [RFC 3174](https://www.rfc-editor.org/info/rfc3174/) and
[FIPS 180-4](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf).
MD4 follows [RFC 1320](https://www.rfc-editor.org/info/rfc1320/).
All additions are modulo `2^32`. SHA-1 packs digest/message words and its
64-bit bit count in big endian; MD4 uses little endian. Padding is:

```text
0x80 || zero bytes || uint64(total_original_bytes * 8)

zero_count = (-total_original_bytes - 9) mod 64
```

The accepted message count is `0 ≤ length < 2^61` bytes. Residues 56–63 need a
second padding block. In particular, 55 input bytes need nine padding bytes,
while 56 need 72. The counter includes the secret prefix and every already
processed block. Platform cryptographic APIs are used only as independent references
and for constant-time comparisons, never for the reviewed compression.
For challenge 28, a second SHA-1 route explicitly packs and unpacks each word,
constructs the length trailer with shifts, runs all 80 rounds, and serializes
the digest without native endian helpers. Python and C# compare it against the
existing handwritten hash and independent standard vectors, including the
million-byte SHA-1 example. The MAC service also checks tags through the
manual route. The [challenge-text errata](CRYPTOPALS_ERRATA.md) distinguishes
ordinary tamper rejection from the length-extension forgery in challenge 29.

`SecretPrefixMacService` signs `Hash(key || message)`. The extension attacker gets
a public message/tag, a suffix, a list of possible key lengths, and a Boolean
verification callback. For each guess it appends the correct glue padding,
decodes the observed tag as the chaining state, resumes at the guessed padded
count, and accepts only a verifier-approved forgery. For SHA-1, the manual route
constructs padding and parses the five chaining words through explicit shifts,
then runs standalone compression from that state. MD4 has a parallel manual
route with little-endian words and bit count, explicit 48-step compression and
public-state continuation. Both languages compare complete forged messages,
tags and key-length guesses with their reference routes at every tested padding
boundary. Default guesses are 0–128
inclusive; callers can supply a different bounded collection.

The one-bit tamper check in challenge 28 does not establish MAC security.
Challenges 29–30 explicitly break this construction. HMAC provides the negative
control: these extensions are rejected. MD4 is a historical algorithm;
[RFC 6150](https://www.rfc-editor.org/info/rfc6150/) moved it to Historic status.

## Timing: fast checks and real HTTP

HMAC-SHA1 follows [RFC 2104](https://www.rfc-editor.org/info/rfc2104/):
hash keys longer than 64 bytes, zero-pad the normalized key, XOR with `0x36` and
`0x5c`, and apply the two SHA-1 passes. The alternate HMAC route pads and XORs
explicitly and invokes the manual SHA-1 digest for both passes. Its virtual
receiver also uses that route. Tests include all seven SHA-1 cases from
[RFC 2202](https://www.rfc-editor.org/info/rfc2202/) and platform HMAC comparisons.

`HmacTimingService` authenticates the UTF-8 `file` argument string. It holds its
key privately and caches expected tags. The insecure comparison rejects lengths
other than 20 bytes, exits at the first differing byte, and waits after each
matching byte. The attacker gets only acceptance and elapsed microseconds.
Recovered output is a valid MAC, not the HMAC key.

The default examples use a virtual clock: the same service comparison calls
increment elapsed time instead of sleeping. Challenge 31 uses one measurement
per candidate. Its manual attacker scans all 256 candidates for each byte and
chooses the longest prefix delay. Under ideal positive delay this is
deterministic; real HTTP scheduling has no universal 2^-128 guarantee.
Challenge 32 uses 65 samples per candidate, randomized order, paired controls
that toggle the current byte's high bit, and the median of the differences.
The alternate route uses manual HMAC-SHA1 and an explicit insertion-sort median;
Python and C# compare recovered tags across several seeded noisy fixtures. This cancels the common prefix delay and suppresses occasional
outliers. The fixture has uniform jitter of ±4 ms, occasional +40 ms outliers,
and a baseline drifting by 3 µs per query. A single-sample attack fails on the
same 5 ms fixture. Every attack requires a final positive verification response;
bounded retries use three times as many samples.

Both languages also implement the real, deliberately vulnerable localhost
endpoint required by the challenge. Launch it explicitly in one terminal and
the client in another:

```sh
# Python: challenge 31
python -m Python.Set4.Solution4_31 serve --port 9000
python -m Python.Set4.Solution4_31 attack http://127.0.0.1:9000

# Python: challenge 32
python -m Python.Set4.Solution4_32 serve --port 9000
python -m Python.Set4.Solution4_32 attack http://127.0.0.1:9000 --samples 9

# C#: either delay
dotnet run --project CSharp -- --timing-server --port 9000 --delay-ms 5
dotnet run --project CSharp -- --timing-attack http://127.0.0.1:9000 --samples 9
```

Server binding and the supplied attack transports are limited to localhost.
The route is `/test?file=foo&signature=<40 hex characters>`. Valid tags return 200,
invalid tags 500, malformed queries 400, and unknown routes 404. The Python server
uses its standard library; C# uses the installed ASP.NET Core shared framework
without additional NuGet packages. Ctrl+C stops a manually launched server.

Real attacks can take many minutes or hours because each request waits for
every already matched prefix byte. Nine samples are a starting point for the
5 ms HTTP demonstration; increase the odd sample count if final verification
fails. The default 65-sample model is deliberately inexpensive because it does
not sleep. Wall-clock HTTP recovery depends on scheduling and transport noise;
the automated checks verify the endpoints and perform complete recovery through
the virtual comparison service. They do not claim a complete wall-clock attack.

## What Lean proves

The shared [Merkle–Damgård model](../lean/MerkleDamgard.lean) defines byte padding,
64-byte packing and generic compression folds. It proves padding size and
alignment for every natural byte count, the critical 55/56 boundaries, endian
examples, packing across an aligned concatenation, and continuation for the
actual forged byte sequence. Runtime APIs additionally enforce the 64-bit
length-field limit; the generic proof does not claim lengths beyond it are valid.

| Model | Kernel-checked scope |
|---|---|
| 4.25 | Zero edits recover arbitrary byte lists at arbitrary offsets, including actual AES-derived streams; chunks preserve stream alignment |
| 4.26 | Arbitrary chosen bytes decrypt correctly after same-position deltas; quoting removes metacharacters; other positions remain unchanged |
| 4.27 | Actual AES-CBC first/third-block equations recover every key; the retained final pair preserves final plaintext; a high-bit flip forces an ASCII error |
| 4.28 | Concrete 80-round SHA-1 compression and `abc` vector; prefix-MAC definition and continuation; a concrete keyed tamper changes the tag |
| 4.29 | Actual secret-prefix byte-level extension equality, aligned processed count, candidate-search completeness and accepted returned guesses |
| 4.30 | Concrete 48-step MD4 compression and `abc` vector; actual secret-prefix byte-level extension equality with little-endian padding; a concrete keyed tamper changes the tag |
| 4.31 | Concrete HMAC with the RFC 2202 Jefe vector; normalized keys fit the block; matching-prefix bounds and equality; positive delay makes the correct next byte the unique maximal candidate |
| 4.32 | For the virtual 1,025-pair, one-pass route, the actual 192-bit sampler, shuffled score-append loop, median selection, exact verifier branches, and sampler exhaustion give total failure probability below `2^-128` under independent uniform OS words |

The formal models are pure Lean programs. Python/C# correspondence is
algorithmic and checked by branch traces; compiler, runtime and network-clock
behavior are outside this proof. Hash continuation starts from the correctly
decoded public state; runtime endian/serialization checks cover that decoding.
The statistical route in [`Solution4_32.py`](../Python/Set4/Solution4_32.py)
and [`Solution4_32.cs`](../CSharp/Set4/Solution4_32.cs) uses 1,025 paired
samples and one pass. Its [source-shaped Lean proof](../lean/Timing32SourceScoreFold.lean)
establishes total wrong-answer or no-answer probability below `2^-128` for
the specified virtual jitter/outlier law, conditional on independent uniform
192-bit OS words. The proof covers the bounded sampler, shuffled candidate
visits, score appends, medians, exact early/final verifier and exhaustion.
The seeded fixture and real HTTP scheduling have different noise sources;
this probability bound does not apply to them.

[AuditSet4.lean](../lean/AuditSet4.lean) audits **64** new public theorems.
Across Sets 1–4, every named public theorem has audit coverage.
[scripts/check_proofs.py](../scripts/check_proofs.py) permits only Lean's
standard foundational axioms (`propext`, `Classical.choice` and `Quot.sound`).
There are no admissions, custom cryptographic axioms or native-evaluation proofs.

```sh
cd lean
lake build
lake env lean --run Runner.lean --set 4 --all
lake env lean AuditSet4.lean
```

## Reference data and verification

[25.txt](../data/25.txt) matches the official challenge file after CRLF/LF
normalization; [the manifest](../data/set4-manifest.json) records its verified
hash, size and line count. [hash-reference.json](../data/hash-reference.json)
records independent SHA-1 and OpenSSL MD4 vectors for binary lengths around
55, 56, 63, 64, 119 and 120 bytes, with tool/specification provenance.
OpenSSL is needed only to regenerate these reference values.

[Python checks](../tests/test_set4.py) and [C# checks](../CSharp/Set4/Checks.cs)
exercise complete official recovery, bounded binary edits, exact changed bytes,
receiver-error retries, incremental hash cuts, nonmutating digests, all padding
residues, standard hash/HMAC vectors, hidden key lengths, HMAC rejection, timing
prefix delays, noise, final verification, and temporary HTTP endpoints.
Cross-language checks compare every CLI episode and the full JSON report.

Migration corrections include eliminating hidden-key knowledge from the archived
length-extension and IV=key demonstrations, fixing MD4's two-block padding
boundary, removing unnecessary CTR padding, and replacing timing routines that
always returned failure with verified tag recovery.
