# Cryptopals: solutions, proofs, and narrated Manim films

The repository contains Python and C# routes and Lean **4.35.0-rc3** work for
all **66 challenges in Sets 1–8**. **Full formal closure is still open:** 64
challenge results are accepted on their stated Lean domains and source laws;
47 and 48 lack complete result acceptance. Challenge 66 has scoped conditional
acceptance. The final source, research and
combined-build audit also remains open, and Challenge 56 depends on an
explicit unproved RC4 population hypothesis. See the [live closure ledger](docs/CURRENT_STATUS.md)
for the exact remaining work. See the implementations and proof scope for
[Set 1](docs/SET1.md), [Set 2](docs/SET2.md), [Set 3](docs/SET3.md),
[Set 4](docs/SET4.md), [Set 5](docs/SET5.md), [Set 6](docs/SET6.md) and
[Set 7](docs/SET7.md), and [Set 8](docs/SET8.md). Challenge-text corrections
are tracked separately in the [Cryptopals errata ledger](docs/CRYPTOPALS_ERRATA.md).
The [research paper register](docs/RESEARCH_PAPERS.md) maps all 66 challenges
to their required paper sections, extensions, proof gaps and probability obligations.
Challenges 1.1 and 1.2 also have 8:24 and 15:52 animation templates and a local
speech-driven narration studio. The original C# solutions for all 66 challenges
and the Python work in progress are preserved in Legacy folders.

**Start here:** [Video production workflow](docs/VIDEO_WORKFLOW.md) |
[Python](Python/Set1/Solution1_1.py) | [C#](CSharp/Set1/Solution1_1.cs) |
[Lean](lean/Solution1_1.lean) | [Script and metadata](VideoPlan/Video1_1.py)

```sh
python scripts/film.py start
```

On Windows you can also run `.\scripts\film.cmd start`. The launcher
uses the repository's `.venv` automatically and needs no shell activation.
Choose a video in the studio's plan dropdown; switching keeps the same server.
Use `python scripts/film.py stop` (or `.\scripts\film.cmd stop`) to stop it.
`start` replaces an existing instance on port 8765; `studio` remains an alias.
Python entry points also work on Linux/macOS with the platform prerequisites installed.
Use `python scripts/setup.py --manimext ../manimext` for a fresh environment
with a separately managed checkout of the video tool. The default tool path
is the ignored local `./manimext` directory.

The studio records naturally at your pace. Browser speech recognition or Deepgram
tracks the script, updates the teleprompter, and triggers animation reveals.
Whisper through OpenRouter refines final visual timing and provides a listening
review. Credentials can live in the gitignored `.env`; see
[studio workflow](docs/VIDEO_WORKFLOW.md). Stop adds one second of grace.
After saving or loading a take, click **Prepare YouTube package**. A new window on the same port 8765 shows 4K MP4 export progress while you pose for the thumbnail. Capture instantly or after three seconds; drag the camera layer and its corners to move and resize it. The package includes script-derived SRT captions and copy-ready YouTube fields. The portable CLI remains available as `python scripts/film.py deliver 1.1`.

**Author:** Gregory Morse | [GitHub](https://github.com/GregoryMorse)

---

Challenge 2 has a complete **15:52** animation template: animated byte columns, all 18 vector
bytes, large Python/C#/Lean source pages, verified terminal results, and the
bitwise foundations from the original animation. See
[the plan](VideoPlan/Video1_2.py) and [teaching notes / errata](docs/CHALLENGE1_2.md).
Start with `python scripts/film.py start`, then choose 1.2 in the plan dropdown. The preview is 720p;
the animation master is 4K/60. Natural narration determines the final duration.

Challenge-specific scenes live in `VideoPlan`; `manimext` accepts any plan file
and derives publishing filenames, programs and branding from that plan.
The `manimext/` and `humanizer/` directories are separate projects, ignored
in this repository. Video plans and episode metadata stay here. Removing the
tool directories from Git tracking preserves their local files and earlier
history. The [handoff notes](docs/HANDOFF.md) record the unfinished work.
The first published episode is [Hex to Base64](https://www.youtube.com/watch?v=T0Yp43G-2Ug).

## Table of Contents

- [About](#about)
- [Project Structure](#project-structure)
- [Building and Running](#building-and-running)
- [Dependencies](#dependencies)
- [Set 1 — Basics](#set-1--basics)
- [Set 2 — Block Crypto](#set-2--block-crypto)
- [Set 3 — Block & Stream Crypto](#set-3--block--stream-crypto)
- [Set 4 — Stream Crypto and Randomness](#set-4--stream-crypto-and-randomness)
- [Set 5 — Diffie-Hellman and Friends](#set-5--diffie-hellman-and-friends)
- [Set 6 — RSA and DSA](#set-6--rsa-and-dsa)
- [Set 7 — Hashes](#set-7--hashes)
- [Set 8 — Abstract Algebra](#set-8--abstract-algebra)

---

## About

The [Cryptopals Crypto Challenges](https://cryptopals.com/) are a set of practical cryptography exercises created by the security team at Cryptography Services (NCC Group / Matasano). They build from basic encoding through to cutting-edge attacks on real-world cryptographic systems. Each solution here is a self-contained, verified C# implementation backed by automated pass/fail assertions against the provided test vectors.

The reviewed runners cover challenges 1–66. Python AES uses the pinned
cryptography package; C# uses .NET's AES API. CBC is implemented by hand over
the shared ECB primitive. Sets 8 and 9 remain in Legacy. Ciphertexts,
frequency tables and verified dataset manifests are in data/.

---

## Project Structure

```text
cryptopals/
|-- CSharp/Set1/Solution1_1.cs ... Solution1_8.cs
|-- CSharp/Set1/Runner.cs, Checks.cs # Uniform set catalog, checks and reports
|-- CSharp/Set2/Solution2_9.cs ... Solution2_16.cs
|-- CSharp/Set2/Runner.cs, Checks.cs
|-- CSharp/Set3/Solution3_17.cs ... Solution3_24.cs
|-- CSharp/Set3/Runner.cs, Checks.cs
|-- CSharp/Set4/Solution4_25.cs ... Solution4_32.cs
|-- CSharp/Set4/Runner.cs, Checks.cs, Hashes.cs, Timing.cs
|-- CSharp/Set5/Solution5_33.cs ... Solution5_40.cs
|-- CSharp/Set5/Runner.cs, Checks.cs, Arithmetic.cs
|-- CSharp/Set6/Solution6_41.cs ... Solution6_48.cs
|-- CSharp/Set6/Runner.cs, Checks.cs, Rsa.cs, Dsa.cs, Bleichenbacher.cs
|-- CSharp/Set7/Solution7_49.cs ... Solution7_56.cs
|-- CSharp/Set8/Solution8_57.cs ... Solution8_66.cs
|-- CSharp/Set7/Runner.cs, Checks.cs, ToyHash.cs, Md4CollisionEngine.cs
|-- CSharp/Runner.cs               # Reviewed-set dispatch
|-- CSharp/Shared/Data.cs, Shared/Entropy.cs # Dataset access and entropy
|-- CSharp/Program.cs               # Thin executable entry point
|-- CSharp/Legacy/                  # Original solutions for all challenges
|-- Python/Set1/Solution1_1.py ... Solution1_8.py
|-- Python/Set2/Solution2_9.py ... Solution2_16.py
|-- Python/Set3/Solution3_17.py ... Solution3_24.py
|-- Python/Set4/Solution4_25.py ... Solution4_32.py
|-- Python/Set4/hashes.py, extension.py, timing.py, timing_http.py
|-- Python/Set5/Solution5_33.py ... Solution5_40.py, arithmetic.py
|-- Python/Set6/Solution6_41.py ... Solution6_48.py, rsa.py, dsa.py, bleichenbacher.py
|-- Python/Set7/Solution7_49.py ... Solution7_56.py, toy_hash.py, md4_collision.py
|-- Python/Set8/Solution8_57.py ... Solution8_66.py, elliptic_curve.py, gf128.py
|-- Python/runner.py, data.py, entropy.py # Shared dispatch, data and entropy
|-- Python/Legacy/                  # Existing sets, split as we review them
|-- lean/Hex.lean                   # Shared strict decoder
|-- lean/Solution1_1.lean ... Solution1_8.lean
|-- lean/Solution2_9.lean ... Solution2_16.lean
|-- lean/Solution3_17.lean ... Solution3_24.lean
|-- lean/Solution4_25.lean ... Solution4_32.lean
|-- lean/Solution5_33.lean ... Solution5_40.lean
|-- lean/Solution6_41.lean ... Solution6_48.lean
|-- lean/Solution7_49.lean ... Solution7_56.lean, Reliability.lean
|-- lean/Solution8_57.lean ... Solution8_66.lean
|-- lean/DSAAlgebra.lean, PaddingIntervals.lean
|-- lean/ModularArithmetic.lean, IntegerRoots.lean
|-- lean/MerkleDamgard.lean
|-- lean/FiniteSearch.lean          # Bounded exhaustive search
|-- lean/Search.lean, AESLinear.lean, AES.lean
|-- lean/Runner.lean               # Uniform model examples for all reviewed sets
|-- lean/AuditSet1.lean ... AuditSet7.lean # Complete theorem audits
|-- VideoPlan/Video1_1.py, Video1_2.py
|-- VideoPlan/Scenes1_1.py, Scenes1_2.py
|-- VideoPlan/Examples1_2.py, Speech1_2.py, legacy/manim_2019.py
|-- manimext/                       # Ignored local checkout of a separate project
|-- vendor/manim/                   # Official pinned upstream submodule
|-- data/                          # Challenge ciphertexts and frequency tables
|-- scripts/                       # Portable setup, checks, and film commands
|-- tests/
|-- docs/VIDEO_WORKFLOW.md, CHALLENGE1_2.md, SET1.md ... SET8.md
|-- docs/RELIABILITY.md, MD4_ERRATA.md, CRYPTOPALS_ERRATA.md
|-- Cryptopals.sln
|-- outputs/                       # Ignored renders, private takes, delivery files
```

Existing Tex/ and videos/ caches are preserved. They are historical assets; new
renders and recordings go under outputs/.

## Building and Running

For any reviewed challenge in Sets 1–8:

```sh
python -m Python 1.1
python -m Python 2.13
python -m Python 3.23
python -m Python 4.29
python -m Python --all
python -m Python.Set2 --all
python -m Python.Set3 --all
python -m Python.Set4 --all
python -m Python.Set5 --all
python -m Python.Set6 --all
python -m Python.Set7 --all
python -m Python.Set8 --all
dotnet run --project CSharp -- 2.13
dotnet run --project CSharp -- --all
dotnet run --project CSharp -- --set 2 --test
dotnet run --project CSharp -- --set 3 --test
dotnet run --project CSharp -- --set 4 --test
dotnet run --project CSharp -- --set 6 --test
dotnet run --project CSharp -- --set 7 --test
dotnet run --project CSharp -- --set 8 --test
python scripts/check.py
python scripts/film.py render 1.1 --quality low
python scripts/film.py studio
```

See [the workflow](docs/VIDEO_WORKFLOW.md) for setup, proof checking, manual
pronunciation review, transcripts and final export. The rendering dependency is
Manim Community 0.21.0, installed from vendor/manim. Local extensions do not alter
upstream source. Python development dependencies are in pyproject.toml; the
verified Windows environment is captured in requirements-video.lock.txt.

For the legacy C# code, open Cryptopals.sln in Visual Studio or build:

```powershell
msbuild CSharp\Legacy\Cryptopals.csproj /p:Configuration=Release
CSharp\Legacy\bin\Release\Cryptopals.exe
```

This requires the .NET Framework 4.7.2 targeting pack and the original NuGet
packages. Legacy data files are copied beside the executable. Edit its Main
method to select challenge sets. The new .NET 10 runner is independent.

---

## Dependencies

The following dependencies belong to the legacy .NET Framework project.

| Package | Version | Purpose |
|---------|---------|---------|
| [`Security.Cryptography`](https://github.com/MicrosoftArchive/clrsecurity) | 1.7.2 | CLR Security — AES-GCM support |
| [`System.Security.Cryptography.Primitives`](https://www.nuget.org/packages/System.Security.Cryptography.Primitives/) | 4.3.0 | Cryptographic primitive base types |
| `System.Numerics` | (built-in) | `BigInteger` for RSA, DH, and ECC arithmetic |

---

## Set 1 — Basics

> Challenges 1–8. Foundations of encoding, XOR ciphers, and AES.

### 1.1 — Convert Hex to Base64

Hex encodes bytes 0x00–0xFF using characters `0-9, A-F` in big-endian order. Base64 encodes using `A-Z, a-z, 0-9, +, /` with `=` padding to the nearest 3 bytes. The conversion treats the input as a continuous bit stream, reading 6 bits at a time and mapping each group (0–63) to one of the 64 Base64 characters (26+26+10+2 = 2⁶ = 64 values).

### 1.2 — Fixed XOR

XOR truth table: `0^0=0, 0^1=1, 1^0=1, 1^1=0` — "one or the other but not both". Key identities: `a^0=a` and `a^1=~a`. Fixed XOR operates on two equal-length byte arrays bit-by-bit.

### 1.3 — Single-Byte XOR Cipher

To break a single-byte XOR cipher on natural-language text, score each candidate key byte (0x00–0xFF) using English letter frequency data:

```
a–z: .082, .015, .028, .043, .127, .022, .020, .061, .070, .002, .008, .040, .024,
     .067, .075, .019, .001, .060, .063, .091, .028, .010, .023, .001, .020, .001
```

`RSTLNE` are famously the most common letters. The reviewed implementation uses reproducible integer log scores for letters, space and other byte classes. It searches all 256 keys and selects the maximal score, with the lowest key breaking ties. Recovering the original key depends on the language heuristic.

### 1.4 — Detect Single-Character XOR

Apply the single-byte XOR scoring from Challenge 1.3 to every line of a multi-line file. Track the best score and corresponding key per line, then compare exact mean scores per byte. Earlier lines break ties. Only that line's plaintext is recovered using the best key.

### 1.5 — Implement Repeating-Key XOR

A repeating-key XOR simply tiles the key over and over against an arbitrary-length message, XORing each message byte with the corresponding key byte modulo the key length.

### 1.6 — Break Repeating-Key XOR

Use the **Hamming distance** (number of differing bits) between all unordered pairs of up to eight complete key-sized blocks to rank likely key lengths. The key size with the smallest normalised Hamming distance is the most likely candidate. Try the best eight key sizes. Treat every Nth byte (for N = key length) as a single-byte XOR problem, solve each column, and rank the resulting complete plaintexts.

### 1.7 — AES in ECB Mode

AES (Advanced Encryption Standard) in ECB (Electronic Codebook) mode decrypts by passing the key and ciphertext directly to a standard AES library. ECB processes each 16-byte block independently. The working ECB implementation is reused as a building block throughout all subsequent AES challenges.

### 1.8 — Detect AES in ECB Mode

ECB mode produces identical output blocks for identical input blocks. Detection works by scanning ciphertext for any repeated 16-byte blocks — their presence is a strong indicator of ECB mode. The reviewed detector counts exact equal-block pairs, including nonadjacent repeats. It establishes repetition; ECB can also encrypt distinct plaintext blocks without producing repeats.

---

## Set 2 — Block Crypto

> Challenges 9–16. Padding, CBC mode, and oracle attacks on block ciphers.

All eight are migrated and have Lean models; see
[Set 2 implementations, contracts and proof scope](docs/SET2.md).

### 2.9 — Implement PKCS#7 Padding

PKCS#7 padding extends a message to a multiple of the block size (16 bytes) by appending `n` bytes each with value `n`, where `n = 16 - (len % 16)`. When the message is already block-aligned, a full padding block of sixteen `0x10` bytes is appended. This determinism ensures padding can always be unambiguously added and removed.

### 2.10 — Implement CBC Mode

AES-CBC (Cipher Block Chaining) encrypts by XORing each plaintext block with the previous ciphertext block (or the IV for the first block) before AES-ECB encryption. Decryption reverses this: AES-ECB decrypt each block, then XOR with the previous ciphertext block.

### 2.11 — An ECB/CBC Detection Oracle

Submitting 64 identical bytes guarantees three complete identical probe blocks
behind the oracle's 5–10 byte prefix. ECB preserves those repeats. Their presence
is strong evidence for ECB in this randomized experiment; CBC repetition is
possible, as the Lean counterexample demonstrates.

### 2.12 — Byte-at-a-Time ECB Decryption (Simple)

Given an AES-ECB oracle that appends an unknown secret suffix to attacker-controlled input:

1. Determine the block size by incrementally lengthening the input until the output length jumps — the jump size is the block length.
2. Build a dictionary of all 256 possible last bytes of a controlled 15-byte prefix block.
3. Query the oracle with 15 bytes; the first ciphertext block matches the encryption of exactly one candidate block, revealing the first secret byte.
4. Slide the window forward one byte at a time, using previously recovered bytes to populate the dictionary, until the exact inferred suffix length is recovered.

The reviewed attack batches all 256 candidate blocks into one encryption query,
then uses one target query per byte. It recovers arbitrary binary suffixes.

### 2.13 — ECB Cut-and-Paste

ECB's deterministic, block-independent nature allows forging a ciphertext by splicing blocks from different oracle queries. By crafting email addresses that push the target field (`role=admin\x0b\x0b...`) to a block boundary in one query and aligning the prefix of the target profile in another, the admin block can be grafted onto a legitimate-looking profile ciphertext to produce a forged `role=admin` token.

### 2.14 — Byte-at-a-Time ECB Decryption (Harder)

Extends Challenge 2.12 to an unknown fixed prefix. Try each alignment offset
with three repeated marker blocks, then repeat the query with a different
marker. Three equal blocks at the same index whose value changes between
queries identify the controlled region without confusing repeated secret data
for the probe. Align and remove the prefix blocks, then reuse the suffix attacker.

### 2.15 — PKCS#7 Padding Validation

Validate PKCS#7 padding by reading the last byte value `n` and confirming the final `n` bytes all equal `n`. If validation fails, throw an exception. Valid examples: `01` is always valid; `02 02` is valid; a full trailing block of sixteen `10` bytes is valid. Correct validation is the prerequisite for padding oracle attacks.

### 2.16 — CBC Bitflipping Attacks

CBC decryption XORs each decrypted block with the previous ciphertext block. An attacker who controls a ciphertext block can flip specific bits in the *next* plaintext block. To inject `;admin=true;` into a cookie string, XOR the corresponding bytes of the preceding ciphertext block with `(known_plaintext_byte XOR desired_plaintext_byte)`. The modified block decrypts as garbage but the following block contains the injected payload.

---

## Set 3 — Block & Stream Crypto

> Challenges 17–24. Padding oracles, CTR nonce reuse and MT19937 attacks.

All eight are migrated and have Lean models. See
[Set 3 implementations, proof scope and migration corrections](docs/SET3.md).

### 3.17 — The CBC Padding Oracle

A chosen preceding ciphertext block or IV lets a one-bit padding-validity leak
reveal the target block's AES intermediate bytes. Recover right to left, then
XOR with the original preceding block. Confirm `01` by flipping the penultimate
byte so accidental longer padding is rejected.

### 3.18 — Implement CTR

Encrypt the 8-byte little-endian nonce followed by an 8-byte little-endian
counter, then XOR the resulting stream with the data. No padding is needed.
Encryption and decryption are identical; absolute byte offsets preserve chunk
alignment, and the implementation rejects counter wrap.

### 3.19 — Break Fixed-Nonce CTR Using Substitutions

Reusing a nonce reuses the stream. Rank every ciphertext column, inspect sparse
tails, and propagate explicit plaintext cribs to all records. The reviewed
example recovers all 40 records with one disclosed four-byte tail crib.

### 3.20 — Break Fixed-Nonce CTR Statistically

Truncate all 60 records to their 53-byte common width and transpose into
single-byte XOR columns. Their concatenation is repeating-key XOR with a known
key length. The reviewed statistical solution recovers every common byte
without cribs.

### 3.21 — MT19937

Implement the standard 2002 initialization, all 624 recurrence positions and
32-bit tempering. Both languages match four independent 10,000-word reference
vectors, including checkpoints across twist boundaries.

### 3.22 — Crack an MT19937 Seed

Simulate both delays, then search a clipped inclusive recent timestamp window
for every seed producing the observed first word. A match establishes a
candidate; collisions are retained rather than assuming uniqueness.

### 3.23 — Clone an MT19937 RNG

Untemper 624 consecutive complete outputs. The clone predicts the source's
continuation without restarting it; tests cover capture positions inside and
across twist batches. Lean proves untemper reverses temper for every 32-bit word
using shift linearity and nilpotence.

### 3.24 — Create the MT19937 Stream Cipher and Break It

Emit little-endian MT words as a byte stream, then exhaustively search all
16-bit seeds using the known final 14 bytes. Seed 65535 is included. A separate
reset-token issuer uses Unix seconds; its detector compares the entire
multiword token against a bounded recent window.

---

## Set 4 — Stream Crypto and Randomness

> Challenges 25–32. CTR edits, CBC IV=Key, SHA-1/MD4 keyed MACs, and timing attacks.

All eight challenges have individual Python, C# and Lean files. See
[Set 4 implementations, proof scope and localhost timing commands](docs/SET4.md).

### 4.25 — Break "Random Access Read/Write" AES CTR

A CTR edit oracle allows replacing a range of plaintext bytes and returning the new ciphertext. XOR the original ciphertext with the result of editing the same range with all-zero bytes to cancel the keystream and recover the plaintext: `plaintext = original_ciphertext XOR edit(0, len, zeroes)`.

### 4.26 — CTR Bitflipping

CTR XORs a stream with plaintext at the same byte positions. Encrypt twelve known `A` bytes, then modify their ciphertext positions with `ciphertext XOR known XOR desired` to inject `;admin=true;`. The service quotes direct input, but the attacker bypasses quoting through one encryption query and twelve precise byte changes.

### 4.27 — Recover the Key from CBC with IV=Key

The receiver deliberately exposes decrypted plaintext through its non-ASCII error. Submit `C1 || delta || C1 || original final two blocks`. Then `P1 = AES_K^-1(C1) XOR K`, `P3 = AES_K^-1(C1) XOR delta`, so `K = P1 XOR P3 XOR delta`. Retaining the final pair preserves valid padding. If a zero delta causes no error, retry with sixteen `0x80` bytes; the third block's high bits invert, guaranteeing a leak within two validation queries.

### 4.28 — Implement a SHA-1 Keyed MAC

A custom SHA-1 implementation built from scratch following the FIPS specification.

**Initialisation:** `h0=0x67452301, h1=0xEFCDAB89, h2=0x98BADCFE, h3=0x10325476, h4=0xC3D2E1F0`

**Pre-processing:** Append `0x80`, zero-pad to 448 bits mod 512, then append the 64-bit big-endian message length.

**Compression function (per 512-bit chunk, i = 0..79):**

```
if  0 ≤ i ≤ 19:  f = (b AND c) OR (NOT b AND d);     k = 0x5A827999
if 20 ≤ i ≤ 39:  f = b XOR c XOR d;                  k = 0x6ED9EBA1
if 40 ≤ i ≤ 59:  f = (b AND c) OR (b AND d) OR (c AND d);  k = 0x8F1BBCDC
if 60 ≤ i ≤ 79:  f = b XOR c XOR d;                  k = 0xCA62C1D6
temp = (a <<< 5) + f + e + k + w[i]
e=d; d=c; c=(b<<<30); b=a; a=temp
```

The challenge prefix MAC is `SHA1(key || message)`. Ordinary tampering fails its check, but the construction remains vulnerable to the length extension demonstrated next.

### 4.29 — Break a SHA-1 Keyed MAC Using Length Extension

SHA-1 processes data in 64-byte blocks and its output *is* the intermediate compression state. A length extension attack initialises a new SHA-1 context with the hash output as the starting state and a faked message length of `len(key) + len(original_message) + len(glue_padding)`. Hashing additional data from this state produces a valid forged MAC without knowing the key:

```
observedTag = SHA1(key || msg)
forgedMessage = msg || glue_padding(guessed_key_length + len(msg)) || extension
forgedTag = SHA1_resume(observedTag, guessed_padded_byte_count, extension)
```

### 4.30 — Break an MD4 Keyed MAC Using Length Extension

MD4 (RFC 1320) uses the same Merkle–Damgård construction as SHA-1. The identical length extension technique applies — initialise the MD4 context from the prior hash output and padded length, then hash the extension. The forged MAC authenticates a new message the server will accept.

**MD4 round functions** (little-endian, 32-bit, mod 2³²):

```
F(X,Y,Z) = (X AND Y) OR (NOT X AND Z)
G(X,Y,Z) = (X AND Y) OR (X AND Z) OR (Y AND Z)
H(X,Y,Z) = X XOR Y XOR Z
```

Round 1 uses F; Round 2 uses G + `0x5A827999`; Round 3 uses H + `0x6ED9EBA1`.

### 4.31 — Implement and Break HMAC-SHA1 with an Artificial Timing Leak

An HMAC-SHA1 comparison that returns early on the first mismatched byte leaks timing information. By trying all 256 values for each byte position and measuring which takes longest (with a 50 ms artificial sleep per matching byte), the correct MAC byte is identified. Fixing each discovered byte and moving to the next recovers all 20 bytes of the HMAC.

### 4.32 — Break HMAC-SHA1 with a Slightly Less Artificial Timing Leak

With a 5 ms matching-byte delay, use randomized candidate order and repeated paired measurements. A control toggles the candidate byte’s high bit; the median of elapsed-time differences suppresses outliers and baseline drift. The reviewed virtual-clock fixture includes jitter and large occasional outliers, and every recovered tag must pass final verification. Real localhost HTTP endpoints and clients are also provided; their recovery depends on measured noise and can take much longer.

---

## Set 5 — Diffie-Hellman and Friends

> Challenges 33–40. Key exchange, parameter injection, SRP and textbook RSA.

All eight have reviewed Python/C# implementations and Lean models. See
[Set 5 implementations, arithmetic, erratum and proof scope](docs/SET5.md).

### 5.33 — Implement Diffie-Hellman

Alice sends `A=g^a mod p` and Bob sends `B=g^b mod p`. Their shared secrets agree
because `B^a = A^b = g^(ab) mod p`. The examples use both `p=37,g=5` and the
published 1536-bit prime. Square-and-multiply is implemented explicitly.
Participants retain private exponents and derived keys. Both languages use
unsigned big-endian integer encodings, including a single `00` byte for zero;
C# selects this format explicitly through `BigInteger`'s encoding parameters.

### 5.34 — MITM Key-Fixing Attack on Diffie-Hellman with Parameter Injection

A relay substitutes `p` for both public values. With positive private exponents,
each endpoint obtains zero. The relay derives `SHA1(encode_integer(0))[:16]` and
decrypts both directions of the CBC echo exchange using the transmitted IVs.
The optional validation mode rejects the injected public values.

### 5.35 — DH with Negotiated Groups — Break with Malicious "g" Parameters

Alice keeps her original group while Bob receives `g=1,p,p−1`. The relay also
forwards a chosen Alice public value to Bob, then translates ciphertext between
their potentially different keys. For `g=p−1`, Alice derives `p−1` only in the
odd/odd exponent case; Bob derives one from the chosen public value.
Strict padding and a public protocol frame disambiguate candidate keys.
All twelve generator/parity cases echo and intercept arbitrary binary messages.

### 5.36 — Implement Secure Remote Password (SRP)

The server stores salt and verifier `v=g^x mod N`, with
`x=SHA256(salt || UTF8(password))`. It sends `B=(3v+g^b) mod N`. Both sides derive
u from unambiguously encoded public values and agree on

```text
S_client = (B - 3*g^x)^(a+u*x) mod N
S_server = (A*v^u)^b mod N.
```

They compare an HMAC-SHA256 proof over the salt. Client, registration, server and
one-use session state are separate. This implements the Cryptopals variant,
with its encodings explicitly documented, rather than RFC 5054's TLS wire format.

### 5.37 — Break SRP with a Zero Key

Submitting any `A=t*N` forces the vulnerable server's secret to zero for `b>0`.
The attacker authenticates with a proof derived from zero and the public salt,
without reading the server's verifier or password. Tests cover `0,N,2N,5N` and
the actual integer `N^2`. Canonical range validation rejects every multiple.

### 5.38 — Offline Dictionary Attack on Simplified SRP

An impersonated server chooses b, salt and u, captures the client's public A and
proof, and checks words offline through `S_guess=(A*(g^x_guess)^u)^b mod N`.
The example uses `b=u=1`; tests also use nontrivial parameters and UTF-8 passwords.
Search returns every matching candidate and handles missing passwords and duplicates.

### 5.39 — Implement RSA

Choose distinct probable primes with `gcd(3,(p−1)*(q−1))=1`, then compute
`n=p*q` and `d=invmod(3,(p−1)*(q−1))`. Encryption/decryption use modular powers.
Signed extended Euclid and inverse generation are explicit. Byte records preserve
original length and leading zeros. Key generation defaults to 2048 bits; examples
use independently generated public 512-bit teaching fixtures. Tests cover all
10,807 residues of a small key, including zero and nonunits.

### 5.40 — Implement an E=3 RSA Broadcast Attack

Given three independent public ciphertexts of the same unpadded integer message,
pairwise coprime moduli allow reconstructing `m^3` through CRT:

```text
N = n0*n1*n2
M_i = N/n_i
cube = SUM(c_i*M_i*invmod(M_i,n_i)) mod N
message = exact_integer_cube_root(cube).
```

Since `m<n_i`, its cube lies below N. The final modulo reduction is essential:
the official challenge's instruction to omit it is incorrect for the raw sum.
For residues `3,1,8` under `5,7,11`, the sum is `2703` with floor cube root `13`;
reduction yields `8` and the correct root `2`. Runtime tests and Lean certify this
counterexample. The main example requires CRT because the message's cube exceeds
each individual RSA modulus.

---

## Set 6 — RSA and DSA

> Challenges 41–48. Signature forgery, DSA nonce attacks, RSA parity oracle, and Bleichenbacher padding attacks.

All eight challenges have reviewed Python/C# implementations and Lean models.
See [Set 6 implementation notes, derivations and proof scope](docs/SET6.md).

### 6.41 — Recover the Plaintext from "Unpadded" RSA Message Recovery Oracle

An RSA decryption oracle that refuses to decrypt the same ciphertext twice can still be beaten. Blind the ciphertext by computing `c' = (s^e * c) mod n` for a random `s`, submit `c'` to the oracle (which has never seen it), receive `p' = c'^d mod n`, then recover `p = p' * s⁻¹ mod n`. The blinding makes the oracle see a fresh ciphertext each time.

### 6.42 — Bleichenbacher's e=3 RSA Attack (Signature Forgery)

A broken PKCS#1 v1.5 signature verifier that only checks the *prefix* of the padded hash can be fooled by crafting a signature `s` such that `s^3` begins with `0x00 0x01 0xFF 0x00 <ASN.1 prefix> <hash>` followed by arbitrary garbage. The cube root of a number with the correct prefix can be found by integer cube root plus rounding up — forging a valid-looking signature without the private key.

### 6.43 — DSA Key Recovery from Nonce

In DSA, if the per-signature nonce `k` is known or guessable (e.g. weak RNG or small `k`), the private key `x` can be recovered from a single signature `(r, s)` and message hash `H(m)`:

```
x = (s*k - H(m)) * r⁻¹ mod q
```

A small `k` (< 2¹⁶) can be exhaustively searched. The recovered key is verified by checking that `SHA1(hex(x))` matches the provided fingerprint.

### 6.44 — DSA Nonce Recovery from Repeated Nonce

If the same nonce `k` is reused across two signatures `(r₁,s₁)` and `(r₂,s₂)` on different messages (detected by `r₁ = r₂`), `k` can be recovered:

```
k = (H(m₁) - H(m₂)) * (s₁ - s₂)⁻¹ mod q
```

Once `k` is known, the private key follows from the Challenge 6.43 formula.

### 6.45 — DSA Parameter Tampering

Malicious group parameters break DSA security:

- **g = 0:** Signing yields `r=0`; a verifier that permits this range violation collapses to `v=0` when the reduced hash exponent is positive. Strict signature validation rejects it.
- **g = p+1 ≡ 1 mod p:** Choose z and set `r=(y^z mod p) mod q`, `s=r*z⁻¹ mod q`. For nonzero r and s, the same magic signature verifies different messages because the hash contribution disappears. Strict generator validation rejects the parameter.

### 6.46 — RSA Parity Oracle

An oracle revealing only plaintext parity enables binary interval recovery.
Multiplying by `2^e mod n` doubles the plaintext modulo n. RSA n is odd and
composite; the official challenge's claim that it is prime is unnecessary.
The implementation uses exact scaled-integer bounds and public re-encryption
to select the recovered representative after `bit_length(n)+1` queries.

### 6.47 — Bleichenbacher's PKCS 1.5 Padding Oracle (Simple Case)

The challenge oracle checks only the initial bytes `00 02`, equivalent to
`2B≤m<3B`; complete padding validation is a separate final step. The shared
Bleichenbacher engine refines inclusive intervals using exact floor/ceiling
bounds. A 256-bit example recovers `kick it, CC` in 81,474 queries.

### 6.48 — Bleichenbacher's PKCS 1.5 Padding Oracle (Complete Case)

The 768-bit example exercises initial blinding, linear searches while several
intervals remain, and bounded searches once one interval survives. It reaches
three intervals and recovers in 124,074 queries. Lean proves refinement,
quotient/search bounds, safe interval merging, singleton recovery and
unblinding; termination and query complexity are tested for the fixtures.

---

## Set 7 — Hashes

> Challenges 49–56. CBC-MAC forgery, hash multicollisions, and RC4 biases.

All eight challenges have cross-language code and Lean models. Challenge 56's
full statistical cookie recovery remains pending its enormous real-oracle
sample budget.
See [Set 7 implementations and proof scope](docs/SET7.md), the
[Wang/Naito errata ledger](docs/MD4_ERRATA.md), and the repository-wide
[2^-128 reliability target and open obligations](docs/RELIABILITY.md).
The [formalization status](docs/FORMALIZATION_STATUS.md) distinguishes proved
invariants from end-to-end verified challenges.

### 7.49 — CBC-MAC Message Forgery

CBC-MAC authenticates a message with the final CBC chaining value. Two protocol
designs fail differently:

- **Attacker-controlled IV:** Replacing first block `P` by `P'` and sending
  `IV' = IV xor P xor P'` preserves the first AES input and therefore the tag.
- **Fixed zero IV with variable-length batches:** A bridge block based on a
  victim tag joins an authenticated victim prefix to an attacker-controlled
  suffix, which reuses the attacker's valid final tag.

### 7.50 — Hashing with CBC-MAC

CBC-MAC used as a public hash with a known key and IV is not collision-resistant.
The forged JavaScript begins with the required visible payload and an open line
comment. Its complete-block prefix tag is XORed into a bridge to rejoin the
official program's original CBC chain, preserving the published
`296b8d7cb78a243dda4d0a61d33bbdd1` tag while keeping the bytes executable.

### 7.51 — Compression Ratio Side-Channel Attacks

When a secret is compressed together with attacker-controlled data (analogous to HTTPS/CRIME), the compressed output length leaks information. If the attacker's input matches a substring of the secret, compression achieves a better ratio and output is shorter. Iterating character by character and observing length decreases reveals the secret one byte at a time.

### 7.52 — Iterated Hash Function Multicollisions

For a hash function with `b`-bit state, finding a single collision takes about
`2^(b/2)` work. An iterated Merkle–Damgård construction generates `2^k`
equal-state messages from only `k` collision searches. Searching that large set
for a collision in a second hash shows why concatenating two iterated hashes
offers far less collision strength than the sum of their digest widths.

### 7.53 — Kelsey and Schneier's Expandable Messages

An expandable-message stage has short and long alternatives with the same final
state and a power-of-two length difference. Chaining `k` stages represents every
length from `k` through `k + 2^k - 1`. A bridge from the expandable state into a
long target's internal chain then yields a distinct second preimage with exactly
the target's total length.

### 7.54 — Kelsey and Kohno's Nostradamus Attack

Herding uses a collision diamond to commit to a hash before the prefix is known:

1. Build a binary tree of hash collisions down to a single final hash (the "commitment").
2. Publish the commitment hash.
3. After the prefix is revealed, find a bridge into one diamond leaf and append
   that leaf's stored path to the root, producing the committed hash at the
   promised total length.

### 7.55 — MD4 Collisions

The implementation applies Wang et al.'s MD4 word differential with Naito et
al.'s corrected message modification. It verifies both papers' one-block
compression states, their ordinary padded MD4 collisions, and a freshly
generated collision through an independent MD4 implementation. The Lean model
checks the paper probability arithmetic, exact `2^-128` retry budgets, and two
independently identified typographic errors; the full ledger is in
[MD4_ERRATA.md](docs/MD4_ERRATA.md).

### 7.56 — RC4 Single-Byte Biases

Fresh RC4 keys still leave small, repeatable keystream biases. By changing the
request length, each cookie byte is aligned with the strong positions 16 and 32
(one-based); the observed ciphertext mode XOR the biased keystream value predicts
the plaintext byte. The solver reports no recovered cookie until real oracle
samples are collected. An illustrative Hoeffding calculation gives 102,050,272,694
samples per alignment for an assumed gap of `7/160000`; the paper's multiple
competitor biases mean that gap has not been established for the real oracle.
The sampler can instead certify the observed keystream and ciphertext modes
directly with a fixed-sample `2^-128` Hoeffding bound; a full run remains pending.

---

## Set 8 — Abstract Algebra

> Challenges 57–66. Subgroup confinement, elliptic curves, lattices, GCM, and fault attacks.

All ten current public challenges are migrated with cross-language checks and
Lean models. See [Set 8 implementation and proof scope](docs/SET8.md) and the
[Cryptopals challenge-text errata](docs/CRYPTOPALS_ERRATA.md).

### 8.57 — Diffie-Hellman Revisited: Small Subgroup Confinement

If the DH modulus `p` has a smooth order `p-1` (many small prime factors), an attacker can send public keys that force the shared secret into small subgroups. By the Chinese Remainder Theorem, discrete logarithms computed modulo each small subgroup factor combine (Pohlig–Hellman) to recover the full private key `b mod (p-1)` even for large `p`.

### 8.58 — Pollard's Method for Catching Kangaroos

Pollard's kangaroo algorithm solves the discrete logarithm problem in a known interval `[a, b]` in `O(√(b−a))` time. Two pseudo-random walks — a "tame" kangaroo starting from a known point and a "wild" kangaroo starting from the target — are run until they collide, revealing the discrete log. Combined with the subgroup results from Challenge 8.57, this recovers the remaining high-order bits of the private key.

### 8.59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks

ECDH over a Weierstrass curve `y² = x³ + ax + b mod p` is subject to invalid-curve attacks when the server accepts arbitrary points without group membership validation. The addition formulas omit `b`, so the attacker can send points from other curves with the same `a` and different group orders. Small-subgroup residues then combine by CRT to recover the private key — directly analogous to Challenge 8.57 but on elliptic curves.

The Python and C# Schoof counters compute point counts from curve coefficients via
division polynomials, Frobenius residues, CRT and the Hasse bound. Small fields
are checked by enumeration; a 31-bit result has an independent large-point
certificate. The same method verifies all four published 128-bit orders, while
neither standalone Schoof counter has completed a 128-bit run.

### 8.60 — Single-Coordinate Ladders and Insecure Twists

Montgomery curves enable efficient single-coordinate (x-only) scalar multiplication via the Montgomery ladder. If an implementation uses x-only arithmetic without verifying that the received point lies on the correct curve, the same invalid-curve/twist attack from Challenge 8.59 applies. Points on the quadratic twist have a different group order and can be used for the same subgroup confinement attack.

The Python attack performs the full twist subgroup search and elliptic
kangaroo. A final twist transcript distinguishes the two candidates left by
the base public coordinate and recovers the unique scalar.

### 8.61 — Duplicate-Signature Key Selection in ECDSA (and RSA)

Given an ECDSA signature `(r, s)` on a message, it is possible to construct a different public key `Q'` under which the same signature also verifies. This means ECDSA signatures do not bind to a unique key without additional context — a property that enables cross-key signature validity forgery. An analogous duplicate-key construction exists for RSA PKCS#1 v1.5 signatures.

### 8.62 — Key-Recovery Attacks on ECDSA with Biased Nonces

If the ECDSA nonce `k` is biased (e.g. the top few bits are always zero due to a faulty RNG), the private key can be recovered using lattice methods (Hidden Number Problem / LLL lattice basis reduction). Each signature equation `s = k⁻¹(H(m) + r·x) mod q` with a partially known `k` provides a linear constraint; enough constraints allow the lattice to be solved for the private key `x`.

### 8.63 — Key-Recovery Attacks on GCM with Repeated Nonces

AES-GCM authentication uses a polynomial MAC over GF(2¹²⁸). If the nonce is ever reused with the same key, the authentication key `H` (the GCM hash key) can be recovered by XORing two ciphertext+tag pairs and solving for `H` as a root of a polynomial in GF(2¹²⁸). With `H` known, arbitrary message forgeries become possible.

### 8.64 — Key-Recovery Attacks on GCM with a Truncated MAC

For a 32-bit GCM tag, chosen ciphertext differences can do much better than
blind `2^-32` guessing. The implementation uses the challenge's full
`2^17`-block ciphertext and edits the 17 coefficients of
`H^(2^0), ..., H^(2^16)`. Multiplication and squaring in `GF(2^128)` are
represented as binary matrices. At each round, a packed Gaussian-elimination
solver finds differences that force part of the tag error to zero. Every
accepted forgery adds exact linear equations on `H`; after the constraint
matrix reaches rank 127, its one-dimensional null space reveals the unique
nonzero authentication key. The recovered key is checked against `AES_K(0)`
and used for a fresh, independently authenticated forgery.

---

### 8.65 — Truncated-MAC GCM Revisited via Ciphertext Length Extension

Challenge 65 improves the preceding attack when a valid ciphertext ends in an
incomplete block. Extending that final block changes GCM's length coefficient,
which contributes the fixed nonzero target `t`. The editable ciphertext bits
must therefore solve the affine system `T*d = t`, rather than the homogeneous
system `T*d = 0` from Challenge 64.

The GCM authentication tag is a polynomial in the key `H` over GF(2¹²⁸):
```
tag = c₁·H^n + c₂·H^(n-1) + … + cₙ·H + E(nonce)
```
The ciphertext coefficients assemble into a 128×128 matrix `Ad` such that `Ad · H = tag_vector`. The attack:

1. Construct `T` from the exact effect of every editable bit on the selected
   rows of `Ad`.
2. Solve `T*d = t` by packed Gaussian elimination, retaining a particular
   solution and the complete null-space basis.
3. Extend and alter the ciphertext according to `d`, then ask the real manual
   GCM verifier whether the original truncated tag still authenticates it.
4. If this message instance has no successful affine tweak, use the fallback
   explicitly allowed by the challenge and continue with Challenge 64.

The checked fixture forces seventeen full rows and produces a unique nonzero
tweak. It also demonstrates the caveat in the official text: that particular
tweak does not authenticate, so the implementation falls back and still
verifies a final forgery. All CTR and GHASH work is local; only AES-ECB is used
as the block-cipher primitive.

### 8.66 — Exploiting Implementation Errors in Diffie-Hellman

The target runs ordinary left-to-right double-and-add on the Challenge 59
curve, but every point addition first evaluates a deterministic SHA-256 fault
predicate. The implementation prints and checks the official coefficient
traces for scalars 58 and 62, then treats the victim as a fault/no-fault oracle.

For each next secret bit, the attacker searches offline for a point that makes
exactly one candidate branch fault. A **no-fault** response rules out that
branch with certainty; a fault response may have arisen later in the walk and
is therefore discarded. Repeating this one-sided inference recovers every bit
except the last. The public point resolves the final bit and verifies the
complete scalar. The checked 32-bit instance uses 79 oracle queries and never
turns a probabilistic positive result into a key decision.

---

## References

- [Cryptopals Crypto Challenges](https://cryptopals.com/) — the original challenge sets
- [MT19937 — Wikipedia](https://en.wikipedia.org/wiki/Mersenne_Twister)
- [Bleichenbacher 1998 — "Chosen Ciphertext Attacks Against Protocols Based on the RSA Encryption Standard"](https://link.springer.com/chapter/10.1007/BFb0055716)
- [Wang et al. 2004 — "Cryptanalysis of the Hash Functions MD4 and RIPEMD"](https://link.springer.com/chapter/10.1007/11426639_1)
- [Kelsey & Schneier 2005 — "Second Preimages on n-Bit Hash Functions for Much Less than 2^n Work"](https://www.schneier.com/academic/paperfiles/paper-preimages.pdf)
- [Hacker's Delight — Henry S. Warren Jr.](https://www.hackersdelight.org/) — integer cube root algorithm
- [RFC 1320 — The MD4 Message-Digest Algorithm](https://www.rfc-editor.org/rfc/rfc1320)
- [Ferguson 2005 — "Authentication weaknesses in GCM"](https://csrc.nist.gov/csrc/media/projects/block-cipher-techniques/documents/bcm/comments/cwc-gcm/ferguson2.pdf)
- [Biehl, Meyer & Müller 2000 — "Differential Fault Attacks on Elliptic Curve Cryptosystems"](https://link.springer.com/chapter/10.1007/3-540-44598-6_8)

---

*All challenge solutions are original implementations by [Gregory Morse](https://github.com/GregoryMorse). Feel free to reach out at [gregory.morse@live.com](mailto:gregory.morse@live.com) with questions or discussion.*
