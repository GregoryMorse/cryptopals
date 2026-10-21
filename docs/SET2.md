# Set 2: implementations and proof scope

Challenges 9–16 have individual Python, C# and Lean files. The reviewed
implementations reuse Set 1's AES-128 ECB primitive, strict byte operations and
block collision counter. Legacy set files remain archived. The narration studio
and existing episode plans continue to use the same entry points.

```sh
python -m Python.Set2 2.14
python -m Python.Set2 --all
python -m Python --set 2 --all
dotnet run --project CSharp -- 2.13
dotnet run --project CSharp -- --set 2 --test
dotnet run --project CSharp -- --set 2 --all
dotnet run --project CSharp -- --set 2 --json
python scripts/check_proofs.py
python scripts/check.py
```

Use the repository environment for direct Python module commands:
`.venv/Scripts/python.exe` on Windows. The scripts choose it automatically.
Root Python and C# runners accept all reviewed sets; `--all` covers all 66
challenges, while `--set 1`, `--set 2` or `--set 3` selects one set. Default selection is
1.1 globally and 2.9 in `Python.Set2`. C# set runners provide the same catalog,
checks and report interface.

| Challenge | Python / C# / Lean | Verified behavior |
|---|---|---|
| [9: PKCS#7 padding](https://cryptopals.com/sets/2/challenges/9) | [Python](../Python/Set2/Solution2_9.py), [C#](../CSharp/Set2/Solution2_9.cs), [Lean](../lean/Solution2_9.lean) | `YELLOW SUBMARINE` padded to 20 bytes with four `0x04` bytes |
| [10: CBC mode](https://cryptopals.com/sets/2/challenges/10) | [Python](../Python/Set2/Solution2_10.py), [C#](../CSharp/Set2/Solution2_10.cs), [Lean](../lean/Solution2_10.lean) | Full official file decrypted and re-encrypted; independent NIST vectors |
| [11: Detect ECB/CBC](https://cryptopals.com/sets/2/challenges/11) | [Python](../Python/Set2/Solution2_11.py), [C#](../CSharp/Set2/Solution2_11.cs), [Lean](../lean/Solution2_11.lean) | Repeated chosen input distinguishes both reproducible oracle fixtures |
| [12: Simple ECB suffix attack](https://cryptopals.com/sets/2/challenges/12) | [Python](../Python/Set2/Solution2_12.py), [C#](../CSharp/Set2/Solution2_12.cs), [Lean](../lean/Solution2_12.lean) | Exact 138-byte official suffix; arbitrary binary suffixes recovered by both library and manual routes |
| [13: ECB cut-and-paste](https://cryptopals.com/sets/2/challenges/13) | [Python](../Python/Set2/Solution2_13.py), [C#](../CSharp/Set2/Solution2_13.cs), [Lean](../lean/Solution2_13.lean) | Two encryption queries produce an accepted `role=admin` profile through both maintained-library and standalone AES routes |
| [14: ECB attack with unknown prefix](https://cryptopals.com/sets/2/challenges/14) | [Python](../Python/Set2/Solution2_14.py), [C#](../CSharp/Set2/Solution2_14.cs), [Lean](../lean/Solution2_14.lean) | Prefix alignment discovered; library and manual byte attacks both recover the suffix |
| [15: PKCS#7 validation](https://cryptopals.com/sets/2/challenges/15) | [Python](../Python/Set2/Solution2_15.py), [C#](../CSharp/Set2/Solution2_15.cs), [Lean](../lean/Solution2_15.lean) | Official valid suffix accepted; both malformed examples rejected by concise and per-byte validation routes |
| [16: CBC bitflipping](https://cryptopals.com/sets/2/challenges/16) | [Python](../Python/Set2/Solution2_16.py), [C#](../CSharp/Set2/Solution2_16.cs), [Lean](../lean/Solution2_16.lean) | Quoted direct injection fails; one encryption query yields accepted `;admin=true;` through library and standalone AES/CBC routes |

## Byte and padding contracts

Padding supports block sizes 1 through 255. It appends a nonempty suffix even for
empty or aligned input. Validation requires a nonempty, block-aligned input,
a final count between 1 and the block size, and exactly that many copies of the
count byte. It removes only this suffix. Python checks its concise suffix comparison against an explicit
per-byte validator; C# already checks each suffix byte directly. Binary message endings that resemble
padding remain part of the recovered message.
Both languages retain their concise buffer-fill implementations and check them
against explicit per-byte manual padding routes.

CBC requires a 16-byte key, a 16-byte IV and complete 16-byte blocks. It accepts
an empty block sequence and performs no implicit padding. Both implementations
handwrite CBC chaining over the reviewed ECB primitive, as
[challenge 10 requires](https://cryptopals.com/sets/2/challenges/10).
The manual routes use the standalone AES-128 implementations and manual Base64
decoder introduced in Set 1, while the maintained AES libraries remain the
efficient references.

For block `i`:

```text
C_i = AES_K(P_i XOR C_(i-1))       C_0 = IV
P_i = AES_K^-1(C_i) XOR C_(i-1)
```

The profile and comment services add and validate padding explicitly. Profiles
encode and decode strict UTF-8; their parser requires unique nonempty keys,
exactly one equals sign per field, the expected schema and a nonnegative
32-bit integer UID. The CBC comment service searches plaintext bytes directly:
the deliberately damaged sacrificial block need not be valid UTF-8.

## Services and attackers

Each service owns its private key and any secret prefix, suffix or IV.
Attackers receive only an encryption callback. Trusted validation or decryption
is used by the example harness to demonstrate success after the attack.

[Entropy](../Python/entropy.py) defaults to operating-system cryptographic
randomness; [C#](../CSharp/Shared/Entropy.cs) uses the corresponding .NET API.
The SHA-256 counter-based `FixtureEntropy` is explicitly a test fixture. Its
byte stream is identical across languages, making ciphertext comparisons
reproducible. It must not supply real cryptographic keys.

The mode oracle chooses a fresh key, 5–10 byte prefix and suffix, mode and IV for
each request. The detector sends distinct 64-byte `A` and `B` runs in one
request. Every allowed prefix puts a mixed A/B block at ciphertext index 4
and three complete B blocks at indices 5–7. ECB makes the B ciphertext blocks
equal while the mixed block differs. CBC cannot have equal ciphertext blocks
5 and 6 with a different block 4: AES injectivity would force block 4 to equal
them. Python and C# compare the reference and manual classifiers on identical
ciphertexts and compare their oracle implementations on pinned-mode fixtures.
Lean proves both directions and the alignment, giving zero modeled
classification error. Multiple calls cannot be combined to infer one call's
mode, because the oracle resamples it each time.

The suffix services keep their key, secret and prefix fixed across requests.
Both languages also expose a manual route using standalone AES-128, explicit
padding, direct block comparisons and manual Base64 decoding of the supplied
suffix. The checks compare oracle ciphertexts and recovered bytes with the
maintained-library route on the same fixtures.
The attacker infers the block size and exact suffix length from ciphertext
growth, confirms repeated blocks, and recovers one arbitrary byte at a time.
Its 256 dictionary candidates occupy consecutive ECB blocks in **one request**.
One target query plus one dictionary query recover each byte, rather than
257 queries. The batched request is 4,096 chosen bytes for AES; this optimization
assumes the challenge oracle accepts inputs of that size. It never guesses
where a text string ends or removes supposed padding from the recovered secret.

The prefix attack tests every alignment offset using three copies of one
marker block, then a different marker. The repeated ciphertext value must
change between the two queries at the same block index. This prevents repeated
fixed prefix or secret data from being mistaken for the controlled marker.
Python and C# compare both AES routes over prefixes of every length 0–80.
Lean proves the aligned three-marker witness exists and its block position is
unique for any prefix and suffix bytes at that alignment. The outer scan over
possible padding amounts is exercised by the runtime checks.
It then adds alignment bytes and discards the known complete prefix blocks
before reusing the simple suffix attacker. A changing key or prefix is outside
this fixed-oracle model; inconsistent candidate matches are rejected.

The profile attack uses two queries: one isolates the padded `admin` block;
the other aligns the role field at byte offset 32. ECB block independence lets
the attacker splice the isolated block into a canonical profile. Removing
`&` and `=` from the supplied email prevents direct field injection but does not
authenticate the encrypted token.
Python and C# check that the standalone AES, explicit-padding route produces
the same ciphertext and forged profile as the maintained-library route,
including Unicode email input at the text-to-byte boundary.

The CBC attack supplies two known blocks and changes the preceding ciphertext
by `known XOR desired`. The next plaintext becomes the desired block, containing
`;admin=true;`. The preceding plaintext block is sacrificial; later blocks and
the final padding remain intact. Quoting metacharacters before encryption
cannot prevent this change. These examples motivate authenticated encryption;
they intentionally model unauthenticated challenge services.
The manual service route quotes user bytes explicitly, pads and encrypts with
standalone AES/CBC, checks every padding byte, and scans decrypted bytes for
the marker. Shared-key fixtures compare ciphertexts and the one-query forgery
with the maintained-library service. The [challenge-text clarification](CRYPTOPALS_ERRATA.md)
distinguishes the exact next-block XOR effect from qualitative avalanche prose.

## What Lean proves

The project is pinned to **Lean 4.35.0-rc3**, uses the standard library and reuses
the concrete AES implementation and inverse proofs from Set 1. It does not add
cipher axioms. AES provenance remains in [THIRD_PARTY.md](../lean/THIRD_PARTY.md);
the external CryptoQUBO source was not modified.

| Model | General properties and concrete checks |
|---|---|
| 2.9 | Padding count is positive, bounded and fits a byte; length, alignment, full padding for aligned input, suffix and invalid-size behavior; official vector |
| 2.10 | Block XOR cancellation, symmetry and associativity; CBC decryption undoes encryption for every AES key, IV and block list; block counts; NIST encryption/decryption vector |
| 2.11 | Exact A/B/mixed block layout for every allowed prefix; ECB satisfies the boundary detector for every key; CBC cannot satisfy it for any key or IV, by AES injectivity; an explicit all-key CBC repetition counterexample explains why the older any-collision heuristic was insufficient |
| 2.12 | Candidate block injectivity, exhaustive dictionary recovery of every byte, batched ECB dictionary equivalence, exact length-growth arithmetic; the whole-message chosen-input block is proved equal to the target-block oracle model, and induction proves complete suffix recovery |
| 2.13 | Sanitization removes field metacharacters; decryption of the ciphertext splice yields the corresponding plaintext splice; exact chosen block layout; valid admin forgery for every AES key |
| 2.14 | Alignment padding is below 16 and aligns the prefix; arbitrary prefix/suffix bytes yield three chosen marker blocks at the aligned index; a matching triple at that alignment identifies exactly that index; dropping complete fixed prefix blocks yields the original ECB oracle |
| 2.15 | Unpadding reverses padding for every valid size and byte list; empty/unaligned rejection; every accepted input has the required nonempty bounded repeated suffix; official valid and invalid examples |
| 2.16 | Changing the previous ciphertext by a delta changes the next plaintext by the same delta; chosen plaintext and admin marker forgery for every AES key; the following CBC block remains unchanged; quoting removes direct metacharacters |

These are proofs of pure Lean models. They do not certify the Python interpreter,
.NET, OpenSSL or an instruction-by-instruction correspondence with the runtime
programs. The suffix proof verifies the causal recovery loop through a
target-block view and the byte packing that exposes that block in the original
whole-message oracle. Likewise, prefix discovery's
outer padding scan and its resistance to repeated fixed data are tested in both
languages; Lean establishes the aligned marker layout, unique block index,
normalization and marker separation.
The challenge 11 detector is a deterministic correctness theorem for the
specified 5–10-byte random affixes and AES-128 ECB/CBC modes.

[AuditSet2.lean](../lean/AuditSet2.lean) lists all **73** named theorem
dependencies. Together with Set 1, the audits cover every public model theorem.
[check_proofs.py](../scripts/check_proofs.py) discovers each set audit and rejects
anything beyond `propext`, `Classical.choice` and `Quot.sound`. There are no
admitted proofs or native-evaluation assumptions.

The shared [Runner.lean](../lean/Runner.lean) imports all 66 models:

```sh
cd lean
lake build
lake env lean --run Runner.lean 2.13
lake env lean --run Runner.lean --set 2 --all
lake env lean AuditSet2.lean
```

Examples execute the documented model fixtures: the CBC NIST block, a recovered
`0xff` byte, the actual forged profile, alignment arithmetic and padding example.
The Python/C# runners process complete official datasets and recovered suffixes.

## Data and verification

[10.txt](../data/10.txt) was compared with the
[official ciphertext](https://cryptopals.com/static/challenge-data/10.txt),
allowing CRLF/LF differences only. [The manifest](../data/set2-manifest.json)
records the normalized SHA-256:
`81fbeb6c3194bac8191cfcc8dbb63b705f1d499d3d43ab7795627501dbe34925`.

The 2,880-byte raw CBC plaintext has SHA-256
`368f2b80b437209451355b750181b378f425cc00af3922bcecc8d4a7d84a5198`,
including four final `0x04` padding bytes. Re-encryption reproduces every
ciphertext byte. CBC tests independently use all four blocks from
[NIST SP 800-38A](https://csrc.nist.gov/pubs/sp/800/38/a/final), sections F.2.1
and F.2.2; the first block is also a kernel-checked Lean known-answer test.

The checks cover every padding size, block boundaries, malformed suffixes,
binary data containing all 256 byte values, exact oracle query counts,
every prefix alignment across lengths 0–80, longer and repeated prefixes,
changing-key and CBC suffix-oracle rejection, Unicode profiles, direct
injection, ciphertext block locality, unchanged final padding, and complete
Python/C# ciphertext and result equality. CLI parity includes all eight
episodes, subset selection, default selection and rejection of excluded
challenges.
