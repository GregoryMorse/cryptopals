# Set 7: implementations and proof scope

Challenges **49–56** have Python, C# and Lean 4.35.0-rc3 modules. Challenge 55
now uses a Lean-certified all-zero starting block as a deterministic fallback
after its random attempts, with the ordinary Wang/Naito modifier and final
digest verification in both hosts. The modeled complete search therefore has
zero exhaustion probability; arbitrary Python/C# source-to-Lean refinement is
still an evidence boundary. The modifier's 64-byte input and each emitted
stage/candidate now use explicit manual little-endian word conversion in both
hosts; native conversion remains a checked reference. The manual formulas
match [`MD4SourceByteBridge55.lean`](../lean/MD4SourceByteBridge55.lean),
whose arbitrary-block proofs cover both encoding directions and the byte-level
digest collision of a reported candidate. All 644 structured/seeded inputs
still match across the fifteen Lean/Python/C# stage boundaries. Early
correction-branch and selector control-flow refinement remains open. Challenge 56
has a completed real-oracle full-cookie run and exact integer-margin checks,
and the adopted conditional total `2^-128` contract is now proved under the
explicit `H_RC4` output-law hypothesis. The new
[score-moment route](RC4_SCORE_MOMENTS.md) removes table-accuracy assumptions
from an accepted-event bound. A second Lean route counts calibration rejection
and proves total failure below `2^-128` conditional on actual-RC4 population
bounds that remain unproved. A separate predeclared IID sample has a Lean
`2^-130` false-certification bound; its long run is in progress. The fresh
qualified attack completed and independently audited all 16,271,766,400
queries with the correct cookie and 30 margin certificates. See the precise
[RC4 remediation contract](RC4_REMEDIATION.md).
Both `--all` runners mark 7.56 as pending. The other runtime
solutions verify each constructed forgery or collision before returning it.

```sh
python -m Python.Set7 7.55
python -m Python.Set7 --all
python -m Python --set 7 --all
dotnet run --project CSharp -- --set 7 --test
dotnet run --project CSharp -- --set 7 --json
cd lean
lake env lean --run Runner.lean --set 7 --all
```

| Challenge | Implementations | Checked behavior |
|---|---|---|
| [49: CBC-MAC forgeries](https://cryptopals.com/sets/7/challenges/49) | [Python](../Python/Set7/Solution7_49.py), [C#](../CSharp/Set7/Solution7_49.cs), [Lean basics](../lean/Solution7_49.lean), [full-message AES proof](../lean/CBCMACFull.lean) | Manual/reference variable-IV and fixed-IV forgeries against a class-separated bank service |
| [50: CBC-MAC hash collision](https://cryptopals.com/sets/7/challenges/50) | [Python](../Python/Set7/Solution7_50.py), [C#](../CSharp/Set7/Solution7_50.cs), [Lean algebra](../lean/Solution7_50.lean), [full bridge proof](../lean/CBCMACFull.lean), [concrete certificate](../lean/CBCMACConcrete50.lean) | Manual/reference collision with the official `296b…bdd1` tag and a verified browser loader |
| [51: Compression ratio side channel](https://cryptopals.com/sets/7/challenges/51) | [Python](../Python/Set7/Solution7_51.py), [C#](../CSharp/Set7/Solution7_51.cs), [Lean alignment](../lean/Solution7_51.lean), [manual compressor proof](../lean/LZSSLength.lean) | Reference zlib and handwritten LZSS both recover the cookie through stream and padded-CBC length oracles |
| [52: Iterated-hash multicollisions](https://cryptopals.com/sets/7/challenges/52) | [Python](../Python/Set7/Solution7_52.py), [C#](../CSharp/Set7/Solution7_52.cs), [Lean construction](../lean/JouxFull.lean), [nine-pair certificate](../lean/JouxConcrete52Pairs.lean), [cascade certificate](../lean/JouxConcrete52.lean) | Manual/reference Joux multicollision and an AES-certified `f || g` collision |
| [53: Expandable messages](https://cryptopals.com/sets/7/challenges/53) | [Python](../Python/Set7/Solution7_53.py), [C#](../CSharp/Set7/Solution7_53.cs), [Lean](../lean/ExpandableFull.lean) | Manual/reference equal-length second preimage against a 256-block target |
| [54: Herding](https://cryptopals.com/sets/7/challenges/54) | [Python](../Python/Set7/Solution7_54.py), [C#](../CSharp/Set7/Solution7_54.cs), [Lean](../lean/HerdingFull.lean) | Manual/reference commit-first 256-leaf diamond and later prefix bridge |
| [55: MD4 collisions](https://cryptopals.com/sets/7/challenges/55) | [Python](../Python/Set7/Solution7_55.py), [C#](../CSharp/Set7/Solution7_55.cs), [Lean](../lean/Solution7_55.lean), [generated certificate](../lean/MD4Generated55.lean), [paper probability model](../lean/MD4Probability55.lean), [126-bit path certificate](../lean/MD4Path55.lean), [general four-word repair proof](../lean/MD4GeneralRepair55.lean), [guarded c6 bit-32 proof](../lean/MD4C6Bit32Correction55.lean), [guarded c5 bit-32 proof](../lean/MD4C5Bit32Correction55.lean), [guarded c5 bit-29 proof](../lean/MD4C5Bit29Correction55.lean), [signed m8 c5 proof](../lean/MD4C5M8Correction55.lean), [signed m8 c5 loop](../lean/MD4C5M8Loop55.lean), [guarded m14 c5 suffix](../lean/MD4C5M14Tail55.lean), [signed d5 bit-19 proof](../lean/MD4D5M1Correction55.lean), [source-shaped Naito prefix proof](../lean/MD4NaitoPrefix55.lean), [a5 selector proof](../lean/MD4A5Selector55.lean), [d5 high-bit loop proof](../lean/MD4D5HighLoop55.lean), [m5/m8/m9 c5 proof](../lean/MD4C5M5Correction55.lean), [inverse m6 c5 fallback](../lean/MD4C5M6Fallback55.lean), [source-order low c5 loop](../lean/MD4C5LowLoop55.lean), [complete source-order c5 stage](../lean/MD4C5LowTo28.lean), [b5 signed-bit proof](../lean/MD4B5BitCorrection55.lean), [production m10 proof](../lean/MD4B5M10Correction55.lean), [production m10 bit-28 proof](../lean/MD4B5M10Bit28Correction55.lean), [production m11 proof](../lean/MD4B5M11Production55.lean), [ordered b5 branches](../lean/MD4B5Ordered55.lean), [source-to-b5 composition](../lean/MD4B5OrderedCompletion55.lean), [exact second-round correction](../lean/MD4SecondRound55.lean), [signed a6 bit proof](../lean/MD4A6SignedBit55.lean), [ordered a6 stage](../lean/MD4A6Ordered55.lean), [source a6 shields](../lean/MD4A6SourceShield55.lean), [a5/d5 a6 shield transport](../lean/MD4A6ShieldTransport55.lean), [c5 a6 shield transport](../lean/MD4A6C5Shield55.lean), [b5 a6 shield transport](../lean/MD4A6B5Shield55.lean), [source-to-a6 composition](../lean/MD4A6SourceCompletion55.lean), [signed d6 bit proof](../lean/MD4D6SignedBit55.lean), [ordered d6 branch](../lean/MD4D6Ordered55.lean), [source d6 b2 shield](../lean/MD4D6SourceShield55.lean), [a5/d5 d6 shield transport](../lean/MD4D6ShieldTransport55.lean), [c5 d6 shield transport](../lean/MD4D6C5Shield55.lean), [b5 d6 shield transport](../lean/MD4D6B5Shield55.lean), [a6 d6 shield transport](../lean/MD4D6A6Shield55.lean), [source-to-d6 composition](../lean/MD4D6SourceCompletion55.lean), [signed c6 bit proof](../lean/MD4C6SignedBit55.lean), [c6 lower-bit preservation](../lean/MD4C6LowerBit55.lean), [ordered c6 low stage](../lean/MD4C6OrderedCompletion55.lean), [source c6 selector shields](../lean/MD4C6SourceShield55.lean), [ordered c6 high branch](../lean/MD4C6HighOrdered55.lean), [a5/d5 c6 shield transport](../lean/MD4C6ShieldA5D555.lean), [all-submask third-round proof](../lean/MD4NaitoThird55.lean) | Manual/reference Wang and Naito vectors, deterministic generated collision, independent Python/C# path checks, first-round, suffix and third-round candidate repair proofs, conditional randomized retry arithmetic and errata |
| [56: RC4 biases](https://cryptopals.com/sets/7/challenges/56) | [Python](../Python/Set7/Solution7_56.py), [C#](../CSharp/Set7/Solution7_56.cs), [Lean](../lean/Solution7_56.lean), [conditional total proof](../lean/RC4ScoreMomentTotal.lean), [empirical gate](../lean/RC4EmpiricalGate.lean), [cached receipt](../data/rc4_empirical_2p39/README.md) | Full real-oracle cookie recovery and independent receipt audit completed. The predeclared `2^39`-key validation passed and is cached; Lean proves rejection-inclusive failure below `2^-128` under explicit `H_RC4`, plus an unconditional passing-validation-and-failure joint-event bound. The exact population law and validation-rejection probability remain unproved. |

## CBC-MAC protocols

Challenge 49 models two versions of a bank protocol. `BankClient` may sign only
an account it owns; `BankServer` alone holds the key; `CbcMacAttacker` sees only
packets. For the variable-IV protocol, replacing first block `P` by `P'` and
sending `IV' = IV xor P xor P'` preserves the AES input. For the fixed-zero-IV
batch protocol, the bridge `first_controlled xor tag_victim` moves the victim's
chain into the controlled message's chain, so its remaining suffix inherits the
controlled tag. Lean proves both whole-message identities over the handwritten AES model, for every key and suffix. The manual routes also use explicit padding, bytewise XOR and bank parsing. The deliberately vulnerable bank parser tolerates embedded padding and binary bridge bytes, which lets the appended transaction be recognized. Tests reject the same changes without the IV compensation or bridge.

Challenge 50 authenticates the official JavaScript with PKCS#7 and obtains tag
`296b8d7cb78a243dda4d0a61d33bbdd1`. The forged program begins with the desired
visible payload and a line comment. A complete-block prefix tag is XORed with
the original first block to make the bridge. The search rejects every UTF-8-decoded JavaScript line terminator in the comment bridge; every candidate tag is recomputed. [The browser example](../examples/challenge50/README.md) implements the official extra credit: it downloads the raw forged file, checks the published tag, and inserts it into the DOM only on a match. A Node DOM simulation runs the alert and rejects a tampered byte. WebCrypto adds its own PKCS#7 block, so the verifier takes the last ciphertext block of the explicitly padded challenge source before that extra block ([W3C Web Cryptography specification](https://www.w3.org/TR/webcrypto/#aes-cbc)). Lean checks the full official AES tag and forged tag over handwritten AES.

## Compression oracle

The request includes `Cookie: sessionid=<secret>` and attacker data before compression. The efficient route uses zlib; a separate handwritten LZSS codec emits two-byte literal or back-reference tokens, with an explicit decompressor and manual request decimal formatting. Both routes recover the same cookie. Matching guesses reuse the header substring and reduce compressed length. For CBC, the oracle exposes only padded length. A deterministic sweep of
65 incompressible alignment prefixes turns a one-byte compression improvement
into an observable block-boundary crossing. The solver keeps all equal best
candidates, caps the beam at eight, and rejects unresolved final ties. Both
oracles recover `TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE=` in 185,900
queries each for the checked fixture.

Lean proves that every length residue has a prefix alignment reaching the last byte of a 16-byte block. [LZSSLength.lean](../lean/LZSSLength.lean) proves a back-reference replaces L literals with exactly `2(L−1)` bytes saved, the one-time pad preserves stream length, and PKCS#7 plus handwritten AES-CBC has the exact length used by the oracle. The fast attack computes this observable length without constructing 185,900 ciphertexts per mode; an opt-in full-encryption mode uses fresh key material and IV on every query, and tests compare actual ciphertext sizes across modes. The proof does not model zlib internals or certify that greedy LZSS always yields a unique correct guess for arbitrary secrets.

## Weak-hash constructions

[toy_hash.py](../Python/Set7/toy_hash.py) and
[ToyHash.cs](../CSharp/Set7/ToyHash.cs) use AES as a compression function and
truncate the state to one or two bytes. Explicit Merkle–Damgård padding includes
the bit length. Counter blocks and deterministic bounded searches make both
languages reproduce the same artifacts.

Challenge 52 builds one equal-state pair per level. Every previous message can
take either member of the new pair, doubling the multicollision for `f`. The
fixture finds a simultaneous `g` collision after nine levels, producing 512
equal-`f` messages. Seventeen levels are the unconditional pigeonhole ceiling
for 16-bit `g` digests. The manual Python and C# routes use the handwritten AES
implementation for both hash functions and match the efficient reference route
exactly: nine levels, 512 messages, 231 calls to build the `f` pairs and the same
colliding two messages. [JouxFull.lean](../lean/JouxFull.lean) proves the
`2^n` count, pairwise distinctness, common state and equal-padding digest for
any valid pair chain. [JouxConcrete52Pairs.lean](../lean/JouxConcrete52Pairs.lean)
certifies all nine AES pairs and their 512 distinct equal-`f` paths. The
`f || g` pair is checked block by block against handwritten AES in
[JouxConcrete52.lean](../lean/JouxConcrete52.lean).

Challenge 53 builds an eight-stage expandable prefix spanning 8 through 263
blocks, bridges its final state into a 256-block target chain, and selects the
prefix length that preserves the target's total length. The final messages are
distinct, equal length and explicitly rehashed. The handwritten Python and
C# routes agree exactly on the bridge at index 78, the 77-block selected
prefix, 5,749 counted calls and digest `9304`. All 256 selectable lengths are
rehashed. [ExpandableFull.lean](../lean/ExpandableFull.lean) proves that
every length in the range occurs, every short/long selection reaches the same
state, and a bridge into the target plus equal total length preserves
Merkle–Damgård padding and the final digest. This formalizes the splice
argument in the [Kelsey–Schneier paper](https://www.schneier.com/wp-content/uploads/2016/02/paper-preimages.pdf);
the search work estimate assumes a random-like compression map.

Challenge 54 builds a depth-eight diamond from every 16-bit state `0000` through
`00ff`, publishes the root plus the padding for a fixed 41-block message, then
bridges a later 32-block prediction into one leaf. The stored edge path reaches
the root and the revealed prediction is rehashed against the commitment.
The manual routes use handwritten AES and array-indexed leaf/edge routing and
match the reference exactly: leaf `006d`, commitment `450c`, 41 blocks and
182,588 counted calls. All 256 leaf paths are checked through manual AES.
[HerdingFull.lean](../lean/HerdingFull.lean) proves saved-edge path
correctness, the later bridge and actual-length padding commitment, and the
concrete final AES step from root `98db` to commitment `450c`. This models the
core [Kelsey–Kohno paper](https://eprint.iacr.org/2005/281.pdf) argument;
search existence and the full diamond transcript are runtime-checked.

Same-state collision search has a pigeonhole termination proof. Cross-state
image intersections are not guaranteed for an arbitrary compression function;
those searches are bounded and raise an exception if an intersection is absent.
The returned fixture constructions have deterministic, fully checked validity.

## MD4 research result

Challenge 55 implements Wang's word differential

```text
Delta m1  =  2^31
Delta m2  =  2^31 - 2^28
Delta m12 = -2^16
```

with Naito et al.'s corrected message modification. The public solver checks
Wang's published collision, Naito's published collision and a collision generated
from Naito's random starting block. The handwritten MD4 hash and explicit
word-encoding/differential route agree with the reference route in Python and
C#. [MD4Generated55.lean](../lean/MD4Generated55.lean) certifies that the
actual generated pair, produced directly from the random starting block printed
in Naito's report, has digest `587fad7f…5fbe`. It checks both unpadded compression states
and ordinary padded MD4 digests through the independent Set 4 implementation.

The paper corrections, implementation traps and conditional retry arithmetic are
in [MD4_ERRATA.md](MD4_ERRATA.md).

The [trace-to-digest bridge](../lean/MD4CollisionBridge55.lean) proves that
equal final 48-step traces for two 64-byte messages imply equal padded MD4
digests, including the byte-parser and padding-continuation steps. Deriving
that trace equality from the full Wang/Naito path is still open.
The [encoded-candidate bridge](../lean/MD4WordEncoding55.lean) applies the
result to the exact 64-byte messages emitted by the Wang word encoder. It
also proves the parser recovers every original little-endian word, so the
path checker's word trace equals the encoded message's MD4 trace. Proving
that all 126 path conditions make the two word traces equal remains open.
The [terminal-state proof](../lean/MD4TailTrace55.lean) reduces that remaining
claim to equality of the four outputs at steps 44–47, and proves those four
equalities are exactly equivalent to equality of the final 48-step state.
The [unaffected-suffix proof](../lean/MD4DifferentialSuffix55.lean) goes
further: the Wang pair reads identical message words in operations 41–47,
so equality of states immediately after operation 40 suffices for the
collision. Proving that state equality from the corrected path is still open.
The [first-difference proof](../lean/MD4WangFirstDifference55.lean) begins
that chain: the first paired operation is equal, the word-1 edit toggles
bit 6 in the second output, and the path's cleared-bit condition makes
the difference `+2^6`. The [third-operation proof](../lean/MD4WangThirdDifference55.lean)
shows the path shields the Boolean choice from that toggle and that the
`m2` edit produces Wang's signed `-2^7 + 2^10` output difference. The
[fourth-operation proof](../lean/MD4WangFourthDifference55.lean)
then derives the `b1` difference `+2^25` by propagating both incoming word
differences through MD4's Boolean choice and applying the path's bit guards.
The [fifth-operation proof](../lean/MD4WangFifthDifference55.lean) uses the
next three selector/data guards and unchanged `m4` to prove the paired `a2`
outputs are equal. The [sixth-operation proof](../lean/MD4WangSixthDifference55.lean)
shows that `a2` shields the remaining `b1` and `c1` differences, while the
`d1` change produces the signed `+2^13` difference in `d2`. The
[seventh-operation proof](../lean/MD4WangSeventhDifference55.lean)
derives `c2`'s `-2^18 + 2^21` difference, including the borrow across its
four affected bits. The [eighth-operation proof](../lean/MD4WangEighthDifference55.lean)
derives `b2`'s `+2^12` difference from the carry across two set bits.
The [ninth-operation proof](../lean/MD4WangNinthDifference55.lean) derives
`a3`'s `+2^16` difference from the three changing Boolean-choice inputs.
Operations 16–40 remain open.

The [tenth-operation proof](../lean/MD4WangTenthDifference55.lean)
transports the four paired state words and proves the `d3` chooser's XOR
mask `0x001c7000` directly from the path, including its shielding guards.
It proves the signed pre-rotation `+0x3000 - 0x40000` change, identifies
the MD4 rotation-7 step, and derives the complete `d3` output difference
`+2^19 + 2^20 - 2^25` with guarded carry/borrow lemmas.

The [eleventh-operation proof](../lean/MD4WangEleventhDifference55.lean)
derives `c3`'s `-2^29` difference: one chooser bit removes the earlier
`c2` increase before rotation 11. The
[twelfth-operation proof](../lean/MD4WangTwelfthDifference55.lean)
shows that `b3`'s chooser is unchanged, leaving the `b2` difference
to rotate into `+2^31`. Both proofs derive their guards from the full
Wang path and pass the axiom audit.

The [thirteenth-operation proof](../lean/MD4WangThirteenthDifference55.lean)
derives `a4`'s `+2^22 + 2^25` difference. It proves that the `a3`
and `m12` differences cancel, the chooser adds bits 19 and 22, and
rotation 3 maps them to clear output bits. Its 19 public theorems
pass the axiom audit under `-M 2048`.

The [fourteenth-operation proof](../lean/MD4WangFourteenthDifference55.lean)
derives `d4`'s `-2^26 + 2^28` result from the selector change and two
carry arguments around rotation 7. It uses the specified path bits
without assigning a value to `d4[27]`.

The [fifteenth-operation proof](../lean/MD4WangFifteenthDifference55.lean)
shows that `c4` is equal after a bit-29 chooser increase cancels the
earlier `c3` decrease. The
[sixteenth-operation proof](../lean/MD4WangSixteenthDifference55.lean)
derives `b4`'s `+2^18` difference from the shielded chooser and a
high-bit rotation. Together, these finish the first-round trace under
the full Wang path.

The [first second-round proof](../lean/MD4WangSeventeenthDifference55.lean)
transports the paired first-round state into `a5` and proves that the
majority selector loses bits 26 and 28 under the path guards. It then
proves the exact unrotated input difference `+0xee400000` and uses the
guarded carry across rotation 3 to derive the signed operation-16
output difference `+0x72000000`. The host trace checks that result on
4,034 path-passing candidates.

The [following `d5` proof](../lean/MD4WangEighteenthDifference55.lean)
shows how `a5`'s signed change becomes a fixed XOR mask under the path
bits. Its majority change cancels the `d4` change before rotation, so
the paired `d5` outputs are equal. Both results are checked against the
host trace on 4,034 path-passing candidates.

The [next `c5` proof](../lean/MD4WangNineteenthDifference55.lean)
uses the five `d5=a5` and `d5=b4` path relations to shield every
changed bit in its majority function. Its preceding `c4` value and
message word `m8` also agree, yielding identical paired `c5` outputs.

The [`b5` proof](../lean/MD4WangTwentiethDifference55.lean) uses the
four `c5=d5` path relations to shield the changed `a5` bits. The `b4`
and `m12` changes give an unrotated `+0x00030000`; the clear `b5`
bit 31 rules out a wrap carry, so rotation 13 yields `+0x60000000`.

The [`a6` proof](../lean/MD4WangTwentyFirstDifference55.lean)
converts `b5`'s signed change into a fixed XOR mask, uses the
`c5=d5` path relations to shield both affected majority bits, and
derives `+0x90000000` after the path-controlled rotation-3 carry.

The [`d6` proof](../lean/MD4WangTwentySecondDifference55.lean)
turns the `a6` change into a fixed XOR mask and uses the path's
`b5=c5` bit and opposite `a6`/`b5` bits to show the majority value
is unchanged. With equal `d5` and `m5`, the paired `d6` outputs agree.

The [`c6` proof](../lean/MD4WangTwentyThirdDifference55.lean)
uses cyclic symmetry of MD4's majority function to carry the same
shielding argument forward with the path's `d6=b5` bit-28 relation.
Equal `c5` and `m9` then give equal paired `c6` outputs.

The [`b6` proof](../lean/MD4WangTwentyFourthDifference55.lean)
uses the path's `c6=d6` bit-28 and `c6≠d6` bit-29/31 relations to
derive a majority decrease of `0x60000000`. It cancels the `b5`
increase before rotation 13, giving equal paired `b6` outputs.

The [`a7` and middle-run proof](../lean/MD4WangTwentyFifthDifference55.lean)
shows that `a6`'s `+0x90000000` and `m2`'s `+0x70000000` cancel.
All four paired state words reunite after `a7`; a generic index lemma
then carries equality across operations 25–34, which read only
unchanged message words.

The [third-round proof](../lean/MD4WangThirdRound55.lean) formalizes
the two final Wang/Naito sign checks. At operation 35, the `m12`
decrement toggles b9's high bit; at operation 36, that parity change
combines with `m2` into a single input-bit decrement that toggles
a10's high bit. These paired toggles cancel in `d10` and `c10`, then
the remaining state-word toggles cancel in `b10` and `a11`.
The [collision bridge](../lean/MD4WangCollision55.lean) proves that
the complete 126-condition path yields equal MD4 digests and that the
two encoded messages are always distinct. The
[source-selection bridge](../lean/MD4WangSourceSuccess55.lean) proves
that every candidate returned by the modeled source selector is a
collision; its final verifier cannot reject that candidate. The modeled
finite search has a deterministic all-zero fallback and zero exhaustion;
arbitrary-input Python/C# control-flow refinement remains open.
[`MD4HostRetry55.lean`](../lean/MD4HostRetry55.lean) strengthens that
model at the byte boundary: it proves the fallback input is exactly 64 zero
bytes, the one-based outer attempt count never exceeds the random budget plus
one, and every returned byte pair is distinct with equal fully padded MD4
digests. Its registered audit has only standard Lean axioms. The C# manual
outer verifier now parses the candidate with the same explicit little-endian
loader as the modifier and byte bridge; the concise route retains the native
reader.

The [executable Lean source](../lean/MD4ExecutableSource55.lean)
composes the checked correction stages into one `Option` program.
Its [success proof](../lean/MD4WangExecutableSuccess55.lean) connects
the program's returned block to the selector and collision bridge;
the [paper-variant fixture](../lean/MD4ExecutableFixture55.lean)
certifies the exact prepared block and index-7 fallback that Python
and C# observe. The
[three-way source comparison](../scripts/check_md4_source_parity.py)
matches all 15 correction-stage blocks on 644 structured and seeded
starting blocks. The six C5 and three B5 bit stages expose intermediate
blocks; both unchanged and changed outputs occurred at every stage in this run.
[`MD4SourceStageTrace55.lean`](../lean/MD4SourceStageTrace55.lean)
proves that observing these stages leaves the modeled result unchanged for
every starting block, that every checked modifier stage completes, and that
the trace followed by selection equals the executable one-attempt model.
The host code comments out shield rejection in its three A6 repairs, D6
repair, and three C6 repairs. Lean now defines those guard-free host branches
and proves they equal the checked branches whenever the previously proved
shields hold. The proof covers the complete ordered A6 and low-C6 loops,
including preservation of the later shields after earlier repairs, and
composes the entire late A6/D6/C6 sequence under its stage-specific shields. It does
not yet establish the entire Python/C# modifier correspondence.
The separate
[one-attempt comparison](../scripts/check_md4_attempt_parity.py) checks the
selector and final candidate across all three languages (52 tested inputs in
the current focused run). C# now serializes all MD4 words and length fields
explicitly in little-endian order, matching Python and the Lean message
encoding. Both hosts now pad correctly across the 55/56 and 63/64 byte
boundaries; the boundary digests agree with their independent MD4 routes.
These finite host
checks do not yet prove arbitrary-input Python/C# refinement; the modeled
fallback does not require a random-search probability bound.

[`MD4ModificationCore.lean`](../lean/MD4ModificationCore.lean) proves that
all 48 MD4 steps use one of eight certified rotations and a valid indexed
message word. For each of the three Boolean round functions, the 32-bit
modeled backward word operation corresponding to the Wang/Naito modifier is a two-sided inverse of
the forward step and rewrites the actual Lean MD4 round-step output to any
requested word while preserving all other message words. Lean now also constructs a sixteen-step first-round modifier. It proves that
each rewritten message word leaves all preceding round states unchanged, that
every requested first-round output is achieved, and that the result agrees with
the actual `List.range` fold in MD4 compression.
[MD4SuffixRepair55.lean](../lean/MD4SuffixRepair55.lean) proves that
changing `m5` can be followed by backward recomputation of the ten later
first-round words, restoring their requested outputs without disturbing
earlier steps. [MD4NaitoThird55.lean](../lean/MD4NaitoThird55.lean)
proves that all submasks of the certified 19-bit free mask preserve the
`a4`, `d4`, `c4` and repaired `b4` outputs on the generated block. It now
constructs actual 16-word candidate blocks and proves that all `2^19`
submasks preserve the complete final first-round state and the second-round
state through `b5`. Lean proves that the incremental `m11 ± 2^k` route,
using the same fixed 19 positions as the handwritten Python and C# code,
produces exactly the inverse candidate for every selected submask. Both
languages agree on the exact Lean-certified full-mask candidate and 64
mixed-mask comparisons. The later Wang/Naito
correction chain and its success distribution remain separate obligations.
[MD4A6Correction55.lean](../lean/MD4A6Correction55.lean) formalizes the next
skipped-`m4` correction. It proves that Naito's signed `m1` update toggles
exactly one `d1` bit and that the paper's set `b1` bit shields the unchanged
`m4/a2` step. Repairing `m2`, `m3` and `m5` then restores the first round
and the second round through `b5`. A separate inverse route reaches an
arbitrary requested `a6` output when the checked `a2` condition holds. Matching
Python/C# helpers reject cases that break `a2`; independent Python step
replay and cross-language fixtures check successful cases. Both also expose
Naito's signed `m1 ± 2^k` update. The
[signed-bit proof](../lean/MD4A6SignedBit55.lean) now shows the selected
`a6` bit always flips for either sign; modular carries may also affect
higher bits. The [ordered `a6` proof](../lean/MD4A6Ordered55.lean)
models all three skip/correct/reject branches and their executable
wrapper. From the three `b1` shield bits it proves all three targets,
preservation of the earlier targets, and an unchanged second-round state
through `b5`. The [source-shield proof](../lean/MD4A6SourceShield55.lean)
establishes those bits after all sixteen source-shaped first-round writes.
The [shield-transport proof](../lean/MD4A6ShieldTransport55.lean) carries
the exact `b1` word through every `a5` branch and the guarded `d5`
bit-18 and four-high-bit stages. The [c5](../lean/MD4A6C5Shield55.lean)
and [b5](../lean/MD4A6B5Shield55.lean) source-branch proofs keep those
shields intact, and the [composition theorem](../lean/MD4A6SourceCompletion55.lean)
proves that the checked `a6` stage succeeds and meets all three targets
after the exact preceding source sequence. The
[signed `d6` bit proof](../lean/MD4D6SignedBit55.lean) establishes the
bit-28 flip under either m5 sign, and the
[ordered `d6` branch](../lean/MD4D6Ordered55.lean) conditionally skips,
repairs, or rejects while preserving the three `a6` targets. The
[source-shield proof](../lean/MD4D6SourceShield55.lean) establishes the
required `b2` bit after all sixteen first-round writes. The
[transport proof](../lean/MD4D6ShieldTransport55.lean) preserves it through
the complete `a5/d5` source stages. The
[c5](../lean/MD4D6C5Shield55.lean), [b5](../lean/MD4D6B5Shield55.lean)
and [a6](../lean/MD4D6A6Shield55.lean) transport proofs carry both shield
sets into the [source-to-d6 composition](../lean/MD4D6SourceCompletion55.lean):
the checked d6 branch succeeds and preserves all three a6 targets for
every initial block. The [signed c6 proof](../lean/MD4C6SignedBit55.lean)
and [lower-bit proof](../lean/MD4C6LowerBit55.lean) show that both signs of
the m9 edit flip their selected bits, that the bit-29 edit preserves bit 28,
and that the distinct high-bit correction preserves bits 28 and 29. The
[ordered low c6 stage](../lean/MD4C6OrderedCompletion55.lean) establishes
both targets and preserves the trace through d6 when its b3 shields hold;
the [source first-round proof](../lean/MD4C6SourceShield55.lean) establishes
those shields after all sixteen writes. The
[a5/d5 transport proof](../lean/MD4C6ShieldA5D555.lean) carries both
selector bits through the complete preceding a5 and d5 stages. The
[checked high-bit stage](../lean/MD4C6HighOrdered55.lean) proves its target
and preserves the two low targets under its separate prepared guard. Carrying
both guard sets through c5/b5/a6/d6 and composing all three c6 branches are
now proved in [the source-order c6 module](../lean/MD4C6ShieldSource55.lean).
[The Naito selection module](../lean/MD4NaitoSearch55.lean) models the
index-zero b9/a10 early return and the 524,287-index fallback, proves the
full-path/digest filter is sound, and certifies the generated block takes the
early branch. [The source-to-selection theorem](../lean/MD4SourceSelection55.lean)
feeds the source-order c6 output to that selector and proves every accepted
result is a distinct MD4 collision. A one-bit variation of the paper's random
starting block tests fallback selection at index 7 in both languages, with
read-only observers checking the exact prepared block;
[its Lean certificate](../lean/MD4NaitoFallback55.lean) proves that indices
1–6 fail, the full search selects 7, and the result is a distinct collision.
The [source fixture certificate](../lean/MD4NaitoSourceFixture55.lean) now
checks the same input through first-round/a5/d5/c5/b5/a6/d6/c6 stages into
that fallback block; both hosts' stage observers agree byte-for-byte.
Source-to-host refinement,
candidate existence for sampled blocks, the complete later-round success
argument, and the actual per-attempt probability remain open.
[The free-mask source proof](../lean/MD4NaitoSourceFinalShield55.lean)
now connects the actual checked a5/d5/c5/b5/a6/d6/c6 execution to the
Naito search's 19-bit shield invariant. It proves that the same prepared
block satisfies the first 124 path conditions and the shields needed for
all indexed trials to rejoin the first-round state and preserve c6.
[The trial path proof](../lean/MD4NaitoTrialFullPath55.lean) now shows
that every indexed trial retains all 124 pre-tail path conditions and that
the full path test reduces exactly to the b9/a10 sign pair.
[The source selector proof](../lean/MD4NaitoSourceSelectionPath55.lean)
shows that any selected trial already has the full path; the final verifier
checks distinctness and digest equality. Selection existence and the total
failure bound remain open.
[MD4SkippedRepair55.lean](../lean/MD4SkippedRepair55.lean) proves the common
four-step compensation pattern at arbitrary first-round offsets. Its
[d6](../lean/MD4D6Correction55.lean) and
[c6](../lean/MD4C6Correction55.lean) specializations prove exact inverse
targeting through `m5` and `m9`, respectively, preservation of the earlier
second-round state, and the paper's set-`b2`/set-`b3` shielding conditions.
They also prove the actual signed word updates toggle only the intended
first-round `d2`/`d3` bit, including modular wraparound. Python and C#
implement the same checked repairs and replay the resulting later-round
output, which may have carries. The separate
[c6 bit-32 module](../lean/MD4C6Bit32Correction55.lean) proves the
no-carry m6 increment and the four local MD4 choice/compensation equations.
It composes them into a general five-step register-state rejoin theorem,
connects that theorem to the actual MD4 prefix, and proves that the exact
three-word correction preserves the full first round for every block satisfying
the prepared bit guards. It further proves the second-round state through `d6`
is unchanged and that `m9 - 2^22` always flips `c6`'s high bit.
It also certifies a prepared block whose correction
recovers the generated collision block exactly. Python and C# reject missing
guards and agree on that byte-for-byte round trip. The complete later-round
success argument remains open.
[The c5 bit-32 module](../lean/MD4C5Bit32Correction55.lean) proves Naito
Table 3's m14-to-c4 update, the b4/a5/d5 shielding conditions, and the
bit-31 carry into c5's high bit on the actual MD4 trace for every prepared
block. Python and C# require and replay all five guards, including the
lower carry bit; both reject a deliberately missing-carry fixture. A
kernel-checked prepared block also shows that Table 3's printed full-word
equation omits a rotated carry bit, even though the target high bit is right.
[The c5 bit-29 module](../lean/MD4C5Bit29Correction55.lean) handles the
other production `m14` branch. It proves that the four bit-19 selector
guards preserve `b4`, `a5`, and `d5` and flip zero-based `c5` bit 28 for
every prepared block. Python and C# now enforce and replay these guards;
both reproduce the same prepared fixture and check guarded random blocks.
The [signed m8 proof](../lean/MD4C5M8Correction55.lean) covers the two
adjacent `c5` correction branches. It proves the conditional signed edit
changes exactly one `a3` bit, the `m9`–`m12` inverse repair restores the
first-round state, `a5`/`d5` stay fixed, and zero-based `c5` bits 29 and 30
flip. Lean certifies the same two exact blocks as the Python/C# checks;
the production routes now replay the protected steps and target bits.
The [source-order signed m8 loop](../lean/MD4C5M8Loop55.lean) composes
the conditional bit-29 and bit-30 edits. The later edit preserves the
bit-29 equality; both preserve previously met `c5` targets at bits 25,
26, and 28, rejoin round one, and leave the `d5` state unchanged. Lean
also composes this tail with the complete `d5` stage. Bit 30 is the
temporary carry condition used by the following `m14` bit-31 branch.
The [guarded `m14` suffix](../lean/MD4C5M14Tail55.lean) proves the four
Table 3 selector shields survive both signed `m8` edits, so the tail's
bit-30 result supplies the fifth guard. Its checked skip/correct/reject
model fixes `c5` bit 31 on accepted candidates and preserves previously
met `c5` bits 25, 26, 28, and 29 and all five `d5` targets. This suffix
now composes with the [source-order low-to-high `c5` proof](../lean/MD4C5LowTo28.lean),
which handles checked bits 25, 26, and 28, preserves both sets of `m14`
selector guards, and establishes all five `c5` equality targets through
bit 31 from explicit initial guards. The full composition also preserves
all five targets from the preceding complete `d5` loop. Showing that the
generated block establishes the initial `c5` guards remains open.
The [signed d5 proof](../lean/MD4D5M1Correction55.lean) covers the
zero-based d5 bit 18 correction. Python and C# now choose the m4/m5
compensation sign opposite to the signed m1 edit, check the selector shields,
and replay all protected steps. Lean proves the selector and signed-word
algebra, derives all four replayed outputs from the three selector guards,
and proves full first-round rejoin and target-bit correction for every
guarded block with the target bit initially wrong. Exact add and subtract
fixtures agree across all three implementations. In the source-shaped Lean
model, the first-round and `a5` repairs always establish these guards; the
probability of a complete accepted collision remains open.
The [source-shaped Naito prefix proof](../lean/MD4NaitoPrefix55.lean) models
the first four target-output bit edits and backward message-word updates used
by both generators. It proves that those edits establish the three selector
guards and clear `d1` bit 13; every later first-round update to `m4`–`m15`
preserves those facts. It also composes the prepared prefix with the guarded
`d5` correction. The [a5 selector proof](../lean/MD4A5Selector55.lean)
models the signed `m0` edit and the inverse `m1`–`m4` replay used by both
generators. For each of the seven source bit positions, it proves the edit
cannot change `a1` bit 13; every subset of these repairs preserves the three
selector guards and the original `d1` sign. It composes that loop with the
guarded `d5` correction. Subsequent multi-step branches and the full generator
success distribution remain separate obligations.
The [source-shaped high-bit `d5` loop](../lean/MD4D5HighLoop55.lean)
models the four subsequent `m4` edits and inverse `m5`–`m8` repairs at
zero-based positions 25, 26, 28, and 31. Each conditional edit fixes its
selected `d5 = b4` bit, later edits preserve earlier bits, and the whole
loop preserves the first-round state, `a5`, and the special bit-18 target.
Lean composes this loop with the prepared `a5` edits and both outcomes of
the bit-18 test: skipping a matching bit or applying the guarded signed
correction. All five `d5` targets are then proved. The `c5` and later
branches and the per-attempt collision probability still require
source-level proofs.
The [m5/m8/m9 c5 proof](../lean/MD4C5M5Correction55.lean) covers the
zero-based c5 bits 25 and 26. For any 16-word block satisfying four selector
guards, it proves the exact three-word edit, the full first-round rejoin,
preservation through d5, and the c5 target-bit flip. Lean also certifies two
exact blocks shared with the Python and C# manual helpers. The
[inverse m6 fallback proof](../lean/MD4C5M6Fallback55.lean) removes the
`a2/b1` selector guard by solving `m6` for the original `c2` output. It proves
the four-word edit, round-one rejoin, preservation through d5, and target
bits for arbitrary blocks under the three remaining guards. Two further
fixtures have a mismatched selector and changed `m6`; Python, C#, and Lean
agree on their exact bytes. Both production routes replay protected steps.
The [source-shaped first-eight-output model](../lean/MD4FirstLowGuards55.lean)
uses the Naito/multi-step target operations for `a2`, `d2`, `c2`, and `b2`.
For every starting block it proves the three `d2`/`c2`/`b2` bit-16/17
clears, exact inverse-word forcing of those targets, and preservation by
arbitrary later first-round target writes at `m8`–`m15`. It composes the
result with the prepared first-four-output prefix and the `a5`/`d5`/`c5`
loops. The [first-middle-step model](../lean/MD4FirstMiddle55.lean)
continues the exact source-order target writes through `a3` and `d3`.
Python and C# expose those targets as small functions with direct mask
checks. Lean proves that their concise mask form equals the sequential
host XOR assignments, that inverse-word forcing establishes every required,
cleared and reference-aligned bit, and that the `d3` write preserves `a3`,
the low `c5` guards and the prepared `d5` guards. The old `d3` expression
looked like a single huge shift, but language precedence already made it
three separate shifts; this extraction clarifies it without changing its
meaning. The [middle-tail model](../lean/MD4FirstMiddleTail55.lean) continues
with the exact `c3`, `b3`, and `a4` source targets. Their Python and C#
functions replace a long repeated XOR expression with the same explicit
19-bit Naito shield, now also shared by the `d4` write. Lean proves the bit
enumeration, equivalence of the
host XOR and mask forms, every forced and aligned target bit, and preservation
of the earlier first-round outputs and subsequent guards. This completes
the source-shaped first-round target sequence through `a4`. The
[source-shaped `m14` selector model](../lean/MD4FirstM14Guards55.lean)
also follows the exact `d4`, `c4`, and `b4` target writes. It proves their
bit-19/21 selector relations, preserves them through the `a5` and `d5`
repairs, and reduces both `m14` guards to the remaining `a5 = b4` bit-19/21
target. The [full `a5` loop proof](../lean/MD4A5FullLoop55.lean) follows all
seven source positions in increasing order. For either signed `m0` edit it
proves the selected bit flips, every earlier selected bit stays fixed, and
the repaired first-round state, low guards, and selector core survive. The
skip-or-repair loop therefore meets all seven targets, including the `a5 =
b4` bits 19 and 21. This discharges the remaining `m14` selector premise
after the complete `d5` loop. The composed first-round/`a5`/`d5`/`c5`
theorem establishes the five checked `c5` targets and preserves all five
`d5` targets. The new exact first-round composition removes the former
arbitrary `m8`–`m12` target-function premise from this result.
The [source-order low `c5` model](../lean/MD4C5LowLoop55.lean) represents
the bit-25 and bit-26 branches as skip, guarded correction, or rejection.
Each accepted branch meets its target; a guarded bit-26 edit preserves the
bit-25 output and the `d5` state, so two accepted branches meet both targets.
The bit-25 edit preserves all three bit-26 guards: `c2` and `b2` rejoin,
while the one-hot change to a cleared `d2` bit cannot carry into the next
guard bit. Thus initial guards for both bits suffice for an accepted result
meeting both targets. All seven optional `a5` edits preserve the low guards
because they rejoin before `d2`; the full `d5` loop also preserves them: its
signed bit-18 branch replays `d2`, `c2` and `b2`, and every high-bit branch
restores those three outputs individually. The source-order composition now
obtains the low guards from the modeled first-round target writes before
`a5`.
The [low-to-high `c5` composition](../lean/MD4C5LowTo28.lean) proves the
bit-28 `m14` edit preserves bits 25 and 26 and the bit-21 shields used by
bit 31. It then composes all five checked source-order branches, including
the signed bit-29/30 tail, with explicit skip and rejection behavior.
The checked low-bit and bit-28 branches preserve all five prior `d5`
targets; the existing signed-tail and bit-31 proofs carry them to the
final `c5` state. This connects the complete `d5` loop to the full `c5`
stage with the first-round `m14` selector relations supplied by the modeled
writes and the final `a5 = b4` relation supplied by the full `a5` loop.
The remaining later-round correction chain and code-specific success bound
remain open.
[MD4SecondRound55.lean](../lean/MD4SecondRound55.lean) additionally proves
that a general `m11` replacement followed by four-word repair preserves
`a5`, `d5` and `c5`, and changes `b5` exactly when it changes repaired `m12`.
The handwritten Python and C# routes check this relation across all 32
individual `m11` bit changes on several blocks.
[The b5 bit-correction proof](../lean/MD4B5BitCorrection55.lean) now proves
the exact `m12` compensation in the full four-word repair for any block and
replacement `m11`, the Boolean selector rule for any changed b3 mask, and a
general signed `m12`-to-`b5` bit-flip rule. Its two generated-block
certificates prove `-2^16` and `+2^18` changes to `m12`, which flip
zero-based `b5` bits 29 and 31 respectively; Python and C# check these
signed deltas as well as the full output words. Full-trace theorems also
derive both flips directly from explicit b3 and choice-term guards; Lean
certifies those guards for the generated variants. The production modifier's
different `m10` high-bit route now has a
[Lean fixture certificate](../lean/MD4B5M10Correction55.lean) for its four
selector guards, exact `m10/m12/m14` changes, first-round rejoin and `b5`
flip, plus arbitrary-word lemmas for the carry-free `c3` increment and
`b3`/`a4`/`d4`/`c4` preservation. A general arbitrary-block theorem proves
the full first-round rejoin and `b5` flip under those four guards. Both
generators now reject missing guards and replay the protected outputs before
accepting the branch. The same Python/C# helper now checks the `m10` bit-28
variant with exact fixture parity and guarded random blocks. A
[Lean proof](../lean/MD4B5M10Bit28Correction55.lean) also establishes its
arbitrary-block guarded correction and bit-28 flip. The production `m11`
bit-29 route now checks the two
additional `c3`/`d3` bits needed by its `m12` compensation and replays its
first- and second-round outputs in Python and C#. A
[separate Lean proof](../lean/MD4B5M11Production55.lean) establishes its
exact three-word correction and `b5` bit-29 flip for arbitrary guarded
blocks. The [first-round-to-b5 bridge](../lean/MD4B5FirstRoundBridge55.lean)
now proves that the exact source-shaped `a3`–`d4` target writes establish
all four bit-28 guards, all five bit-29 guards, and all four bit-31 guards
for every initial block. It connects the source's first-round trace to the
three production modifier proofs, so each individual correction is proved
to rejoin round one and flip its designated `b5` bit without a separate
guard assumption. The [guard-transport proof](../lean/MD4B5GuardTransport55.lean)
now carries all thirteen guards through the seven-position `a5` loop, the
complete `d5` loop, and every accepted `c5` branch. For the signed `m8`
corrections, it uses the exact d3–d4 replay and unchanged a3 selector bits;
it does not assume unchanged m10–m12 words. The source-order composition
produces a block with all five checked `c5` targets and every `b5` guard.
[The ordered `b5` branch proof](../lean/MD4B5Ordered55.lean) models the
actual bit-28, bit-29, bit-31 skip/correct/reject stages. It proves each
guarded edit preserves the state through `c5`, that bit 29 keeps the bit-28
target and the bit-31 selector guards, and that bit 31 keeps both lower
targets. The [stage composition](../lean/MD4B5OrderedCompletion55.lean)
proves all three branches accept in sequence from the guards above, meet
all three `b5` targets, and retain all five `c5` targets. A reusable
three-stage `Option` theorem also proves that the executable wrapper
returns that certified final block, under the 2 GB Lean limit. The
later-round correction chain and the full search's
per-attempt success bound remain open.
[MD4Probability55.lean](../lean/MD4Probability55.lean) checks the exact
`21/1024` count in a ten-fair-bit model and the missing majority-bit condition.
The 309-attempt outer budget would reach `2^-128` if each fresh attempt,
conditional on previous failures, succeeded with probability at least `1/4`.
This premise has not been established for the actual modifier. The production
solver instead completes deterministically using the certified zero-block
source after those attempts. Hash verification prevents a false result.
The Lean probability model also proves the same 309-attempt bound for
nonidentical conditional failure factors, provided each is at most `3/4`;
independence of the attempts is not required for that implication.
[Naito et al.'s original report](https://ipsj.ixsq.nii.ac.jp/records/44758)
reevaluates Wang's attack at about `2^-5.61`, gives `1/4` for its corrected
Wang procedure, and describes a further third-round method with success
probability almost one. Applying one of those figures to this exact
Python/C# search requires a proved correspondence between its sampling,
guarded branches, and the paper's experiment; the retry calculation alone
does not establish that correspondence.

## RC4 bias experiment

Challenge 56 contains a direct KSA/PRGA implementation checked against
[RFC 6229](https://www.rfc-editor.org/info/rfc6229/). `Rc4CookieOracle` samples a
fresh 128-bit key for every encryption, and `collect_modes` performs the real
z16/z32 experiment. The attack aligns cookie bytes with zero-based positions
15 and 31 and calibrates the keystream modes through the same oracle.
The [Lean RC4 core](../lean/RC4Core.lean) models the KSA/PRGA with a
permutation-valued state, proves that finite-stream and position-based outputs
agree, and checks all 32 bytes of RFC 6229's 128-bit-key vector when run.

The default solver reports an incomplete experiment without claiming a
recovered cookie or a guaranteed sample budget. Supplying `sample_count` runs
the actual oracle experiment; smaller runs return an uncertified candidate.
The `recovered` field stays empty until every histogram passes the certificate;
the exploratory guess is available separately as `candidate`.
The primary RC4
TLS research reports that repeated independent encryptions and statistical
analysis are central to plaintext recovery and measures success at `2^26` and
`2^32` sessions for its richer estimator
([AlFardan et al., full paper](https://www.isg.rhul.ac.uk/tls/RC4biases.pdf)).
The paper reports multiple biased competitors at `z16` and `z32`, so the
earlier blanket `1/256` competitor bound was unsupported. For a *hypothetical*
gap of `7/160000`, the exact mode-only candidate budget is 147,330,612,245
samples per alignment, including two calibration histograms. The stricter
conditional total-failure budget for the certified solver is
626,938,866,939 samples per alignment. Both are illustrative calculations,
not RC4 guarantees. With a supplied gap, the solver enforces the corresponding
half-expected-gap margin alongside its empirical confidence threshold. A
deterministic point-mass key fixture recovers both a 17-byte secret and the
complete 30-byte cookie in both languages, exercising both z16 and z32; it is a test of the pipeline, not
evidence for a gap under random RC4 keys. The implemented fixed-sample
empirical certificate
instead calibrates the actual keystream modes and checks every mode margin
using a Hoeffding/union bound over all ordered byte pairs. It bounds the
probability of an incorrect *certified* recovery by `2^-129`. A separate
conditional gap bound controls the chance of returning no answer; their sum
is at most `2^-128` when all formal premises hold. An unconditional
certificate remains pending.
The paper's richer recovery method uses complete distributions. Python and
C# now also implement an all-bin reference estimator with exact integer
logarithm weights and a strict runner-up margin certificate, alongside the
mode and exploratory floating-point likelihood routes. The official
30-byte full-reference experiment completed all 16,271,766,400 planned
queries. The independent Python auditor confirmed all 30 recovered bytes
and all 30 required host margins against the C# checkpoint and result.
The paper's empirical bias plots do not by themselves establish an exact
uniform-128-bit-key distribution gap.
See [RELIABILITY.md](RELIABILITY.md).
The [Challenge 56 bias audit](RC4_BIAS_AUDIT.md) records the full estimator,
exact affinity bounds, observable guard, and current statistical gap. Lean
proves a conditional `2^-128` total-failure theorem for independent fresh
calibration and attack keys, including guard rejection, wrong output, and
missing margin. Its explicit premise is that the *exact* z16/z32 RC4 laws
lie inside specified bin, mode-gap, and XOR-distance bounds. Those
inequalities remain unproved for actual RC4, and the current host run
uses the published fixed table rather than fresh calibration. Its result
is therefore a candidate, even if the margin guard passes.

## Lean guarantees and limits

The Set 7 audit checks its public theorems: exact CBC-MAC bridge algebra,
compression-boundary arithmetic, iterated-hash continuation, expandable and
diamond path preservation, Wang/Naito probabilities and vectors, the Table 7
Boolean correction, XOR mode recovery, certified-winner event coverage, and
finite-measure union bounds. The separate
[RC4 concentration proof](../lean/RC4Concentration.lean) derives the count-margin
Hoeffding bound for independent fresh-byte samples and closes the exact
`2^-129` certified-error threshold and a conditional `2^-128` total-failure
theorem. It also proves that independent keys
yield independent RC4 outputs and that ciphertext distributions are XOR
translations of keystream distributions. A separate theorem bounds all
8,160 true-margin shortfall events under an explicit positive mode-gap
assumption; the exact integer budget formula and its real-number conversion
are formally proved as well. The finite-scan winner, Boolean certificate, 256-bin count loop, both
calibration positions, and XOR reconstruction of all 30 cookie bytes are
modeled and proved in [RC4Alignment.lean](../lean/RC4Alignment.lean). The
conditional `2^-128` theorem now bounds either no certificate or a wrong
recovered cookie in that executable Lean model. None establishes that gap for actual RC4. Actual
key-generator independence, executable refinement, and an RC4 bias-gap or
other unconditional completeness argument remain open.

Across Sets 1–7, the audit rejects
missing or duplicate entries, `sorry`, `native_decide`, custom axioms, and
dependencies beyond Lean's standard foundational axioms. The models prove the
mathematics they state; they are not compiler-level refinement proofs of AES,
zlib, Python, C# or the operating-system RNG.

## Validation

[test_set7.py](../tests/test_set7.py) checks all challenge entry points,
protocol rejection paths, exact construction invariants, both paper vectors,
minimal retry inequalities, the RFC RC4 vector, every CLI output and the full
Python/C# JSON report. [Checks.cs](../CSharp/Set7/Checks.cs) runs the corresponding
C# checks. [AuditSet7.lean](../lean/AuditSet7.lean) and [AuditSet7CBCMAC.lean](../lean/AuditSet7CBCMAC.lean) and [AuditSet7CBCMAC50.lean](../lean/AuditSet7CBCMAC50.lean) and [AuditSet7LZSS.lean](../lean/AuditSet7LZSS.lean), plus the five
`AuditSet7Joux*.lean` files [AuditSet7ExpandableFull.lean](../lean/AuditSet7ExpandableFull.lean) and
[AuditSet7HerdingFull.lean](../lean/AuditSet7HerdingFull.lean) cover every new theorem.
