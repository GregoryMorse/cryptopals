# Fixed XOR: implementation, proof, and teaching notes

The film in [Video1_2.py](../VideoPlan/Video1_2.py) runs **15:52**.
[Scenes1_2.py](../VideoPlan/Scenes1_2.py) contains its Manim presentation.
Source cards come from the executable Python, C# and Lean files rather than
presentation copies. Code appears one language at a time, in pages of at most
eight lines; the lower corners stay available for the recorded presenter.

The previous episode is [Hex to Base64](https://www.youtube.com/watch?v=T0Yp43G-2Ug).
The official [fixed-XOR challenge](https://cryptopals.com/sets/1/challenges/2)
supplies these vectors:

| Buffer | Compact hexadecimal |
|---|---|
| Left | `1c0111001f010100061a024b53535009181c` |
| Right | `686974207468652062756c6c277320657965` |
| Result | `746865206b696420646f6e277420706c6179` |

All three represent 18 bytes. The output can be interpreted as ASCII
`the kid don't play`; the primitive operates on arbitrary bytes.

## Solution contract

`fixed_xor` and `FixedXor` produce fresh byte buffers, preserve both inputs,
accept empty buffers and reject unequal lengths. Hexadecimal conversion belongs
at the boundary. Both interfaces accept compact ASCII hex in either case and
reject whitespace, prefixes, odd lengths and non-hexadecimal characters.

Python uses strict zip: a mismatched length raises `ValueError` when the
generator is consumed to build the result. C# checks lengths before allocating,
reads through `ReadOnlySpan<byte>`, and returns a new byte array. Byte operands
are promoted to `int` for XOR; their high bits are zero, so the result still
fits in a byte. See Microsoft's
[operator documentation](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/operators/bitwise-and-shift-operators).

The algorithm takes O(n) time, O(n) storage for its returned buffer, and constant
extra bookkeeping in the usual byte-operation cost model. This is not a CPU-cycle
claim. Growing Python integers require a different cost model from bounded words.

## Checked Lean model

[Solution1_2.lean](../lean/Solution1_2.lean) models a byte as `BitVec 8`.
Its public operation checks equal list lengths and returns an `Option`.
The shared [Hex.lean](../lean/Hex.lean) decoder also serves challenge 1.

The kernel checks byte cancellation, list cancellation, output length for
equal-length inputs, symmetry, mismatch rejection, and the complete official
hexadecimal result. Cancellation of the guarded operation includes the second
length check: the first result has the required length.

These are proofs about the pure Lean model. They do not certify Python, C#,
their libraries, or their runtimes. No project-added axioms, `sorry`, or
`native_decide` are used. [AuditSet1.lean](../lean/AuditSet1.lean) prints the
actual foundational dependencies separately from the executable's stdout:
`propext`, `Quot.sound`, and, for guarded cancellation and the challenge vector, `Classical.choice`.
Separating the audit keeps the filmed terminal output honest and reproducible.

## Legacy material coverage and corrections

The original animation is preserved in
[VideoPlan/legacy/manim_2019.py](../VideoPlan/legacy/manim_2019.py).
The new film covers its bitwise material in these chapters:

| Original topic | New treatment |
|---|---|
| AND, OR, XOR truth tables | Separate tables with aligned columns; XOR row highlights |
| Boolean multiplication / addition modulo two | AND = ab, XOR = (a+b) mod 2, OR = a+b-ab for bits |
| NOT and bitwise language syntax | Operator page, then explicit signed/fixed-width examples |
| Left/right shifts, powers of two, division and remainder | Animated 13 << 2, 13 >> 2 and low-bit remainder |
| Low, high and middle fields | Explicit least-significant-bit offsets and equivalent extraction formulas |
| Individual bit set, clear, flip and inspect | Four operations on 1010 at position 2 |
| Rotation left/right | Width in bits, normalized count, masking, identity counts, standard C# APIs |
| Addition/subtraction, increment/decrement, negation | Half-adder, propagated carry, unsigned borrow and modular negation |
| Disjoint fields | OR = XOR = addition only when a & b = 0 |
| Zero testing and comparisons | Direct zero test and an overflowing subtraction counterexample |
| Carry/borrow and performance | Unsigned width contract; signed overflow distinguished; precise cost model |

Concrete corrections:

- **XOR notation:** the old scene used the wedge for XOR. The wedge means AND;
  XOR uses a circled plus.
- **Rotation width:** `sizeof` measures storage in bytes in C#, while shift
  counts are in bits. The width is a stated bit count, and the count is
  normalized modulo it. Zero/full-width counts are identities. For C# uint
  and ulong, use
  [BitOperations rotations](https://learn.microsoft.com/en-us/dotnet/api/system.numerics.bitoperations.rotateleft?view=net-10.0).
  The Python demonstration accepts arbitrary positive widths.
- **Middle-bit extraction:** with width w, field width n, and offset q measured
  from the most significant end, the least-significant offset is p = w-q-n.
  Correct extraction is `(x >> p) & ((1 << n) - 1)`, equivalently
  `(x & (((1 << n) - 1) << p)) >> p`.
  For x=182 (10110110), w=8, n=3, q=2, the answer is 6.
  The legacy mask `(x & ((1 << (n+q)) - 1)) >> (w-n-q)` gives 2.
- **Complement and negative values:** Python has unbounded integers and
  `~x == -x-1`; an 8-bit complement requires `(~x) & 255`.
  Python right shift is floor division, including for negative values.
  See the official
  [Python integer semantics](https://docs.python.org/3/library/stdtypes.html#bitwise-operations-on-integer-types).
- **Signed comparison:** the sign of a subtraction is not a universal comparison
  rule in a fixed-width signed type. In C#, unchecked
  `int.MaxValue - (-1)` becomes the negative `int.MinValue`, although
  `int.MaxValue > -1`. Use the comparison operator.
- **Shift counts:** C# int/uint use the low five bits of the count; long/ulong
  use the low six. Signed `>>` propagates the sign; unsigned `>>` fills with
  zero. C# also has logical `>>>`. The Python count must be nonnegative.
  These differences are documented in the official language references above.
- **Arithmetic cost:** carry propagation is a useful learning model, not a
  prediction that CPU addition takes one cycle per bit. The lesson makes no
  universal instruction-cycle promises.

The Python checks exhaust every byte pair using an independent modulo-two
column oracle, exercise random buffers, and compare rotations with binary
string rotation. Extraction is checked against binary slices. Carry and
half-adder identities are exhaustive over byte inputs. The C# runner checks
every byte pair, buffer properties, malformed inputs, shift behavior, complement,
rotation width, and the comparison-overflow example.

## Record and publish

Open `http://127.0.0.1:8765` after:

```text
python scripts/film.py studio 1.2
```

The 720p recording preview and 4K/60 animation master have the same timeline.
Record with the existing pause/resume studio, NVIDIA Broadcast green replacement,
and maximum detected webcam mode. Save WAV + session, then click
**Prepare YouTube package**. The same server prepares `YouTube1_2.mp4`,
`YouTube1_2.en.srt`, thumbnail and copy-ready upload fields while you pose.
The animation master is silent until you record; no fabricated narration take
or transcript is created. Script SRT timings remain estimates to review against
your performance.

The plan includes title, description, chapters, tags, pronunciation, source
links, thumbnail composition/portrait presets, credits, playlist, audience,
language, caption guidance, card notes and the previous-video end screen.
Links to repository files become public when those files are pushed.
