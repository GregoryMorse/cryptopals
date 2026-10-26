# Historical mixed point addition: exact mathematical proof map

Checkpoint: 2026-10-26. A3b.4 has **85 directly compiled endpoints in 16
modules**, each checked with Lean 4.35.0-rc3 and `-M2048`, with no compiler
diagnostics. The combined freshness/axiom audit passes **4,948 exact
endpoints** across **2,020 local source/audit modules**, with all **2,027
main pins** current. Only `propext`, `Quot.sound` and `Classical.choice`
occur; the original three family queries use `-M2048`. **A3b.4 is closed for its
documented mathematical domains.** See the
[focused receipt](benchmarks/p256-point-mixed-proofs.json).

The preceding [full-addition proof](P256_POINT_ADDITION.md) remains closed.
This extension covers deterministic word arithmetic, finite SIMD operations
and curve group laws. The computed table and literal lookup/word windows
are closed in [their separate map](P256_WINDOW_SELECTION.md). The final
computed-domain scalar group result is closed in [A3c.2b](P256_SCALAR_GROUP.md).
Standalone controls and raw scalar return are closed in
[A3c.2a](P256_RAW_SCALAR.md). The mixed parent release row retains its
separately delegated obligations.

## Pinned source and program boundary

The original Go 1.8.1 assembly listing is
[`p256_asm_amd64.s`](../data/research/go181/p256_asm_amd64.s), SHA-256
`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`.
Its license is retained beside it. The generated
[`point-mixed.json`](../data/research/go181/point-mixed.json) inventories
every arithmetic/dataflow step and every value instruction of the output
tail, with original line numbers. Both pointer-only tail instructions
remain listed. Initial pointer/ABI setup and copying caller arrays into
independent frame arrays are outside this mathematical machine.

The generator validates all scalar transfer macros, frame offsets, each
call's operands and operation order, every output-tail instruction, the
actual four-word Montgomery-one constant and the input flag widths. Its
symbolic execution keeps a right bank across multiplication only after
the literal preservation theorem below has been proved.

## The retained register bank

Mixed addition computes `h*z1`, stores the result, loads `z1²` into the
left bank and multiplies again without reloading the right bank. The
conservative earlier point machine deliberately discards that bank.

`P256MulRegisterFrame` proves that **none of the 156 actual multiplier
instructions writes registers 10–13**. Every instruction prefix preserves
their exact values, for arbitrary initial states. Composing this fact with
the existing complete arithmetic contract justifies retaining `z1`.

`P256MixedSchedule` changes only multiplication's bank effect. Every other
call still invalidates every bank without a proved return contract. The
source schedule succeeds from unknown initial banks, and every prefix has
bounded banks, frame entries and outputs.

## Complete raw arithmetic

For raw operations `M` (Montgomery multiplication), `S` (square), `D`
(the exact historical subtraction) and `B` (the exact inline double), the
ordered computation is:

```text
z1sqr = S(z1)               u2       = M(z1sqr, x2)
h     = D(u2, x1)           zout     = M(h, z1)
z1cub = M(z1sqr, z1)        s2       = M(z1cub, y2)
r     = D(s2, y1)           rsqr     = S(r)
hsqr  = S(h)                hcub     = M(hsqr, h)
s1hcub= M(hcub, y1)         v        = M(x1, hsqr)
v2    = B(v)               xpartial = D(rsqr, v2)
xout  = D(xpartial, hcub)   delta    = D(v, xout)
rtmp  = M(delta, r)         yout     = D(rtmp, s1hcub)
```

There are **18 arithmetic operations and 48 dataflow steps**: three
squares, eight multiplies, six subtractions and one inline double. Every
literal word result equals the corresponding raw integer computation on
all bounded inputs, including noncanonical operands and unsafe ranges.
The six original input components are not all required: the affine right
input uses only `x2,y2`; its supplied `z` component is ignored.

The complete signed raw theorem first executes the existing literal
28-instruction conditional ordinate negation, then the full mixed body
and output tail. It derives the exact bounded returned coordinates,
without a supplied execution trace or curve/range premise.

## Actual sign and SIMD selections

`sign` is loaded by **MOVQ**, so all 64 bits matter. A nonzero sign selects
the exact raw `p-y2` result. In particular, negating raw zero can return
`p` rather than canonical zero. This representation is retained and proved
to decode to the correct field value.

`sel` and `zero` are saved and loaded with **MOVL**, so their **low 32 bits**
control selection. A value such as `2^32` therefore selects the zero branch
for either flag, but selects negation when used as `sign`.

The output machine retains **75 literal value instructions**, including
the two saved-flag loads, scalar-to-vector moves, four 32-bit lane
comparisons, `PSHUFD $0` broadcasts, `PAND`, `PANDN`, `PXOR`, every vector
load and all six output stores. Vectors are bounded 128-bit integers;
`PCMPEQL` compares four separate lanes. Both 64-bit word halves are
reconstructed explicitly.

The proved selection, in priority order, is:

| Condition | Complete returned point |
|---|---|
| `zero % 2^32 == 0` | The signed affine right input, with encoded `z=1` |
| Otherwise, `sel % 2^32 == 0` | The original left input |
| Otherwise | The computed mixed-add coordinates |

The first row wins even if both flags have zero low words. Both bypasses
return their exact group points without any arithmetic range or geometric
premise on the discarded result. The group theorem states the exact
selected result `Q`, `P`, or `P+Q`, and connects signing to `Q` or `-Q`.
The scalar caller must separately justify the meaning of its flags.

## Field trace and exact geometric domain

Write `R=2^256`, with the actual P-256 prime `p`. Seven conditions on the
*computed raw trace* suffice to decode every arithmetic operation:

```text
x1       <= u2       + p
y1       <= s2       + p
2*v      <  R        + p
v2       <= rsqr     + p
hcub     <= xpartial + p
xout     <= v        + p
s1hcub   <= rtmp     + p
```

The computed Boolean checker is proved equivalent to this conjunction.
These are diagnostic mathematical conditions, not added source guards.
They are not claimed necessary for a final output after cancellation.

On that field trace, the source equals `SchoofProjective.addDistinct`
applied to the left projective input and right affine input `(x2,y2,1)`.
In characteristic other than two, agreement with the complete geometric
adder holds **if and only if**

```text
z1 != 0 and (x2*z1² - x1 != 0 or y2*z1³ - y1 != 0 or y1 == 0).
```

Thus finite distinct and opposite points, and coincident vertical
tangents, are included. An infinite left input or coincident nonvertical
inputs are excluded from the arithmetic branch. Differently scaled
projective inputs are covered. The source receives no invented equality
or infinity repair. Its output selections remain separate, fully proved
branches. The concrete field instance reuses the existing recursive Lucas
certificate of P-256 primality.

## Proof modules

| Module | Endpoints | Exact responsibility |
|---|---:|---|
| `P256MulRegisterFrame` | 7 | Static write coverage, every retained-bank prefix and literal call contract |
| `P256MixedSchedule` | 7 | Justified bank effects, sequential composition and every-prefix bounds |
| `P256MixedAlgebra` | 2 | All 18 arithmetic nodes and relational composition |
| `P256MixedRaw` | 3 | Word/raw equality and bounds at every node |
| `P256MixedField` | 3 | Seven computed range conditions and complete field trace |
| `P256MixedGeometry` | 5 | Field formula, exact geometric-domain iff, group law and infinity failure |
| `P256MixedProgram` | 1 | Literal 48-step schedule |
| `P256MixedSource` | 5 | Successful execution, preserved inputs, final frame and prefix bounds |
| `P256SimdLane` | 14 | Exact lane semantics, bounds, masks and broadcasts |
| `P256SimdMachine` | 5 | Literal vector execution, sequential composition and every-prefix bounds |
| `P256MixedOutputProgram` | 1 | Literal 75-instruction output tail |
| `P256MixedOutput` | 5 | Both complete selections, final stores, flag widths and actual encoded one |
| `P256MixedCorrect` | 10 | End-to-end bounded raw return, both dataflow routes and vector output |
| `P256MixedSigned` | 8 | Full-width signing, exact raw return and field sign |
| `P256MixedGroup` | 8 | Exact source domain, both bypasses, signed and concrete group returns |
| `P256MixedWork` | 1 | Exact expanded deterministic work |

The arithmetic core uses **1,738 literal arithmetic instructions and 120
word transfers**. Including 28 negation instructions, eight sign-input/
output word transfers and 75 output-tail instructions gives **1,969 value
instructions** in the stated model. Each call's instruction-prefix proof
comes from its existing literal arithmetic contract.

## Independent checks

[`check_p256_point_mixed.py`](../scripts/check_p256_point_mixed.py) checks
all generated artifacts against the pinned source and independent raw
formulas. Its [receipt](benchmarks/p256-point-mixed-checks.json) records:

- **1,075** complete mixed additions and **26,875** output selections.
- **8,600** literal multiplication calls, with exact retained words checked
  at every instruction prefix.
- **974** safe field cases and **101** unsafe raw cases.
- **270** on-curve group cases, including **30** opposite cases.
- **17** coincident and **16** infinity failure controls.
- Full-width signs `0,1,2^32,2^64-1`, and low-word-aliasing selection flags.

The Python interpreter implements integer word/SIMD arithmetic directly.
Efficient modular inverses and roots are used only by the independent
reference checks. This deterministic mathematical scope adds no sampling
assumption or failure event; window/scalar and delegated release claims
remain outside this checkpoint.
