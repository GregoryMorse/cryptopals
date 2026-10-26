# Historical point-arithmetic primitives

This is A3b.1 of the [mathematics queue](MATHEMATICAL_GAPS.md), within
parent row 37. It contains **124 audited theorem endpoints in 16 modules**.
All 16 modules directly compile with Lean 4.35.0-rc3, no diagnostics and a
2,048 MiB cap. The combined audit passes **4,344 exact endpoints** across
**1,886 local source/audit modules**, with all **1,893 main pins** current.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Every family
query uses `-M 2048`. A3b.1 and all later scoped point-formula/group gates
are closed; see [the final composition map](P256_SCALAR_GROUP.md) and
[the focused proof receipt](benchmarks/p256-point-primitive-proofs.json).

## Exact source correspondence

The unchanged Go 1.8.1 arithmetic listing and BSD license remain under
`data/research/go181`. Its SHA-256 is
`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`.
The generators reject unsupported instructions, preserve source line numbers
and physical register aliases, and check flag/input initialization.
The 107 new instructions are additional to the five already proved
multiplication/square/decoder schedules and their 624 instructions.

| Actual arithmetic block | Instructions | Source data and universal proof |
| --- | ---: | --- |
| `p256AddInline` | 19 | `point-macros.json`; `P256InlinePrograms`, `P256InlineLimb`, `P256InlineCorrect` |
| `p256MulBy2Inline` | 19 | Same modules, including the actual AX carry word and shared fifth-word selector |
| `p256SubInternal` | 19 | `control-programs.json`; `P256SubProgram`, `P256SubLimb` |
| Conditional ordinate negation in mixed addition | 28 | `control-programs.json`; `P256NegProgram`, `P256NegLimb` |
| Conditional 257-bit halving in point doubling | 20 | `half-program.json`; `P256HalfProgram`, `P256HalfWords`, `P256HalfLimb` |

Each complete source program has an exact raw-value theorem and a bound
for every instruction prefix. `WordRegisterControl` extends the existing
carry machine with a latched zero flag, flag-preserving conditional moves,
bit tests, AND and one-bit cross-word shifts. The source parsers verify that
every flag read has a defining instruction. A multiply's undefined zero
flag is never used as a premise. This is a mathematical word machine;
native code generation, pointers, stack ABI and binary execution are separate.

## Raw semantics and the range gap

Write `R = 2^256`, `p = R - 2^224 + 2^192 + 2^96 - 1` and `g = R - p`.
The domains below are **all** `0 ≤ a,b < R`, not just canonical operands.

The source addition returns

```
A(a,b) = a+b                       if a+b < p
         (a+b-p) mod R             otherwise.
```

Its residue is correct **iff** `a+b < R+p`. At and beyond that threshold
the output is below `g`, hence below `p`, but has the wrong field residue.
Thus checking only that an output is canonical is insufficient.
The source doubling is exactly `A(a,a)`.

The complete source subtraction returns

```
D(a,b) = a-b+p                     if b ≤ a and a-b < g
         a-b                       if b ≤ a and g ≤ a-b
         a+p-b                     if a < b ≤ a+p
         R+a-b                     if a+p < b.
```

Its residue is correct **iff** `b ≤ a+p`. In the last branch its output
is also below `g` but has the wrong residue. `P256RawSubtractionWords`
connects both existing manual Python/C# word-loop models to this full raw
formula; the earlier canonical-input theorem alone did not cover this domain.
`P256SubLimb` additionally proves the literal 19-instruction program,
including its actual zero-flag selector.

Conditional negation is `a` when the sign word is zero, and `D(p,a)`
otherwise. Its field residue is correct on every bounded raw input.
Its result can be noncanonical: negating zero returns `p` in this source.
No normalization is inserted in the theorem or the interpreter.

Halving returns

```
H(a) = a/2                        if a is even
       (a+p)/2                    if a is odd.
```

The addition carry is the 257th bit. The original low word supplies the
latched parity, controls all four restores and masks that carry before
the four cross-word shifts. The proof derives all of these steps. It proves
`2*H(a) ≡ a (mod p)` for every raw input and canonical output when `a < p`.
It preserves noncanonical behavior: `H(p+2) = p+1`.

`P256PointPrimitiveAPI` supplies bounded word tuples and exact packed values
for subtraction, halving and signed negation. `P256InlineCorrect` supplies
the corresponding addition/doubling APIs. No successful execution trace,
canonical intermediate or branch outcome is supplied as a proof premise.

## Proof inventory

| Modules | Endpoints |
| --- | ---: |
| `WordRawSelector`, `P256RawAddition` | 16 |
| `P256InlinePrograms`, `P256InlineLimb`, `P256InlineCorrect` | 26 |
| `P256RawSubtraction`, `P256RawSubtractionWords` | 14 |
| `WordRegisterControl` | 6 |
| `P256HalfWords`, `P256HalfProgram`, `P256HalfLimb` | 25 |
| `P256SubProgram`, `P256SubLimb` | 13 |
| `P256NegProgram`, `P256NegLimb` | 13 |
| `P256PointPrimitiveAPI` | 11 |
| **Total** | **124** |

Independent integer checks pass **17,581 program executions**: 4,473 for
the existing five schedules, 1,808 inline add/double cases, 1,799 halving
cases and 9,501 subtraction/negation cases. They cover raw/canonical
boundaries, carry/borrow transitions, every bit boundary for halving,
zero/sign controls and seeded random inputs. Each checker regenerates its
source data and validates all recorded intermediate words. These finite
checks are separate evidence alongside the universal Lean proofs.

## Remaining composition, in execution order

**A3b.2 is now closed with 95 endpoints:** complete point doubling,
all raw intermediates and prefixes, explicit group-formula range conditions
and deterministic primality of the actual modulus. See
[the doubling map](P256_POINT_DOUBLING.md). **A3b.3 is also closed with
59 endpoints** for complete raw addition, vector outputs and its exact
geometric domain; see [the full-addition map](P256_POINT_ADDITION.md).
**A3b.4 is closed with 85 endpoints** for the complete signed mixed
formula and literal SIMD selections; see [its map](P256_MIXED_ADDITION.md).
**A3c.1a is closed with 88 endpoints** for the complete raw/array table
and its derived group domain; see [its map](P256_WINDOW_TABLE.md).
**A3c.1b is closed with 86 endpoints** for complete literal lookup,
all source word windows and unsigned recoding; see
[its map](P256_WINDOW_SELECTION.md). **A3c.2a is closed with 115 endpoints**
for complete standalone controls, the raw scalar caller and every
reached prefix; see [its map](P256_RAW_SCALAR.md).

**A3c.2b is closed in 79 endpoints:** the computed sufficient domain
composes every selected group prefix and final scalar coordinate;
see [the complete group/public-scalar map](P256_SCALAR_GROUP.md).

These are arithmetic composition tasks. Historical binary/runtime evidence,
observation interpretation, adaptive recovery and probability/security-model
claims remain in the separately delegated workstream.

The closed A3b.2 theorem proves the following ordered raw computation.
`M` and `S` denote the proved literal Montgomery multiply and square;
`A`, `D` and `H` have the exact raw meanings above. These equations are the
source program covered by [the completed doubling proof](P256_POINT_DOUBLING.md).

```
z2 = S(z)
mplus = A(z2,x)
zy = M(z,y)
zout = A(zy,zy)
mminus = D(x,z2)
m0 = M(mminus,mplus)
m2 = A(m0,m0)
m = A(m0,m2)
y2 = A(y,y)
s0 = S(y2)
yfour = S(s0)
yhalf = H(yfour)
s = M(x,s0)
s2 = A(s,s)
msq = S(m)
xout = D(msq,s2)
delta = D(s,xout)
ytmp = M(delta,m)
yout = D(ytmp,yhalf)
```

There are 19 ordered arithmetic operations:
four multiplies, four squares, two adds, four doubles, four subtracts and
one halving. Expanding the already proved primitives accounts for 1,310
arithmetic instructions, excluding the explicit word loads/stores/copies
which the completed point-level proof connects as another 116 transfers. Every `A` requires
its sum to be below `R+p`, and every `D(a,b)` requires `b ≤ a+p`, before
replacing it with field arithmetic. The completed field/group theorem states these exact computed conditions
without assuming all intermediates are canonical.

Reproduce the native arithmetic evidence with
`python scripts/check_p256_word_arithmetic.py`,
`python scripts/check_p256_inline_arithmetic.py`,
`python scripts/check_p256_half_arithmetic.py` and
`python scripts/check_p256_control_arithmetic.py`.
The combined universal proof gate is
`python scripts/check_mathematical_proofs.py --refresh`.
