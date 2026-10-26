# Literal P-256 internal multiplier: complete arithmetic refinement

Checkpoint: 2026-10-26. **A3a.2 closes 84 mathematical endpoints** for every
instruction of the internal multiplier in the pinned Go 1.8.1 source.
This extends the [92-endpoint word-arithmetic core](P256_WORD_ARITHMETIC.md).
The [focused receipt](benchmarks/p256-internal-multiplier-proofs.json)
records the completed combined audit, exact theorem names and source hashes.
Parent row 37 remains open for the remaining mathematical and delegated work.

## Exact result and domain

Let `B=2^64`, `R=B^4` and let `p` be the specified P-256 prime. For every pair
of four bounded input words, the **literal 156-instruction program** returns
exactly the same four words as the computed manual schoolbook/reduction
algorithm. The principal theorem is
`P256InternalMulCorrect.multiply_eq_manual`. It is equality of word tuples,
not just a residue equation or agreement on a supplied successful run.

The stronger register-state theorem `source_contract` needs only the two
input banks to be bounded. Scratch registers, unused incoming registers and
the incoming carry are unrestricted in that mathematical statement; the
program overwrites them before using them. The input bank occupies physical
`R10..R13`, the right bank `R14,R15,DI,SI`, and the returned bank `R10..R13`.
Register names and their numeric encoding are explicit in the program data.

The proved result inherits the exact arithmetic core guarantees:

- Every bounded raw input pair returns bounded words and satisfies
  `R*output ≡ left*right (mod p)`.
- Canonical operands below `p` return a canonical value below `p`.
- For raw operands, output is canonical exactly when the unwrapped four-fold
  REDC result is below `2*p`.
- The closed raw-input example from A3a.1 now transfers to the literal
  instruction program and proves that unconditional canonical output is false.
  This is a domain distinction, not a new paper erratum.

`every_prefix_bounded` additionally proves that **every instruction prefix**
preserves all word bounds and the carry/borrow-bit bound on a well-formed
entry state. The concrete initializer satisfies that entry predicate for
every bounded input pair; `multiply_prefix_bounded` composes these results.
Immediate operands are checked below `B`; every source shift has nonzero
count below 64. These checks are computed from the complete program data.

## Literal data and composition

`P256InternalMulProgram` retains all 156 instructions and original source line
numbers. No arithmetic instruction is removed. The full list and its nine
partitions are checked by definitional equality in Lean; the finite list
checks have a local recursion-depth allowance of 4096. Memory remains capped
at 2048 MiB. This recursion allowance is not a mathematical premise.

| Source part | Instructions | Proved connection |
| --- | ---: | --- |
| Four product rows | 97 | Every register-bank update, short first-row/column cells, full MAC cells and the final eight-word integer product. |
| Four rotating folds | 40 | Exact 32-bit preparation, MUL and ADD/ADC sequence, logical register rotation, preserved high bank and zero final carry. |
| Final addition/selector | 19 | Flag-preserving immediate-zero MOV, high-half ADC chain, fifth carry word, four copies, SUB/SBB and conditional restore. |
| **Complete internal multiplier** | **156** | **Exact equality to the manual algorithm on all bounded raw inputs.** |

The product invariant accounts for unconsumed input words still occupying
high registers. It does not assume those registers contain zero. Reusing an
input register for a high result happens after its final read. Each full MAC
accounts for both separate low additions and both high carry updates.

Each reduction fold is factored at the source's preparation/addition
boundary. This avoids repeatedly expanding the same register arithmetic in
the kernel. The final fold's zero carry is proved before the literal
`MOVQ $0, BP`; that MOV preserves the flag subsequently consumed by ADC.
The high-half addition and fifth-word borrow are therefore connected to the
actual source state, rather than assumed as an accepted trace.

## Exact proof map

| Module | Endpoints | Scope |
| --- | ---: | --- |
| `WordRegisterMachine` | 7 | Pure word instructions, state extensionality, register updates, flags and ordered execution. |
| `WordRegisterMac` | 5 | Exact full/short instruction gadgets, high carry zero and short-cell refinement. |
| `P256InternalMulProgram` | 2 | Exact complete instruction count and nine-part partition. |
| `P256InternalMulRows` | 8 | Literal decomposition and register-bank refinement for all four rows. |
| `P256InternalMulRowArithmetic` | 9 | Four-cell telescoping, bounds and exact row value changes with unconsumed high inputs. |
| `P256InternalMulProduct` | 5 | Complete 97-instruction product, bounds and integer multiplication identity. |
| `WordRegisterFold` | 2 | Literal preparation and ADD/ADC gadgets with explicit nonaliasing. |
| `WordRegisterFrame` | 2 | Per-instruction and complete-list preservation of unwritten registers. |
| `P256InternalMulFolds` | 9 | Concrete shift/product normal form and all four literal rotating folds. |
| `WordRegisterSubtract` | 5 | SUB/SBB and flag-preserving CMOV/MOV normal forms, including wordwise conditional restore. |
| `P256InternalMulTail` | 4 | Complete 19-instruction addition/selector and bounded fifth-word handling. |
| `P256InternalMulReduction` | 3 | Forty-instruction composition, exact logical output, zero final carry and preserved high bank. |
| `WordRegisterBounds` | 10 | Checked operands/shifts, every instruction's word/flag bounds, complete runs and all prefixes. |
| `P256InternalMulCorrect` | 13 | Full source composition, manual word equality, all raw/canonical guarantees, every prefix and the closed literal counterexample. |
| **Total** | **84** | **Pure deterministic arithmetic.** |

Each source/audit target and dependency-family axiom query uses `-M 2048`.
The completed combined audit passes **5,352 exact endpoints** across
**2,125 local source/audit modules**, with all **2,132 main input hashes**
matching and only standard axioms. The focused receipt additionally pins
the source transcription and regeneration inputs, for **1,878 hashes**.

## Regeneration and independent arithmetic checks

The assembly source SHA-256 remains
`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`.
The original source and BSD license remain verbatim in `data/research/go181`.
The generator rejects disagreement with the pinned JSON transcription and
emits every instruction with its original line number:

```
python scripts/generate_p256_internal_mul_lean.py
python scripts/check_p256_word_arithmetic.py
python scripts/check_mathematical_proofs.py --refresh
```

The arithmetic checker verifies exact regeneration of the Lean instruction
data without changing it. Its 4,473 cases across five schedules remain
separate regression evidence, including source/internal/public variants and
the raw counterexample. General correctness of the internal multiplier now
comes from its complete source theorem, not that finite matrix.

## Remaining boundary

**A3a.3 is now closed** with 120 endpoints for both complete optimized
square schedules; see [the square map](P256_SQUARE_ARITHMETIC.md). The
public multiplier and decoder are also closed in **A3a.4**, with 128
endpoints; see [their source map](P256_PUBLIC_WORD_ARITHMETIC.md). Their
complete source proofs are independent of finite route agreement. The
point primitives are also closed in A3b.1, with 124 endpoints and all 107
literal instructions; see [their map](P256_POINT_PRIMITIVES.md).
Complete point doubling is also closed
in A3b.2 with 95 endpoints and actual-field primality; see
[the doubling map](P256_POINT_DOUBLING.md). Full addition is also closed with
59 endpoints in A3b.3; see [its map](P256_POINT_ADDITION.md).
Mixed addition is also closed with
85 endpoints in A3b.4; see [its map](P256_MIXED_ADDITION.md).
A3c.1a also closes the complete computed table in 88 endpoints; see
[the table map](P256_WINDOW_TABLE.md).
A3c.1b adds 86 audited endpoints for literal lookup and word windows; see
[the selection map](P256_WINDOW_SELECTION.md).
A3c.2a adds 115 audited endpoints for standalone controls and the complete
raw scalar caller; see [the raw scalar map](P256_RAW_SCALAR.md).
Next is A3c window tables and scalar iteration.

The word machine models unsigned-word arithmetic and the carry/borrow flag.
Native instruction encoding, calling conventions, compiler/ABI correctness,
historical binary execution, protocol observations, adaptive recovery and
distribution claims remain outside this mathematical result. No parent
challenge or repository-wide release gate closes from this scoped proof.
