# Historical P-256 word arithmetic: complete core and literal schedules

Checkpoint: 2026-10-26. This is the pure mathematics part of A3a in the
[mathematical queue](MATHEMATICAL_GAPS.md). It does not close parent row 37.
The normalized manual algorithm has **92 exact Lean endpoints** in eleven
modules. A3a.2 additionally closes the complete 156-instruction internal
multiplier with 84 endpoints; see [its source map](P256_INTERNAL_MULTIPLIER.md).
A3a.3 also closes both complete optimized square schedules with 120
endpoints; see [their map](P256_SQUARE_ARITHMETIC.md). A3a.4 closes another
128 endpoints for the complete public multiplier/decoder; see
[their map](P256_PUBLIC_WORD_ARITHMETIC.md). All five word schedules and
624 instructions are closed, in 424 word-arithmetic endpoints.
The [focused proof receipt](benchmarks/p256-word-arithmetic-proofs.json)
records the completed combined audit and its exact source pins.

## Parameters and exact result

Write `B = 2^64`, `h = 2^32`, `R = B^4` and
`p = 2^256 - 2^224 + 2^192 + 2^96 - 1`. The concrete identities are proved:

```
c = B - h + 1
p + 1 = B * (h + B^2*c)
h*h = B
p mod B = B - 1       (the Montgomery negative low-word inverse is 1)
```

For the last identity, the displayed equation for `p+1` and `0<p` give
`p ≡ -1 (mod B)`; no statistical or security assumption is involved.
For an integer `T`, each exact fold computes

```
q = T mod B
T' = (T + q*p)/B = T/B + q*(h + B^2*c).
```

The low-word cancellation is exact, not rounded. The correction's four
words are the two full products `q*h` and `q*c`. The historical right shift
by 32 equals the high word of `q*h`; its left shift supplies the low word.
The proved four-word ADD/ADC chain has **zero final carry** on every bounded
four-word input. Consequently the literal immediate-zero MOV, which
preserves flags, precedes high-half addition with a zero incoming carry.

For four folds, define `U = REDC4(T)`. Lean proves an explicit correction
integer `M < R` with `R*U = T + p*M`. For `T < R^2`, `U < R+p`; for
`T < p*R`, `U < 2*p`. Reducing the low half first and adding the original
high half gives exactly the same `U`.

The computed selector subtracts `p` across four words, performs the fifth
SBB on the high carry word and restores the previous low words on borrow.
Its result is precisely `U-p` when `p≤U`, and `U` otherwise. In particular:

- All bounded raw products return a bounded four-word result `z`, with
  `R*z ≡ a*b (mod p)`.
- Canonical operands `a,b<p` give `z<p`.
- For arbitrary bounded raw operands, **`z<p` iff `U<2*p`**. Canonical output
  is not an invariant supplied merely by the operand word widths.
- The four-fold decoder has canonical output for every bounded four-word
  input, and `R*z ≡ a (mod p)`.

The normalized product actually computes the 4-by-4 schoolbook rows with
separate low additions and high carry updates. The row theorem proves that
neither high update loses a bit; the complete loop proves its output length,
every word bound and its exact packed integer product. It is not a
library-multiplication premise. The six-cross-product/four-diagonal square
identity and both complete optimized register schedules are proved in A3a.3.

## Exact proof map

All modules and their `Audit...` counterparts are registered. Every endpoint
is included by name in `scripts/check_mathematical_proofs.py`.
The completed combined audit passes **5,212 exact mathematical endpoints**
across **2,093 local source/audit modules**, with all **2,100 input pins**
matching. Every new endpoint has only standard axiom dependencies.

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| `WordMultiplyAccumulate` | 10 | Full word product, separate ADD/ADC carry bounds, exact MAC and no high-word loss. |
| `WordSchoolbookProduct` | 7 | Row window shift, complete little-endian multiplication, lengths and every word bound, including zero/empty domains. |
| `WordMontgomeryReduction` | 16 | Exact cancellation, correction integer, full recurrence, raw/canonical bounds, selector semantics and residue preservation. |
| `WordMontgomerySelector` | 7 | Wrapped low subtraction, separate low/final borrow, complete extended selector and exact canonical-output criterion. |
| `WordMontgomeryHigh` | 5 | Reduction commutes with the high-half rearrangement; low-half bound and full sum bound. |
| `WordStateIteration` | 1 | Complete finite state refinement without repeated expansion of the concrete word representation. |
| `P256MontgomeryFold` | 15 | Concrete parameter identities, 32-bit split, four-word correction, actual carry-chain equation, zero final carry and all four folds. |
| `P256MontgomeryFinish` | 11 | Existing literal four-word SUB/SBB chain, fifth-word borrow and restore, high-half addition and complete eight-word reduction. |
| `P256MontgomeryProduct` | 10 | Computed schoolbook product, bounded split, complete normalized reduction, raw residue/canonical iff and optimized-square algebraic identity. |
| `P256MontgomeryDecode` | 5 | Zero-high-word selector and complete normalized decoder, canonicality on all bounded inputs and residue. |
| `P256MontgomeryBoundary` | 5 | Closed bounded-input noncanonical counterexample, exact REDC/selector values and computed manual-model result. |
| **Total** | **92** | **Deterministic word/integer mathematics.** |

All new source/audit targets use `-M 2048` under Lean 4.35.0-rc3. The abstract
iteration theorem avoids proof-term expansion that exceeded this cap during
development; the passing build does not require raising it.

## Bounded raw counterexample

Set `g=R-p`, `k=R/g=2^32+1`, `d=R-k*g`, `a=R-1` and `b=R-d`. All these
values are defined and checked inside Lean, rather than supplied as an
accepted execution trace. The theorem proves

```
REDC4(a*b) = R+p-d-k
z = R-d-k ≥ p, with z<R.
```

Both inputs exceed the canonical field interval. The general residue theorem
still applies. This is a domain-boundary example, **not a paper erratum**:
it does not contradict a theorem requiring canonical inputs. It prevents
later point-formula composition from silently adding an unjustified
canonical-state invariant.

## Source inventory and separate arithmetic checks

The original Go 1.8.1 source and BSD license are retained byte-for-byte in
`data/research/go181/`. Source SHA-256:

`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`.

The generator rejects unknown instructions/operands, undefined register or
flag reads and incomplete output writes. It resolves physical register
aliases, retains source line numbers and normalizes only the exact raw-byte
encoding of `MOVQ $0, BP`. It does not replace that instruction with XOR.
The generated JSON records the five word-only programs:

| Program | Arithmetic instructions | Word multiplications |
| --- | ---: | ---: |
| `p256MulInternal` | 156 | 20 |
| `p256SqrInternal` | 119 | 14 |
| `p256Mul` | 162 | 20 |
| `p256Sqr` | 127 | 14 |
| `p256FromMont` | 60 | 4 |
| **Total** | **624** | **72** |

`Python/Set8/p256_montgomery.py` interprets only integer-word arithmetic.
`python scripts/check_p256_word_arithmetic.py` checks regeneration, all five
programs against independent unwrapped REDC, canonical/raw boundary inputs,
residues, word bounds, flag-preserving MOV checkpoints and out-of-domain
rejection. The [arithmetic receipt](benchmarks/p256-word-arithmetic-checks.json)
records 4,473 program cases and the exact input/source hashes. These finite
checks remain separate from the universal source theorem. The internal
multiplier, both optimized squares and the public multiplier/decoder now
have complete A3a.2–4 proofs. The remaining work is point/window composition.
No historical binary, native calling convention, point formula or protocol
is executed.

## Remaining pure mathematics, in order

The internal source round **A3a.2 is closed** with 84 endpoints, covering
all 156 instructions and every prefix word/flag bound; see
[the complete source map](P256_INTERNAL_MULTIPLIER.md). **A3a.3 is also
closed** with 120 endpoints for both complete square schedules and every
prefix bound; see [the square map](P256_SQUARE_ARITHMETIC.md). **A3a.4 is
also closed** with 128 endpoints for the complete public multiplier and
decoder; see [their map](P256_PUBLIC_WORD_ARITHMETIC.md). All five literal
word schedules are closed. A3b.1 also closes all 107 point-primitive
instructions with 124 additional endpoints; see
[the primitive map](P256_POINT_PRIMITIVES.md). Complete point doubling is also closed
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
raw scalar caller; see [the raw scalar map](P256_RAW_SCALAR.md). The remaining composition
steps add no parent queue rows.

1. **A3c.1–2 — Historical scalar-window arithmetic.** Compose table construction,
   source window extraction, signed updates and final coordinates with A3b.

Protocol observation/classification, adaptive recovery, distribution laws,
native host/compiler/ABI refinement and release work remain outside this
mathematics-only workstream. No parent challenge closes from this receipt.
