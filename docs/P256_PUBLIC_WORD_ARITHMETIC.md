# Public P-256 multiplier and decoder: complete arithmetic refinement

Checkpoint: 2026-10-26. **A3a.4 closes 128 exact Lean endpoints** for all
162 public multiplication and 60 decoder instructions. Together with the
[arithmetic core](P256_WORD_ARITHMETIC.md), [internal multiplier](P256_INTERNAL_MULTIPLIER.md)
and [optimized squares](P256_SQUARE_ARITHMETIC.md), all five pinned word
schedules and **624 instructions** have complete arithmetic refinement,
in **424 word-arithmetic endpoints**. The [focused receipt](benchmarks/p256-public-word-proofs.json)
lists every endpoint, compilation result and current source hash.

The combined audit passes **4,890 exact endpoints** across **2,012 local
source/audit modules**, with **2,019 current main pins**. The focused receipt
adds transcription/regeneration inputs for **1,878 hashes**. New targets
and the original three exact-name axiom queries use `-M 2048` on Lean 4.35.0-rc3;
retained dependency caps are unchanged. Only `propext`, `Quot.sound` and
`Classical.choice` occur.

## Exact results and input domains

For `B=2^64`, `R=B^4` and the specified P-256 prime `p`, the public multiplier
returns exactly `P256MontgomeryProduct.multiply left right` for every pair
of bounded four-word inputs. `P256PublicMulCorrect.multiply_eq_manual`
proves equality of all four words. `routes_agree` proves equality with the
complete literal internal multiplier. No canonical-input, supplied product,
successful trace or library-multiplication premise is needed.

Both multipliers preserve the raw Montgomery residue. Canonical operands
give canonical output. For raw inputs, output is canonical exactly when
the unwrapped four-step result is below `2*p`. The proved raw noncanonical
boundary transfers to the complete public program too; it is a domain
distinction, not a paper erratum.

`P256DecodeCorrect.decode_eq_manual` proves the complete decoder equals
`P256MontgomeryDecode.decode` on every bounded raw four-word input. Its
output is always canonical and satisfies `R*output ≡ input (mod p)`.

The stronger final-output contracts require only bounded input banks.
Other incoming words and flags are unrestricted and overwritten before use.
The separate every-prefix theorems require a well-formed entry state;
both actual initializers prove it from the input word bounds. All source
immediates and shifts are checked from the complete instruction data.

## Complete interleaved recurrence and carry proof

Write `b = b0 + B*b1 + B^2*b2 + B^3*b3`. Define

```
step(T) = (T + (T mod B)*p)/B
A0 = 0
A(i+1) = step(Ai + a*bi).
```

`WordInterleavedMontgomery.loop_eq_run` proves the computed recurrence equals
full-product Montgomery reduction in **every width**, including empty lists
and arbitrary initial accumulators. In particular `A4 = REDC4(a*b)` exactly,
not merely modulo `p`. It uses the proved identity `p+1 = B*coefficient`.

For `a<R` and `bi<B`, the reached accumulator invariant is `Ai<R+p`.
The complete pre-reduction sum is below `B*R+p`, and its next reduction is
again below `R+p`. These bounds discharge actual source carry obligations.

The first column computes four complete products with abbreviated additions
and clears its sixth word. Later columns use an existing five-word
accumulator. The first three cells compute the short/full MACs; the last
cell separately adds both low contributions, updates the product high word,
adds it to the existing fifth word, and records its carry in a sixth word.
The packed six-word result is exactly `old + a*bi`; no update is omitted.

Each literal wide fold adds the correction across five words. The proof
retains its outgoing carry in the exact integer identity, then proves that
carry zero from the reached column bound. The first three source folds
clear the exhausted old low register and rotate it into the next sixth
zero word. The last fold returns the five-word value consumed directly by
the extended subtraction/restore selector.

All source stages preserve both complete input banks. Every next digit,
input bound and accumulator condition therefore comes from the actual
preceding stage. The 145-instruction prefix equals `REDC4(a*b)`; the final
selector and four stores finish all 162 instructions.

| Public multiplication part | Instructions |
| --- | ---: |
| Four complete product columns | 102 |
| Four wide folds and actual clears | 43 |
| Extended selector | 13 |
| Fixed output word stores | 4 |
| **Complete public multiplier** | **162** |

## Complete decoder

Each decoder fold writes its fourth result into a distinct register whose
zero value is derived from the preceding actual clear. Register permutation
connects each physical layout to the computed fold. All four rotating
results and their bounds compose. The final selector uses the low borrow
directly; bounded words prove that it equals the zero-high extended selector,
so omitting the fifth SBB is justified.

| Decoder part | Instructions |
| --- | ---: |
| Four input loads and initial clear | 5 |
| Four reduction folds and three subsequent clears | 39 |
| Zero-high selector | 12 |
| Fixed output word stores | 4 |
| **Complete decoder** | **60** |

## Exact proof map

| Module | Endpoints | Scope |
| --- | ---: | --- |
| `P256DecodeProgram` | 2 | All 60 literal instructions and exact partitions. |
| `P256PublicMulProgram` | 2 | All 162 literal instructions and exact partitions. |
| `P256PublicRenamings` | 13 | Computed permutations for decoder folds, columns, wide folds and selectors. |
| `WordRegisterSeparateFold` | 4 | Exact decoder preparation and distinct fourth-word destination. |
| `WordRegisterZeroSelect` | 3 | Literal shortened selector and equality to zero-high selection. |
| `P256DecodeFolds` | 7 | All physical decoder folds and actual clear frames. |
| `P256DecodeReduction` | 4 | Complete four-fold composition and reached zero/carry conditions. |
| `P256DecodeCorrect` | 14 | Actual loads/stores, manual equality, canonicality, residue and every prefix. |
| `WordInterleavedMontgomery` | 7 | Arbitrary-width interleaved recurrence, exact full-product equality and bounds. |
| `WordFiveAddition` | 3 | Five ADD/ADC identities, all word/flag bounds and low/fifth-word split. |
| `P256WideMontgomeryFold` | 9 | Exact correction, complete five-word fold, derived zero carry and range. |
| `WordRegisterFiveViews` | 3 | Five-word abstract-code projection with an independent flag. |
| `WordProductColumn` | 3 | Computed first/later columns, separate high updates and exact six-word value. |
| `WordRegisterWideFold` | 5 | Literal preparation/five-word chain and physical register transfer. |
| `WordRegisterColumnLast` | 3 | Exact factored seven-instruction final column cell. |
| `WordRegisterProductColumn` | 4 | Complete canonical first/later literal column schedules. |
| `WordRegisterSixTransfer` | 2 | Six-word abstract-code projection and flag transfer. |
| `WordRegisterWideContract` | 2 | Literal wide-fold and actual cleared-rotation contracts. |
| `P256PublicMulColumns` | 5 | All four physical product columns and actual next input word. |
| `P256PublicMulFolds` | 4 | All four wide reductions, real clears and final five-word output. |
| `P256PublicMulFrames` | 4 | Whole input-bank preservation through all stages. |
| `P256PublicMulStages` | 6 | Every actual column/fold pair and its complete integer step. |
| `P256PublicMulPrefix` | 3 | All 145 alternating instructions and exact full-product REDC4. |
| `P256PublicMulSelector` | 2 | Actual extended selector and exact five-word selected value. |
| `P256PublicMulCorrect` | 14 | Complete 162-instruction/manual equality, route agreement, raw/canonical results, boundary and every prefix. |
| **Total** | **128** | **Pure deterministic word/integer mathematics.** |

## Regeneration, regression evidence and remaining mathematics

The original Go 1.8.1 source and BSD license remain byte-for-byte in
`data/research/go181/`, with source SHA-256
`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`.
The generator rejects disagreement with the pinned complete transcription.
Virtual left/right/output slots 15..18, 19..22 and 23..26 model fixed word
transfers; native addressing and pointer alias semantics are separate.

```
python scripts/generate_p256_public_lean.py
python scripts/check_p256_word_arithmetic.py
python scripts/check_mathematical_proofs.py --refresh
```

The arithmetic checker verifies exact regeneration of all five Lean
instruction programs and their layouts without rewriting them. All 4,473
cases across the five schedules still pass independent unwrapped REDC.
This finite regression evidence is separate from the universal word proofs.

**A3b.1 is now closed:** all 107 inline add/double, subtraction, conditional
ordinate-negation and 257-bit halving instructions have exact raw contracts
and every-prefix bounds. See [the primitive map](P256_POINT_PRIMITIVES.md).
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
Next are **A3c.1–2 scalar-window tables and iteration**. The point proofs must retain
actual bounded raw integers, including noncanonical intermediates, and
derive the exact domain of the canonical group formulas.
A3c composes real tables, window
extraction, ordered signed updates and final coordinates. Generic affine/
Jacobian group mathematics, Booth recoding and Schoof/SEA results are reused.

The word proofs are deterministic within their stated model and add no
sampling hypothesis or probability-budget term. Native compiler/ABI,
historical binary execution, protocol, observation, recovery and distribution
claims stay delegated. Parent row 37 and the global release gate remain open.
