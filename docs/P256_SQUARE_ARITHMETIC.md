# Both optimized P-256 squares: complete arithmetic refinement

Checkpoint: 2026-10-26. **A3a.3 closes 120 exact Lean endpoints** for both
optimized square routines in the pinned Go 1.8.1 word source. This extends
the [92-endpoint arithmetic core](P256_WORD_ARITHMETIC.md) and reuses the
[complete internal multiplier's](P256_INTERNAL_MULTIPLIER.md) proved folds
and selector. The [focused receipt](benchmarks/p256-square-proofs.json)
contains every theorem name, direct compilation result and current source pin.
A3a.4 also closes the public multiplier/decoder in 128 endpoints; see
[their map](P256_PUBLIC_WORD_ARITHMETIC.md). The two remaining mathematical
rounds are A3b and A3c.

## Exact result and domain

Let `B=2^64`, `R=B^4` and let `p` be the specified P-256 prime. For every
four-word input whose words are below `B`, both complete literal square
programs return exactly `P256MontgomeryProduct.multiply input input`.
The main theorems are `P256SquareCorrect.internal_eq_manual` and
`P256SquareCorrect.public_eq_manual`. Their equality is of all four words.
No accepted execution trace, supplied intermediate product or library
multiplication result is a premise.

`P256SquareSource.internal_contract` and `public_contract` need only the
input words to be bounded; other incoming words and flags are unrestricted
in those final-output statements. The program overwrites them before use.
For the separate every-prefix bound, the initial state must have bounded
words and a one-bit flag. `initial_bound` and both `square_prefix` theorems
discharge that condition for every bounded input and every prefix length.

Writing `U=REDC4(input^2)`, both outputs are the same bounded word tuple:

- `R*output ≡ input^2 (mod p)` for every bounded raw input.
- A canonical input below `p` produces a canonical output below `p`.
- On raw inputs, `output<p` holds exactly when `U<2*p`.
- `routes_agree` proves equality of the two complete routines.

The raw canonicality criterion is retained rather than adding a canonical
invariant from word bounds. The earlier unequal-operand multiplier
counterexample is not asserted to be a square counterexample.

## Every instruction and intermediate carry

The source/JSON generator retains all 119 internal and 127 public arithmetic
instructions and their original line numbers. Exact list partitions and
operand/shift checks are computed inside Lean. Fixed input/output word
transfers are explicit disjoint virtual slots; native addressing or pointer
alias semantics are not part of this mathematical model.

| Part | Internal | Public | Proved result |
| --- | ---: | ---: | --- |
| Six cross products | 31 | 34 | Complete computed six-word cross polynomial, including abbreviated and full MAC cells and preserved unread input words. |
| Doubled cross terms | 8 | 8 | Six ADD/ADC cells, seventh carry word, actual self-XOR clear and zero final flag. |
| Four diagonal products | 21 | 22 | Every separate low/high addition, final saved highest word, complete eight-word square and zero final carry. |
| Four low folds | 40 | 41 | Exact rotating folds, preserved product high half and zero final flag; public count includes its early fifth-word clear. |
| Addition and selector | 19 | 18 | Actual high addition, fifth-word carry, copy direction, SUB/SBB and conditional restore. |
| Public output stores | 0 | 4 | All four computed output words reach their designated slots. |
| **Complete** | **119** | **127** | **Exact manual word equality for every bounded input.** |

The internal 60-instruction and public 64-instruction product prefixes are
proved independently of reduction. They accumulate six cross products,
double the cross polynomial and add four diagonal products. Their packed
eight-word result is exactly the square, every output word is bounded and
the final carry is zero. The proof does not replace the optimized prefix
with an assumed generic multiplication.

A generic register-permutation theorem transfers computed gadgets while
fixing implicit MUL registers. The literal self-XOR has its own proved clear
semantics. The public routine's fifth-word clear occurs before its last
fold; its zero is preserved through that fold before the final ADC chain.
The internal routine copies in a different direction from multiplication.
Both tails are proved from their actual incoming states.

## Exact proof map

| Module | Endpoints | Scope |
| --- | ---: | --- |
| `WordRegisterRenaming` | 9 | Operand, instruction and state projection; implicit MUL and complete run refinement under injective renaming. |
| `WordRegisterClear` | 2 | Literal self-XOR value and cleared flag. |
| `WordSquareCrosses` | 6 | Computed cross polynomial, MAC symmetry and complete six-word bounds. |
| `WordSquareDouble` | 4 | Computed six-word addition/doubling, seventh carry and terminal ADC. |
| `WordSquareDiagonal` | 5 | Exact pair/last updates, carry bounds, full assembly identity and complete square. |
| `P256InternalSquareProgram` | 2 | All 119 instructions and their exact partitions. |
| `P256PublicSquareProgram` | 2 | All 127 instructions, fixed word transfers and exact partitions. |
| `P256SquareRenamings` | 6 | Computed finite permutations for each physical layout. |
| `WordRegisterViews` | 6 | Four/six-word views, abstract run projection and unwritten-bank frames. |
| `P256SquareCrossPrograms` | 6 | Both complete cross schedules and their input frames. |
| `WordRegisterDiagonal` | 3 | Exact first, pair and last instruction gadgets. |
| `P256SquareDiagonalPrograms` | 4 | Both complete diagonal layouts and saved highest word. |
| `P256SquareDoublePrograms` | 6 | Both doubled cross schedules, carries and preserved inputs. |
| `P256SquareProducts` | 6 | Both full product-prefix refinements and bounded eight-word square contracts. |
| `WordRegisterSelectReuse` | 13 | Exact copy omission, renamed selectors/adders and commutative addition/finish. |
| `P256SquareReductions` | 9 | Both complete low reductions, public early clear and all preserved high/top words. |
| `P256SquareTails` | 5 | Literal partitions, internal copies and both complete addition/selectors. |
| `P256SquareSource` | 5 | Complete program partitions, public stores and both unrestricted-scratch final-output contracts. |
| `P256SquareCorrect` | 21 | Actual initializers, manual equality, route agreement, raw/canonical results and every-prefix bounds. |
| **Total** | **120** | **Pure deterministic word/integer mathematics.** |

Every new source/audit target and each exact-name axiom-query batch uses
`-M 2048` on Lean 4.35.0-rc3. Existing dependency caps are retained. The
combined freshness and axiom audit passes **4,495 exact endpoints** across
**1,920 local source/audit modules**, with **1,927 current main pins**.
Only `propext`, `Quot.sound` and `Classical.choice` occur. The focused receipt
also pins source transcription/regeneration, for **1,878 hashes**.

## Regeneration and separate regression evidence

The source SHA-256 remains
`98a3cd641dcd69dcc9aca7f338dd7fcfc0593664405fd3982820b33ef03bdcba`.
Source and BSD license remain byte-for-byte in `data/research/go181/`.

```
python scripts/generate_p256_square_lean.py
python scripts/check_p256_word_arithmetic.py
python scripts/check_mathematical_proofs.py --refresh
```

The arithmetic checker compares exact regenerated program/permutation data
without rewriting it. All 4,473 cases across five schedules still pass
against independent unwrapped integer REDC. This is separate regression
evidence; the general result comes from the exact word theorems.

## Remaining mathematics and delegation boundary

A3a.4 is closed separately; all five literal word schedules and their
624 instructions now have complete arithmetic refinement.

The five point primitives are closed in A3b.1 with 124 endpoints and all
107 source instructions; see [their map](P256_POINT_PRIMITIVES.md). Complete point doubling is also closed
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

1. **A3b.4:** compose the literal historical point formulas with the proved
   word primitives, retaining canonical-entry premises and actual raw
   noncanonical intermediates through all present branches.
2. **A3c.1–2:** compose actual window extraction, tables, ordered signed updates
   and final coordinates with A3b and the existing Booth/window theorems.

Schoof/SEA, generic affine/Jacobian group laws and the completed linear
algebra are already proved within their documented domains. These two
rounds connect remaining arithmetic programs to that mathematics.

The square results are deterministic in the stated word model and introduce
no sampling assumption or probability-budget term. Native encoding,
compiler/ABI correctness, historical binary behavior, protocol observations,
recovery and distribution claims stay delegated. Parent row 37 and the
repository-wide release gate do not close from this scoped result.
