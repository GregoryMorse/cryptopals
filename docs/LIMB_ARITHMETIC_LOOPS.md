# Word arithmetic, ordered carry loops and the subtraction interval

Checkpoint: 2026-10-26. This is pure mathematical task M12 in
[the ordered queue](MATHEMATICAL_GAPS.md), the arithmetic part of mixed
parent row 37. There are **55 new exact endpoints** in five modules.
Every source compiles without diagnostics under Lean 4.35.0-rc3 with
`-M 2048`. The combined freshness and exact-name axiom audit passes **5,212 endpoints**
across **2093 local modules**; all **2100 pinned input hashes** match.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Every new
source/audit target and its relevant query family use `-M 2048`; retained
dependency caps are unchanged.

See [the exact gate receipt](benchmarks/limb-arithmetic-proofs.json) and
[the combined receipt](benchmarks/mathematics-first-proofs.json).

The existing `P256CarryLimb` already proves the four-word chain and its
integer subtraction interval. The gap was the composition from the actual
source arithmetic, split/join layout and ordered loops into that chain.
Those obligations are now proved, reusing that result.

## Exact proof map

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| `LimbWordArithmetic` | 9 | Signed Euclidean remainder, unchecked unsigned wrapping, the actual C# borrow comparison, widened addition/carry, shift/mask word extraction and indexed shift join. Every widened sum fits 128 bits. |
| `LimbArrayLoops` | 9 | Generic ordered recurrence for any number of word pairs. Every outgoing flag is recorded and supplied to the next word. Exact output/flag lengths, bounded words/flags, source-step refinement, prefix composition and telescoping subtraction/addition equations. |
| `LimbSourceLayout` | 15 | Actual four-word indexed shift/mask split and indexed shift/sum join equal the old little-endian representation. Pack/unpack are inverse on bounded words. The computed prime words and both actual array walks equal the existing chains, including the final flags. |
| `LimbSubtractionCompletion` | 16 | Both selector arithmetic routes, the complete two-stage source loop, exact eight word visits, both output variants and the complete canonical-operand subtraction interval. All three branches, equality and the exact threshold are covered. |
| `SignedWordMask` | 6 | Prove the signed infinite-two's-complement mask equals Euclidean remainder, including negative values. Compose the literal Python mask with the entire proved output. No host bitwise assumption is supplied. |

## Arithmetic domain and boundaries

Let `R = 2^64`, `M = R^4`, and `p` be the published P-256 prime. All
individual words are in `[0,R)`, and incoming flags are zero or one. The
source's borrow test is exactly `left < right + incoming`. Its Python
signed mask and C# unchecked word wrap produce the same bounded word.
The widened sum is below `2^128`, so its low word and carry equal the
proved `ADDQ`/`ADCQ` arithmetic step.

The list/array recurrence is proved for arbitrary lengths, including the
empty list and either incoming flag. The specific four-word split is
proved from the actual index, shifts and masks. The join uses the actual
indexed shift/add accumulator. Ordered lists identify the paired Python
zip and four-index C# traversal at the mathematical level. Native APIs,
exceptions, compiler behavior and ABIs are not being verified here.

For canonical operands `0 <= a,b < p`, the complete computed result is:

| Condition | Raw output |
| --- | --- |
| `a < b` | `a+p-b` |
| `b <= a` and `a-b < M-p` | `a-b+p` |
| `b <= a` and `M-p <= a-b` | `a-b` |

Consequently, a noncanonical output occurs **exactly** in the middle
interval. The output always fits 256 bits and reduces modulo `p` to the
correct canonical subtraction. Equal operands yield `p`; the exact
threshold `a=M-p,b=0` yields `M-p`, with no off-by-one ambiguity.
The raw limb recurrence is total on arbitrary natural inputs, with its
split taking the low 256 bits. Its source API's raw-operand guards and
canonical-entry guards are separate domain checks; the interval result
above states its canonical-operand hypotheses explicitly.

The subtraction and correction traverse four words each, recording four
flags each, for exactly eight word steps. No successful trace or arithmetic
certificate is an input. The proofs are deterministic and require no
probability hypothesis or sampling budget.

## Delegated boundary

This closes the arithmetic endpoint only. Historical binary provenance,
affected point formulas, observation classification, adaptive recovery,
and operational failure budgets remain in parent rows 37–38. The external
CryptoQUBO source is unchanged. No implementation of those delegated
operations is added by this mathematics pass.
