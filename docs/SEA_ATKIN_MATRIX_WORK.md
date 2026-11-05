# Atkin matrix arithmetic and exact power tests

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Subgate
**A6d.2e.4a is source-closed in 64 endpoints across nine modules**.
All sources have zero diagnostics. Exact-name inspection allows only
`propext`, `Quot.sound` and `Classical.choice`. The
[self-contained receipt](benchmarks/sea-atkin-matrix-source-checkpoint.json)
pins sources, prerequisite sources, compiler results, exact names/axioms,
query hashes and measured caps. It supersedes the historical WIP receipt.
Temporary aggregate query sources were removed after hash/name/axiom
verification; individual audit sources remain. Combined publication is pending.

Source caps: 64 endpoints at 2048 MiB. Axiom inspections: 19 exact-name queries at 2048 MiB; 26 exact-name queries at 2048 MiB; 19 exact-name queries at 2048 MiB.
All compilers ran serially; earlier dependency caps are unchanged.

| Source module | Endpoints | Successful source cap, MiB |
| --- | --- | --- |
| `SEAAtkinMatrixWork` | 11 | 2048 |
| `SEAAtkinMatrixGuardWork` | 8 | 2048 |
| `SEAShortBinaryPowerWork` | 11 | 2048 |
| `SEAAtkinMatrixPowerWork` | 12 | 2048 |
| `SEAAtkinScalarPowerWork` | 3 | 2048 |
| `SEAAtkinMatrixMeaning` | 4 | 2048 |
| `SEAShortBinaryPowerMeaning` | 2 | 2048 |
| `SEAAtkinMatrixPowerMeaning` | 4 | 2048 |
| `SEAAtkinMatrixGuardMeaning` | 9 | 2048 |

## Raw matrix products and companion construction

Each of the four matrix cells forms two raw signed products and their
unreduced sum, then executes one actual host normalization. The proofs
derive the product and sum heights before reducing. All eight products,
four sums, normalizations, cell copies and controls are priced. The
result is canonical for every positive modulus and denotes true 2x2
matrix multiplication. Canonical field representatives give literal
integer matrix injectivity. These are modular-ring statements; no
prime-modulus hypothesis is needed here.

The actual companion tuple is (0, -determinant mod p, 1, trace).
Its signed negation, normalization and copies have complete bounds;
its field denotation is the companion matrix with the intended trace
and determinant. Returned canonicality derives from the actual trace
range and p>1. Raw signed determinant and trace sizes are retained in
the general cost theorem.

## Binary schedule and noncommutative meaning

`SEAShortBinaryPowerWork.loop` follows the actual Atkin schedule: odd-bit
accumulator multiplication, right shift, a test of the shifted exponent,
then a base square only if the shifted exponent is nonzero. The zero
case returns the literal identity and the original base. The one case
does exactly one accumulator multiplication and retains the original
base. No initial base normalization is inserted.

The exact number of rounds is `n.size`; the exact multiplication count
is `n.size + popcount(n) - 1`, with natural subtraction, hence zero calls
at n=0. The cost proof includes the additional shifted-exponent test,
every reached multiplication, terminal test and initial identity copies.
It first bounds cost by the actual call/round counts, then substitutes
the proved original-exponent bound.

The mathematical power law requires only a **monoid**. It preserves
operand order: the accumulator is multiplied on the left of the pending
base power throughout the argument. This applies to noncommutative
matrices. The earlier commutative power law is not a premise.

`SEAAtkinMatrixPowerWork.original_input_cost` derives every input height
from the actual signed cells and the actual exponent. It supports raw
inputs for every positive modulus; bounded canonical intermediate cells
come from the actual multiplications. For p>1 every power result is
canonical, including exponent zero. Literal matrices agree across both
hosts, as do the final scalar Booleans.

## Short-circuit scalar test and projective order

The host paths are distinct. Python first tests b=c, then c=0;
C# first tests b=0, then c=0. Both next compare a=d and a!=0.
Every reached comparison is charged, including early rejection. The
two tests are proved equivalent on arbitrary integer tuples.

On reached canonical matrices, the actual Boolean is true exactly when
the denoted matrix is a **nonzero** scalar multiple of identity. Integer
zero/equality reflection uses proved canonical injectivity. Therefore
the actual power-and-scalar computation is true exactly when its true
matrix power is a nonzero scalar matrix. The principal
`SEAAtkinMatrixGuardMeaning.complete_correctness` combines this
equivalence with a cost bound derived solely from original inputs.

For prime modulus, positive requested order and invertible input matrix,
the actual computed tests at n and n/q transport the existing complete
prime-divisor criterion to exact projective order. The literal companion's
determinant discharges invertibility from the nonzero determinant premise.
This criterion quantifies over the prime divisors mathematically.

## Remaining scope

The actual quotient-shrinking divisor enumeration and its finite-list
traversal are **not closed by that quantified criterion**. Next is **4b**:
prove the real shrinking loop's prime-divisor completeness, distinctness,
equivalence to the existing exhaustive specification and complete cost.
The later candidate scan must compose that actual list with the primitive
power/scalar bounds; it cannot assume its membership law or length.

Atkin's retained Frobenius cache/composition, factor-degree routine,
complete signed candidate scan and parent remain open. The four coarse
mathematical source gates remain Atkin, SEA controller/fallback,
auxiliary-prime/degree bounds and supported asymptotics. See the
[ordered queue](PURE_MATH_NEXT.md). The combined published baseline is
still 8,691 endpoints. No complete Atkin/SEA complexity, whole-challenge
probability, literal AST/compiler/library/allocator or wall-time theorem
is claimed. Protocol/recovery files were neither changed nor run.
