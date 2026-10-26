# Complete historical raw scalar caller

Checkpoint: 2026-10-26. A3c.2a has **115 directly compiled endpoints in
19 modules**, using Lean 4.35.0-rc3 with `-M2048` and no diagnostics.
The combined freshness/axiom audit passes **4,495 exact endpoints** across
**1,920 local source/audit modules**, with all **1,927 main source pins**
matching. Only `propext`, `Quot.sound` and `Classical.choice` occur; the original
three family queries use `-M2048`. **A3c.2a is closed for its documented
bounded raw-input domain.** See the
[focused proof receipt](benchmarks/p256-raw-scalar-proofs.json).

The [scalar plan](P256_SCALAR_COMPOSITION_PLAN.md) distinguishes this raw
arithmetic gate from the final represented-group theorem. Every bounded
input returns the exact source raw computation. Field and geometric
conditions are needed for group correctness and are not assumed here.

## Actual standalone controls

The pinned [Go 1.8.1 assembly](../data/research/go181/p256_asm_amd64.s)
has a **24-instruction** standalone negation and **44-instruction**
conditional point copy. The generated
[control manifest](../data/research/go181/scalar-controls.json) retains
every instruction and source line. The source listing is unchanged.

The negation loads all four original words, subtracts them from the actual
modulus with a four-word borrow chain, tests the full 64-bit condition,
conditionally restores each original word and performs all four in-place
stores. Every instruction prefix stays bounded, and words outside that
ordinate are preserved. Unlike the corrected mixed-input routine, this
standalone body has **no correction after the wrapping subtraction**.

Let `M = 2^256`. For nonzero sign, the exact integer result is `p-y` when
`y ≤ p`, and `M+p-y` otherwise. A zero sign retains `y`. After Montgomery
decoding, the second branch is `1-decode(y)`, rather than `-decode(y)`.
The proof gives the sharp field-validity iff: **sign is zero or `y ≤ p`**.
The zero and `p+1` boundaries are explicit. No normalization or invented
repair replaces this reached raw value.

The conditional copy includes its fused `PANDN` memory operands, six
right-input loads, masks, XORs and all six output stores. Its condition
uses the **low 32 bits**, following `MOVQ` and `PSHUFD`. The exact result
is right when those bits are zero and left otherwise. The complete point
is overwritten and every outside output word is preserved. Both control
models use relative arrays; no native pointer/ABI claim is made.

## Complete caller and table

The [wrapper manifest](../data/research/go181/scalar-schedule.json) pins
the actual initial, loop and final caller statements. Each repeated point
step has these ten calls, preserving every computed intermediate:

```text
five doubles; table select; standalone negate; full add; two conditional copies
```

The point-register machine starts with only the running point known. It
proves every source read succeeds, both temporary registers are written
before use, and all ten calls equal the retained arithmetic DAG. Every
caller prefix succeeds with bounded values. Both copies consume the
already-computed arithmetic inputs even when the published result
bypasses one of them.

The complete computation includes the actual interleaved 192-word table,
initial top lookup, the tested index loop from 254 down to 4, fifty loop
steps and the separate low step. The final step does **not** update the
source's `zero` variable. The complete source return is proved for every
bounded raw point and every accepted 256-bit scalar, without a curve,
canonicality or successful-execution premise.

All 52 word windows and literal unsigned Booth digits reuse the previous
[lookup/window gate](P256_WINDOW_SELECTION.md). The magnitude is at most
16 and sign at most one. The actual OR flag stays at most 31; it is zero
iff all magnitudes already included in it are zero. Its final value
excludes the separate low digit, exactly as the wrapper does.

Every reached point, point-callee dataflow prefix, negation instruction,
lookup row/instruction and conditional-copy prefix is bounded. The manual
word computation equals the separately computed raw integer recurrence,
including the computed table and every bypass. A computational input API
accepts exactly the bounded integer domain and derives successful return;
rejection is equivalent to an invalid input. Scalar zero is proved through
the complete raw route, including discarded double/add results.

## Deterministic work

After precomputation the source executes **255 doubles, 51 full additions,
51 negations, 102 conditional copies and 52 table lookups**. Including
precomputation gives 263 doubles and 58 full additions. In the established
point/control instruction model, this is exactly **557,180 instructions**,
plus **192 caller table-word copies**. The point-callee counts retain their
existing exclusions for pointer setup and native call mechanics; the
complete control counts include their returns. Scalar bookkeeping and
compiler/runtime overhead are not being called native instruction counts.

## Proof modules

| Module | Endpoints | Obligation |
|---|---:|---|
| `P256StandaloneNegMachine` | 6 | In-place memory, latched flags and every-prefix bounds |
| `P256StandaloneNegProgram` | 4 | All 24 source instructions and exact partitions |
| `P256StandaloneNegRaw` | 13 | Exact wrapping subtraction, complete stores and word API |
| `P256StandaloneNegField` | 9 | Decoded law, sharp validity iff and boundary examples |
| `P256MoveMachine` | 3 | Literal SIMD operations, fused memory operand and bounds |
| `P256MoveProgram` | 1 | All 44 source instructions |
| `P256MoveCorrect` | 7 | Exact selected point, low-word aliases and all stores |
| `P256ScalarAlgebra` | 3 | Retained ten-point DAG and general operation relation |
| `P256ScalarSource` | 6 | Actual top/tested-loop/final controller and termination |
| `P256ScalarFlags` | 12 | Exact control widths and zero-flag history |
| `P256ScalarSelection` | 4 | Actual Array lookup equals the computed integer table |
| `P256ScalarRaw` | 9 | Complete literal-word/raw-integer composition and return |
| `P256ScalarPrefixes` | 9 | Every caller and expanded callee prefix |
| `P256ScalarWork` | 5 | Exact loop/call/instruction counts |
| `P256ScalarZero` | 7 | Complete zero-scalar computation, including bypassed work |
| `P256ScalarMachine` | 5 | Unknown caller registers, source reads and bounded execution |
| `P256ScalarProgram` | 2 | Actual source call lists and final/body equality |
| `P256ScalarSchedule` | 4 | Extracted call order equals the DAG, all prefixes succeed |
| `P256ScalarComplete` | 6 | Bounded integer API, exact result and rejection iff |

The matching manual/reference routes are
[Python](../Python/Set8/p256_raw_scalar.py) and
[C#](../CSharp/Set8/P256RawScalar.cs). They retain all ten intermediates
and preserve the original noncanonical representations. The
[independent checker](../scripts/check_p256_raw_scalar.py) and its
[receipt](benchmarks/p256-raw-scalar-checks.json) record:

- **128 complete scalar computations** across four host routes.
- **6,528 complete point steps**, comparing **65,280 retained points**.
- **1,344 control cases**, including **252 unsafe field-negation controls**.
- **91,392 standalone-control instructions** and **3,440,128 literal
  lookup/control instructions** in complete caller runs.
- **65,408 extracted caller point-register instructions**, using the
  separately checked raw point callees.
- Scalar zero, one, word/window boundaries, maximum scalar, raw modulus
  boundaries, high sign/condition aliases and every final zero flag.
- Nine Python and seven C# input rejections.

The isolated C# build treats warnings as errors and enables checked
arithmetic, with explicit source-required word wraps. Group correctness
is a separate mathematical gate; raw agreement is not used as its proof.

A3c.2b now derives the reached field/geometric/sign conditions and
composes the actual scalar group result in 79 endpoints; see
[the group proof map](P256_SCALAR_GROUP.md). Protocol execution,
observations, recovery and probability claims remain separately delegated.
