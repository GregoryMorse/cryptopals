# Exact table lookup and scalar word windows

Checkpoint: 2026-10-26. A3c.1b has **86 directly compiled endpoints in
13 modules**, using Lean 4.35.0-rc3 with `-M2048` and no diagnostics.
The combined freshness/axiom audit passes **5,127 exact endpoints** across
**2,059 local source/audit modules** with all **2,066 main source pins**
matching. Only `propext`, `Quot.sound` and `Classical.choice` occur; the original
three family queries pass at `-M2048`. **A3c.1b is closed for its stated
arithmetic/group domains.** All four manual/reference Python/C# routes
and the source interpreter pass. See the
[proof receipt](benchmarks/p256-window-select-proofs.json),
[native receipt](benchmarks/p256-window-select-checks.json) and
[scalar composition plan](P256_SCALAR_COMPOSITION_PLAN.md).

## Literal lookup

The byte-pinned [Go 1.8.1 assembly](../data/research/go181/p256_asm_amd64.s)
contains 47 source instructions in the arbitrary-point selector: a
16-instruction header, 24-instruction loop body and seven-instruction
footer. The executed path has **407 instructions**, including the loop
branches and return. The generated
[manifest](../data/research/go181/window-select.json) retains every source
line and instruction. Its generator verifies both original source hashes.

The proof includes the four independent 32-bit lanes, wrapping `PSUBL`
and `PADDL`, `MOVL` truncation, `PSHUFD` broadcast, lane equality masks,
six 128-bit loads per row, six running XOR accumulators, 96-byte stride,
actual `AX` decrement/branch and all six output stores. It starts with
arbitrary register/output contents. It derives the initialization,
invariant at every row, all addresses, instruction-prefix bounds and loop
termination. No successful scan or supplied output certificate is assumed.

The lookup uses **only the low 32 bits of the index**. Values 1 through 16
select the corresponding row; zero and all other low-word values return
the exact all-zero raw point. All twelve output words are overwritten,
and every output word beyond the point is preserved. The source-comment
erratum is explicit: **“Indexed from 1 to 15” should say “1 to 16.”**
The executable source is preserved unchanged.

The independent-array model uses relative byte addresses. It makes no
pointer-alias, compiler, native ABI or timing claim.

## Scalar words and signed digits

The [pinned wrapper](../data/research/go181/p256_amd64.go) reads overlapping
six-bit windows from four little-endian unsigned 64-bit words. The proof
retains the source's right shift, truncated left shift, wrapping addition
and final mask. At **every bit position 0–255**, this equals the intended
whole-integer six-bit window, including windows crossing word boundaries.
The next-word access is proved in bounds whenever the source takes it.

Go's shift-by-64 result is zero. C# masks native shift counts, so the
manual C# route explicitly omits that term when the offset is zero. The
proof handles this case through the actual truncation and final mask;
the two language operators are not silently identified.

The literal `boothW5` unsigned subtraction, complement, AND/OR masks,
halving and returned sign are proved for every six-bit input. The
magnitude is at most sixteen, the sign at most one, and the signed result
equals the existing arithmetic `P256Booth.signedWindow`. Every source
position `254,249,…,4` and the final shifted low window are connected to
that recoding. The initial window is smaller than four, proving that its
omitted sign is zero.

## Computed table and group composition

The literal scan is connected to the actual interleaved 192-word Array
construction proved in [A3c.1a](P256_WINDOW_TABLE.md). Every valid lookup
returns the exact raw entry of that computed table. Under that table's
explicit range and derived identity/order domain, magnitudes 0–16
represent their exact group multiples; magnitude zero represents the
identity. The theorem supplies neither a successful lookup premise nor
a replacement canonical table.

This closes lookup and digit extraction. Standalone controls and the
complete raw scalar loop are now closed in [A3c.2a](P256_RAW_SCALAR.md).
The final computed-domain scalar group composition is closed by
[A3c.2b](P256_SCALAR_GROUP.md).

## Exact proof map

| Module | Endpoints | Main obligation |
|---|---:|---|
| `P256WindowArithmetic` | 10 | Fixed-width shifts, truncation and cross-word quotient |
| `P256WindowWords` | 11 | Four source words, every position, accesses and top/low windows |
| `P256WindowBooth` | 6 | Literal unsigned recoding and signed source digits |
| `P256SelectLane` | 8 | Packed lane addition/subtraction, broadcasts and equality masks |
| `P256SelectMachine` | 8 | Literal instruction semantics and every-prefix bounds |
| `P256SelectProgram` | 2 | Complete source partitions and exact instruction count |
| `P256SelectInvariant` | 6 | Unique selected prefix, pair bounds and exact addresses |
| `P256SelectHeader` | 5 | Initialization from arbitrary register/output contents |
| `P256SelectStep` | 6 | All 24 instructions and complete one-row invariant preservation |
| `P256SelectLoop` | 6 | Tested loop, all row states, termination and micro-prefix bounds |
| `P256SelectStores` | 6 | All output stores, exact point and outside preservation |
| `P256SelectComplete` | 8 | Full lookup, rejected/aliased indices and complete bounds |
| `P256SelectTable` | 4 | Actual computed Array and represented group multiples |

## Independent implementation checks

The manual routes in
[Python](../Python/Set8/p256_window_select.py) and
[C#](../CSharp/Set8/P256WindowSelect.cs) retain all lane masks and scan
all sixteen rows. Efficient direct indexing and whole-integer shifts
remain separately checked reference routes.

[`check_p256_window_select.py`](../scripts/check_p256_window_select.py)
also interprets every generated source instruction with arbitrary initial
registers and sentinel output words. Its current receipt records:

- **39 tables**, including tables produced by the proved precomputation.
- **63 indices** covering all valid values, rejected values and high-bit aliases.
- **2,457 complete lookups** and **999,999 executed literal instructions**.
- **1,022 scalars** and **261,632 bit-position checks**, including every
  word-boundary offset and powers/complements of two.
- Every complete **52-digit** high-to-low plan reconstructs the exact input.
- All **64 Booth inputs**, eleven Python and seven C# input rejections.

The isolated C# check treats warnings as errors and enables checked
arithmetic, with explicit wrapping only where the source requires it.
This is deterministic mathematical evidence; it adds no protocol,
distribution or whole-challenge probability claim.
