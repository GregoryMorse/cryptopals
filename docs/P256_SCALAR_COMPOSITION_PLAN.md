# Five-bit scalar mathematics: three steps closed, one remaining

Checkpoint: 2026-10-25. This decomposes the two existing mathematical gates
A3c.1–2. **A3c.1a is closed with 88 audited endpoints**, **A3c.1b with
86** and **A3c.2a with 115**. Only A3c.2b remains open. See
[the table map](P256_WINDOW_TABLE.md),
[the lookup/window map](P256_WINDOW_SELECTION.md) and
[the complete raw caller map](P256_RAW_SCALAR.md).
This plan adds no parent challenge rows. The target is the historical
**five-bit variable-point `p256ScalarMult` program**, including its computed
raw table and actual caller controls. The preceding mixed-addition theorem
is documented in
[its proof map](P256_MIXED_ADDITION.md).

## Exact source

The official [Go 1.8.1 wrapper source](https://raw.githubusercontent.com/golang/go/go1.8.1/src/crypto/elliptic/p256_amd64.go)
was read directly. Its SHA-256 is
`3e39cf063f2ff5e0b50491b5f6ade95ba6bf410b285d23a01528bf3229aae068`.
Its copyright header refers to the same retained BSD license as the
[already pinned assembly](../data/research/go181/p256_asm_amd64.s).
The [wrapper bytes](../data/research/go181/p256_amd64.go) are pinned beside
that assembly with an explicit byte-preserving Git attribute.

The scalar caller uses full projective addition followed by the standalone
`p256NegCond` and two `p256MovCond` calls. It is a different instruction
schedule from the mixed-addition body. Reuse the proved arithmetic and SIMD
lemmas by matching each actual source program.

## A3c.1a closed: exact computed sixteen-point table

The wrapper's actual temporary-register and table updates are proved,
preserving every raw intermediate. It uses **eight doublings,
seven full additions and sixteen table stores**, in this storage order:

```text
1, 2, 4, 8, 16, 3, 5, 9, 6, 10, 7, 11, 12, 14, 13, 15.
```

**All exit gates below pass.** The complete raw/source/array/group theorem
is audited, including actual word stores and identity/order-fifteen inputs.

- Every bounded raw input produces all sixteen exact source-coordinate
  triples, at the actual slots, with bounded values throughout.
- Every store copies exactly twelve words to offset `12*index`, preserving
  all other entries; all table accesses fit the 192-word array.
- Under explicitly computed per-call range conditions and the derived
  geometric domain, entry `i-1` represents `i*P` for every `1 ≤ i ≤ 16`.
- The input point's order derives the sufficient nonexceptional domain;
  the source's exact raw behavior for small-order inputs is retained.

The proof reuses `P256DoubleCorrect`, `P256AddCorrect`, their group/domain
theorems and the existing scalar/group arithmetic. A canonical repeated-add
table supplies a reference check; the theorem describes the actual
temporary-register program.

## A3c.1b closed: literal lookup and actual word windows

All exit gates pass in **86 audited endpoints**; see the
[complete proof map](P256_WINDOW_SELECTION.md). The complete `p256Select`
scan includes its four-lane counter, `PSUBL`, `PADDL`, equality masks,
six vector loads per iteration, running XOR accumulators, exact table
stride, tested `AX` loop and all output stores. It takes **sixteen**
iterations and compares indices **1 through 16**. A low-32-bit index
equal to zero or outside that range returns the all-zero raw triple;
higher index bits do not affect selection. Every address and prefix
bound is proved, and lookup composes with the actual computed Array.

**Source-comment discrepancy:** “Indexed from 1 to 15” should say
“1 to 16.” The pinned executable source is preserved unchanged.

The four-word extraction equals integer recoding at every bit position
below 256, including positions `254,249,…,4` and the final shifted low
window. All accesses, unsigned Booth results, magnitude/sign bounds
and the omitted zero top sign are proved. Go shift-by-64 zero and the
manual C# offset-zero guard are handled explicitly.

## A3c.2a closed: standalone controls and complete raw caller

All exit gates pass in **115 audited endpoints**; see
[the complete raw proof map](P256_RAW_SCALAR.md). The actual standalone
24-instruction `p256NegCond` retains its correction-free four-word
subtraction, full-width condition, latched flag and in-place stores.
Its exact field-validity condition is sign zero or `y ≤ p`; the wrapped
branch decodes to `1-decode(y)`. The mixed-input corrected routine is
kept distinct. The 44-instruction conditional copy includes every fused
memory operand, its low-32-bit condition and all six output stores.

The extracted ten-call point-register program derives every read from
the running point and proves arbitrary old temporary contents irrelevant.
The actual computed table, top lookup, tested fifty-step index loop and
separate low window compose to exact bounded raw return on all accepted
inputs. Scalar zero, input rejection iff, every caller/callee prefix,
control width and exact OR history are proved. The final low step leaves
the `zero` variable unchanged, exactly as in the source.

After precomputation there are **255 doublings, 51 full additions,
51 negations, 102 conditional moves and 52 lookups**. Including the
table, the established point/control model takes **557,180 instructions**
and **192 separate caller word copies**, with its ABI/bookkeeping
exclusions stated. Four host routes and the extracted caller/control
interpreter agree at all 65,280 retained points in 128 complete runs.

## A3c.2b: actual scalar group result and derived validity domain

The public wrapper's `p256GetScalar` reduces a byte scalar modulo the group
order before the internal call. Keep that interface distinct from the raw
API's full 256-bit domain, and compose the reduction when stating a public
wrapper group result.

Prove the `zero` flag means that every magnitude read so far is zero;
its bitwise-OR update has the required nonzero meaning and remains within
the source selection width. Establish the represented group prefix of
each published state, using only the branch actually selected.

Derive and state the complete reached range/geometric/sign domain for
the source program. Use exact raw values, rather than supplying canonical
intermediates that the program does not compute. Compose the table proof,
literal lookups and controls, and `P256Booth` to obtain the final group
point `k*P` for every scalar in the accepted 256-bit interval on that domain.
Cover scalar zero and all zero/sign/overlap boundary windows. State the
exact deterministic operation budget for the complete program.

Exit gate: a kernel-checked end-to-end raw theorem and a complete derived-
domain group theorem, checked against both manual Python/C# mathematical
routes and independent group arithmetic. The focused audit must include
all new endpoints, exact source pins, Lake freshness and standard axioms.

## Validation discipline

Keep the existing efficient/reference routes. Reuse complete primitive
theorems and split proofs before increasing compiler memory. Start with
`-M2048`; the preference is per compiler, not a theorem about physical
memory or CPU time. Run the combined mathematical audit after each complete
subgate, and commit checked source before a long audit.

These four steps concern deterministic arithmetic and group mathematics.
Historical executable provenance, observations, protocol interpretation,
adaptive recovery, distribution hypotheses and total challenge reliability
remain in the separately delegated parent workstream.
