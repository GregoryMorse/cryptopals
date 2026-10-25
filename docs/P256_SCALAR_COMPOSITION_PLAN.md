# Five-bit scalar mathematics: all four steps closed

Checkpoint: 2026-10-25. This decomposes the two existing mathematical gates
A3c.1–2. **A3c.1a is closed with 88 audited endpoints**, **A3c.1b with
86**, **A3c.2a with 115**, and **A3c.2b with 79**. All four scoped
mathematical gates are closed. See
[the table map](P256_WINDOW_TABLE.md),
[the lookup/window map](P256_WINDOW_SELECTION.md) and
[the complete raw caller map](P256_RAW_SCALAR.md), and
[the final group/public-scalar map](P256_SCALAR_GROUP.md).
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

## A3c.2b closed: actual scalar group result and computed domain

All exit gates pass in **79 audited endpoints**; see
[the complete proof map](P256_SCALAR_GROUP.md). The source-shaped signed
coefficient caller and exact zero-flag invariant derive its 52-window
Horner identity for every accepted scalar. Computed table conditions
prove all sixteen group multiples without an order premise; reached
raw h/r residues give the geometric checks. Every selected source
prefix composes with the abstract group caller. The complete integer,
literal-word and accepted API returns represent the claimed multiple.

Checks are branch-sensitive and sufficient, not an iff for the final
answer. Scalar zero and every bounded projective-infinity input bypass
unneeded local gates. No canonical replacement or repair is inserted.

Manual bit/byte/list reduction equals the efficient big-endian reference
route for arbitrary input length, with at most one subtraction per bit.
The public group theorem retains an explicit point-annihilator premise
when comparing reduced and unreduced scalars. The internal API remains
the full unreduced unsigned 256-bit domain.

Four host routes agree on 187 complete runs; independent affine
arithmetic validates 155 accepted group cases and 5,712 published
prefixes. The 32 excluded cases do not imply wrong final output.
Another 1,593 byte reductions agree across all four routes. The complete
freshness/axiom gate passes at 2 GiB. This adds no parent queue rows.

## A4 closed: concrete standard-curve order

A further 99 endpoints prove the exact standard curve's cardinality and
all-point annihilator using recursive Lucas primality, 32 checked binary
generator blocks and the full Hasse/Lagrange argument. The concrete
public-scalar theorem supplies the order premise internally. See
[the complete map](P256_CURVE_ORDER.md). Generic Schoof/SEA discovery
remains separately proved.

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
