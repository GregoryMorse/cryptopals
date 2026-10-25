# Five-bit scalar mathematics: one step closed, three remaining

Checkpoint: 2026-10-25. This decomposes the two existing mathematical gates
A3c.1–2. **A3c.1a is closed with 88 audited endpoints**; the three later
substeps remain open. See [the completed table map](P256_WINDOW_TABLE.md).
This plan adds no parent challenge rows. The target is the historical
**five-bit variable-point `p256ScalarMult` program**, including its computed
raw table and actual
caller controls. The preceding mixed-addition theorem is documented in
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

## A3c.1b: literal lookup and actual word windows

Prove the complete `p256Select` scan, including its four-lane counter,
`PSUBL`, `PADDL`, equality masks, six vector loads per iteration, running
XOR accumulators, exact table stride and six output stores. The loop takes
**sixteen** iterations and compares indices **1 through 16**. A low-32-bit
index equal to zero or outside that range returns the all-zero raw triple;
higher index bits do not affect selection.

**Source-comment discrepancy:** the pinned assembly says “Indexed from
1 to 15”; its literal counter, loop bound and sixteen-point caller table
include entry 16. Preserve the source and prove the actual endpoint.

Connect the caller's four-word extraction to `P256Booth` at every source
position `254,249,…,4` and the final shifted low window. Include the exact
array bounds and the shift-by-64 case. Python's unbounded shifts, C#'s
masked machine shift counts and Go's fixed-width shifts must be related
through the final six-bit mask, rather than identified without proof.

Exit gate: every lookup returns the exact computed raw table entry or the
exact zero triple; every extracted magnitude/sign equals the already
proved arithmetic recoding, including zero and magnitude sixteen.

## A3c.2a: standalone sign/move programs and complete raw controller

Prove the actual standalone `p256NegCond`. It computes four-word `p-y`
with wraparound and **does not contain the correction sequence** of the
28-instruction mixed-input negation. Its exact raw function, prefix bounds,
full-width sign test and field-correctness range must be proved separately.
Do not substitute the corrected mixed-input routine.

Prove `p256MovCond` and its six output stores. Its `MOVQ` input is followed
by `PSHUFD $0`, so the selection depends on the low 32-bit lane. Establish
the caller's actual bounded control values and their exact branch meaning.

Compose the complete raw scalar controller: initial top lookup; fifty
loop iterations; the final low window; all sign changes and point updates;
both conditional copies; and the actual `zero |= sel` updates. After the
initial lookup this is **255 doublings, 51 full additions, 51 negations and
102 conditional moves**, with **52 table lookups** overall. These counts
exclude the separately charged table-construction work.

Exit gate: for every bounded input point and accepted scalar, the complete
source-shaped computation terminates with its exact bounded raw output,
including scalar zero. Derive all word, table, counter and flag bounds.

## A3c.2b: actual scalar group result and derived validity domain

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
