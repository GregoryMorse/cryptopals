# Exact historical sixteen-point table

Checkpoint: 2026-10-26. A3c.1a has **88 directly compiled endpoints in 15
modules**, checked with Lean 4.35.0-rc3 and `-M2048`, with no diagnostics.
The combined freshness/axiom audit passes **4,344 exact endpoints** across
**1,886 local source/audit modules**, with all **1,893 main source pins**
matching. Only `propext`, `Quot.sound` and `Classical.choice` occur; the original
three family queries pass at `-M2048`. **A3c.1a is closed for its documented
raw/range/order/group domains.** See the
[focused receipt](benchmarks/p256-window-table-proofs.json).

This is the first step of the [four-step scalar plan](P256_SCALAR_COMPOSITION_PLAN.md).
Literal lookup and word-window extraction are now closed in the separate
[86-endpoint map](P256_WINDOW_SELECTION.md). All
mathematical claims here concern the exact computed table, independently
of the scalar caller's observations or protocol interpretation.

## Exact source and array layout

The official Go 1.8.1 wrapper is now retained byte-for-byte as
[`p256_amd64.go`](../data/research/go181/p256_amd64.go), SHA-256
`3e39cf063f2ff5e0b50491b5f6ade95ba6bf410b285d23a01528bf3229aae068`.
Its BSD license is retained beside it. The preceding
[point-double](P256_POINT_DOUBLING.md) and
[full-add](P256_POINT_ADDITION.md) proofs cover its literal assembly callees.

[`window-table.json`](../data/research/go181/window-table.json) inventories
every original call, temporary-register update and store, with line numbers.
The generator validates the wrapper's actual twelve-word point type,
192-word table, copy offset and complete precomputation body. It matches
all fifteen calls against an independently named arithmetic DAG.

The source uses **eight doublings, seven full additions and sixteen
stores**, in this storage order:

```text
1, 2, 4, 8, 16, 3, 5, 9, 6, 10, 7, 11, 12, 14, 13, 15.
```

The final table is in ordinary order `P,2P,…,16P`. Each point has three
coordinates of four little-endian 64-bit words. Table slot `i` starts at
word offset `12*i`. The mathematical machine begins with only the input
register known; reading an unknown temporary would fail. All **31 actual
steps** succeed without a supplied execution trace. In-place calls read
all input values before replacing their destination.

## Complete raw result and actual word copies

The literal-word route and the manual raw integer route agree at every
one of the sixteen entries for **every bounded raw input**. No curve,
canonical-coordinate, range or order premise is used for this raw theorem.
Noncanonical results and the source's exceptional behavior are preserved.

The table's stores execute an explicit twelve-iteration indexed copy.
The proof identifies each word, reconstructs each coordinate, preserves
every other row and proves all addresses stay below 192. A complete
interleaved program using actual Lean `Array Nat` operations refines the
unknown-slot caller machine. Its final array has exactly 192 bounded words
and the exact sixteen computed raw points.

Every caller prefix, including all temporary coordinates and initialized
zero cells, remains bounded. Every internal prefix of a twelve-word store
also remains bounded. This is an algorithmic array-copy proof, independent
of a host compiler's chosen implementation of Go's `copy` builtin.

## Field range conditions and derived group domain

Each of the eight reached doublings has its existing ten computed range
conditions; each of the seven additions has its existing seven. The
complete table checker therefore has **129 primitive range conditions in
fifteen groups**. Its Boolean return is proved equivalent to the exact
`Safe` structure on the computed trace. Word and integer checkers agree.
No successful geometric result is supplied as a certificate.

The group theorem accepts the identity, or a point whose additive order
is zero (infinite-order convention) or greater than fourteen. In finite
groups, this means **identity or order at least fifteen**.

This sharper threshold follows from the actual program: every addition
adds `P` to one of `2P,4P,6P,8P,10P,12P,14P`. An order above fourteen makes
both operands nonzero and distinct. Their represented projective
coordinates therefore satisfy the exact full-add geometric domain.
Opposite points remain allowed. The identity case separately derives both
infinity inputs for every addition. No coordinate canonicality is needed
to derive these geometric facts.

In particular, **order fifteen is included**: table entry fifteen can be
infinity and entry sixteen can equal `P`. No proof assumes that all stored
group points are distinct. A generic theorem also characterizes bounded
multiple separation exactly in terms of additive order.

Under those derived geometric facts and the computed range conditions,
the actual 192-word source array represents `(i+1)*P` at every slot
`0 ≤ i < 16`. The concrete P-256 field uses the already proved recursive
Lucas primality certificate. All smaller-order raw computations remain
defined and have their exact proved outputs; this theorem does not silently
repair them or claim a random-input distribution.

## Proof map

| Module | Endpoints | Exact responsibility |
|---|---:|---|
| `P256TableAlgebra` | 3 | Complete fifteen-call DAG, all sixteen trace values and relational table composition |
| `P256TableMachine` | 8 | Unknown temporaries, in-place updates, complete execution and prefix bounds |
| `P256TableProgram` | 1 | Literal 31-step wrapper precomputation |
| `P256TableSource` | 7 | Successful table return, every indexed slot and preserved input |
| `P256TableRaw` | 12 | Literal-word/raw equivalence, packed trace and every reached bound |
| `P256TableLayout` | 16 | Twelve-word loop, exact layout, other-row preservation and actual array stores |
| `P256TableOrder` | 4 | Exact bounded separation, nonzero/distinct multiples and infinite-order case |
| `JacobianRepresentedDomain` | 3 | Group-derived infinity, equal-cross coordinates and full-add domain |
| `P256TableRange` | 2 | Complete computed fifteen-call range checker and word/integer equivalence |
| `P256TableGroupStep` | 3 | Derive each actual call's group/domain result from represented multiples |
| `P256TableGroup` | 3 | All sixteen source entries represent their group multiples |
| `P256TableArray` | 9 | Entire interleaved actual-array program and exact indexed final raw result |
| `P256TableArrayBounds` | 9 | Every array/caller/store prefix and complete memory bounds |
| `P256TableWork` | 2 | Exact eight/seven/sixteen call counts and expanded work |
| `P256TableComplete` | 6 | Complete raw array, every group slot and concrete P-256 instance |

The fifteen point calls expand to **30,147 instructions** in their proved
word programs, with another **192 caller word copies**. The copy count is
an element-copy count; it is not a claim about native instructions or a
runtime `memcpy` ABI.

## Manual Python/C# routes and independent checks

The reusable mathematical implementations are
[`p256_window_table.py`](../Python/Set8/p256_window_table.py) and
[`P256WindowTable.cs`](../CSharp/Set8/P256WindowTable.cs). Their default route
uses a manual four-by-four word product and the four proved Montgomery
folds. C# uses bounded `UInt128` word products and explicit low-word
wrapping; Python uses the same carry recurrence. The efficient alternative
keeps the host's direct integer product as reference code. Both routes
retain the source's exact raw arithmetic and use explicit twelve-word
stores. No cryptographic library supplies the proof route.

[`check_p256_window_table.py`](../scripts/check_p256_window_table.py) compares
all four routes with the literal point/word instruction interpreter and
independent affine group arithmetic. Its
[current receipt](benchmarks/p256-window-table-checks.json) records:

- **700** complete tables and all **192 words** in every route.
- **615** range-safe tables and **85** unsafe raw tables.
- **514** group-correct tables, including **124** identity cases.
- **97** small-order failure controls and four singular-curve controls.
- All **21,700** caller steps, all sixteen stores and preservation of
  neighboring rows; the full-add vector output tail is executed too.
- Seven matched invalid-input rejections in each language.

Efficient inverses in the independent affine checker are reference-only.
The formal result is the general computed-table theorem above; these finite
checks provide independent implementation evidence. The remaining scalar
lookup/control/group steps are listed in the source plan, and the parent
release row remains open for its separately delegated obligations.
