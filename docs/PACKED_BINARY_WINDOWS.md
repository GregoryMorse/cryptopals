# Exact selected binary windows

This is mathematical task M08 in the [ordered queue](MATHEMATICAL_GAPS.md).
Its domain is finite linear algebra over GF(2), exact integer bit packing,
paired greedy selection and binary-reflected Gray enumeration.

## The mathematical gap

The existing selector proves independence of a **set** of packed signatures.
The running Gray accumulator consumes an **indexed list** of seventeen
integer vectors. Distinct signatures alone would not justify independence,
and an existential good window would not certify the returned window.

The new composition retains the vector/signature pairing, converts the
independent set into the exact indexed family, and proves injectivity of
the packed signature of every selected XOR combination. It applies to an
arbitrary signature width. It does not require a 17-by-17 public-signature
identity minor. The complete kernel-basis certificate still includes its
stated free-coordinate identity, described below.

## Proof map

| Source module | Exact endpoints | What is proved |
| --- | ---: | --- |
| [PackedBinaryIndependence](../lean/PackedBinaryIndependence.lean) | 10 | Bit-vector/integer unpacking is injective and carries XOR to GF(2) addition. The selected XOR fold equals its binary linear combination. Independent packed signatures recover every selection coefficient. Any 16-bit linear constraint has a nonzero distinguishable selected combination within the finite Gray domain. |
| [SelectedPackedWindow](../lean/SelectedPackedWindow.lean) | 11 | Every retained pair comes from the original list. The first seventeen outputs preserve bounded vectors, their exact signatures, unique signature indices and indexed independence. The actual selected window reaches a nonzero constraint-kernel vector in the running integer accumulator. |
| [SourceSelectedWindow64](../lean/SourceSelectedWindow64.lean) | 13 | Each indexed vector is exactly the corresponding element of `returnedWindow`. The source row evaluator is the exact packed linear signature. Both integer and bit-vector signatures are injective on the selected combinations. The existing complete kernel-basis certificate supplies the window-size guard and composes with the same returned list. |

`SourceSelectedWindow64.complete_selected_window` is the composed endpoint.
Its kernel-basis premises are explicit: bounded vectors, annihilation of
the specified rows, an identity on their free coordinates, and the complete
rank/dimension equation. These are the existing mathematical certificate,
not a supplied successful Gray scan or an assumed signature injection.
Deriving that certificate from the elimination computation is M09.

For every XOR-linear map from the selected vectors to sixteen bits, the
endpoint gives an index `i` with

```text
1 <= i <= 131071 = 2^17 - 1
0 < runningIntegerXor(i) < 2^2176
constraint(runningIntegerXor(i)) = 0
packedSignature(runningIntegerXor(i)) != 0
```

The constraint-kernel existence argument is finite pigeonhole/linear
algebra; the bound comes from exhaustive enumeration of all nonzero
17-bit Gray choices. The same returned vectors occur throughout the proof.
No random sampling or probability hypothesis is introduced.

## Verification and scope

All 34 new source endpoints have direct, diagnostic-free checks under
Lean 4.35.0-rc3 with `-M 2048`. The aggregate freshness and exact axiom audit
are recorded in [the mathematical receipt](benchmarks/mathematics-first-proofs.json)
and [the selected-window receipt](benchmarks/packed-binary-window-proofs.json).
Only the standard foundational axioms are allowed by that gate.

This closes the M08 mathematical composition. Native language/runtime
composition and protocol interpretation belong to the delegated workstream.
M09 is mathematically closed: packed rows, pivot stages and the complete controller
with input preparation and exact original rank/provenance are proved.
Actual complete kernel extraction and generated finite-array certificate
acceptance are also proved. The highest-pivot loop is now total and its
paired selector retains independent original signatures in input order,
reaching exactly seventeen whenever input rank suffices. M11 and M12 are
also closed; see [the table/root map](BOUNDED_GROUP_TABLES.md) and
[the limb arithmetic map](LIMB_ARITHMETIC_LOOPS.md). The affine solver is also closed; see
[its proof map](AFFINE_SOLVER_LOOPS.md) and
[the exact loop map](BINARY_ELIMINATION_LOOPS.md).
