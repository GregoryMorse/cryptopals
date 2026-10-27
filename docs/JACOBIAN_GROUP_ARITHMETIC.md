# Mixed Jacobian group arithmetic and complete windows

Checkpoint: 2026-10-26. This closes **M15c** with **24 exact endpoints**
in three modules, completing M15 together with the earlier
[46 batch-inverse/decoder endpoints](JACOBIAN_BATCH_ARITHMETIC.md).
Every new source compiles without diagnostics on Lean 4.35.0-rc3 with
`-M 2048`. The combined audit passes **5,763 exact endpoints** over **2,233 local
modules**, with all **2,240 pinned inputs** current. Only `propext`,
`Quot.sound` and `Classical.choice` occur. New source/audit targets and
its exact queries use `-M 2048`; retained dependency caps are unchanged.

See [the exact M15c receipt](benchmarks/jacobian-group-arithmetic-proofs.json)
and [the combined receipt](benchmarks/mathematics-first-proofs.json).

## Exact proof map

| Module | Endpoints | Result |
| --- | ---: | --- |
| `JacobianGroupArithmetic` | 4 | The existing Jacobian coordinate formulas implement the actual short-Weierstrass group law. Doubling and general addition cover infinity, equal points, opposites and distinct abscissae, independently of projective rescaling. |
| `IntegerJacobianArithmetic` | 11 | The actual reduced integer doubling and fixed-affine addition branches refine those field formulas. Both infinity ordinates and both intermediate fourth-power normalization variants are covered. Integer state remains canonical, and every reached valid update denotes the exact group sum. |
| `JacobianWindows` | 9 | The computed window has exact length, returns the exact next cursor and composes across arbitrary chunk boundaries. Complete native integer affine and shifted/scaled batch results equal the intended group progression. No successful output or supplied execution trace is a premise. |

## Representation and branch coverage

The decoded point of a finite triple is `(X/Z²,Y/Z³)`; every triple with
`Z=0` represents infinity. In particular, Python's `(0,1,0)` and C#'s
default `(0,0,0)` have the same group meaning. The representation theorem
also admits other unused coordinates at infinity.

For finite pairs, cross-coordinate equalities characterize equality of
the decoded x or y coordinates. Equal x coordinates on the same short
curve force equal or opposite ordinates. Thus the mixed-adder's equality
branch doubles the actual point; its unequal-ordinate branch returns the
actual sum at infinity. Distinct x coordinates use the proved secant
formulas. Doubling handles zero ordinate separately, and the remaining
tangent formula is exact.

The group domain is explicit: a field with `2 != 0`, and points in the
short-Weierstrass group of nonsingular points. The integer implementation
uses a certified prime and canonical coordinates. These are input-domain
conditions, not successful-step or denominator certificates. Once an
initial representation and fixed group point are given, update correctness
and every subsequent representation follow from the program proofs.

The source details are retained. Python multiplies the raw fourth-power
intermediate into the coefficient; C# additionally reduces that
intermediate. A Boolean program parameter covers both. Another parameter
covers the unused infinity ordinate. Normalization identities prove the
same decoded field operation for both variants, rather than assuming the
raw triples coincide at infinity.

## Complete window and decoder composition

The window stores each current point before updating, including the final
update that computes the next cursor:

```text
entries = [P, P+Q, ..., P+(n-1)*Q]
cursor  = P+n*Q.
```

For `n=0`, the entries are empty and the cursor remains `P`. The
`window_append` theorem proves that splitting at any index `m` gives the
same raw entry list and final raw cursor as the whole window. The second
chunk starts from the first chunk's returned cursor. No group-order or
uniqueness condition is needed, so repeated subgroup wraparound and a zero
step are included.

The window invariant returns both all decoded group entries and the final
group cursor. Canonical-state induction supplies M15b's denominator and
zip-length conditions internally. Its single-inversion manual decoders
then return the exact canonical integer encoding of the group progression.
The shifted/scaled x route preserves infinity as zero. These are the
complete computed batch-return theorems, rather than a statement that
the underlying formulas would be correct if a window happened to succeed.

## Native arithmetic routes

`Python/Set8/jacobian_batch.py` and `CSharp/Set8/JacobianBatch.cs` now contain
the reusable mixed updates and window builder. Existing arithmetic wrappers
delegate to them. The hosts' ordered window construction uses the same
builder and carries its returned cursor forward; the duplicated C#
prefix/reverse decoder now uses the M15b batch helper too. Selection,
comparison and protocol logic are outside this arithmetic refactor.

Run `python scripts/check_jacobian_group_routes.py`. The pinned
[host receipt](benchmarks/jacobian-group-host-routes.json) passes:

- 330 doublings and 5,505 mixed additions against independent affine sums.
- 1,680 windows containing 22,224 stored points, checking the exact next
  cursor and composition after splitting each window at its midpoint,
  as raw state and as decoded group values.
- Complete affine point sets on seven nonsingular small odd-prime curves,
  nonunit projective scales, three infinity encodings, zero steps, equality,
  opposites, vertical tangents and repeated subgroup wraparound.
- Published 128-bit base and quadratic-twist instances, zero-length windows
  and invalid negative-length rejection.
- Python helper execution with native `pow` disabled; C# builds and its
  reflection helper compile without warnings or errors.

The earlier batch-inverse receipt is refreshed and still passes 3,862
batches/17,360 entries. Both existing independent batched-walk and bounded
group-search arithmetic regressions pass after the extraction. No oracle
or protocol caller is executed by the focused checker.

## Scope

M15's three mathematical subgates are closed. Mixed parent rows 20–21
retain their candidate/predicate and protocol-return composition, and
repository-wide audit/release work remains separate. These deterministic
mathematical programs introduce no cryptographic distribution assumption.
They do not assert native AST/compiler/ABI equivalence or a physical
allocation/time limit for arbitrarily large requested windows.
