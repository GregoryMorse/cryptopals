# Quadratic-pair primitives and checked zero/unit query costs

**A6d.2a closes 79 mathematical endpoints in ten modules.** They compose
the actual pair add/negate/subtract/scale/norm arithmetic with the generated
norm-inverse attempt and the retained positive-unit cache. Every new source
directly compiles without diagnostics with Lean 4.35.0-rc3 at **2048 MiB**.
The combined audit passes **5,896 exact endpoints** across **2,281 local
source/audit modules**, with **2,288 main source pins** current.

This component is deterministic arithmetic. Complete projective attempts
are now [closed](SCHOOF_PREPARED_ATTEMPT_WORK.md). Factor/sign retries,
classical counter/CRT and SEA-controller cost composition remain open,
followed by prime/degree and asymptotic bounds.

## Exact proof map

| Module | Endpoints | Mathematical exit |
| --- | ---: | --- |
| [SchoofCanonicalNegationWork](../lean/SchoofCanonicalNegationWork.lean) | 13 | Python's length-preserving coefficient map commutes with trimming on canonical cells. For normalized inputs it equals C#'s trimmed negation literally, preserving length and normalization. Bound all cell and copy/control work. |
| [SchoofPairLinearWork](../lean/SchoofPairLinearWork.lean) | 12 | Actual two-coordinate add, native negation and negate-then-add subtraction thread the generated reducer cache. Derive returned bounds/normalization, exact manual arrays, state correctness, full work and unchanged cubic potential. |
| [SchoofPairScaleWork](../lean/SchoofPairScaleWork.lean) | 6 | Scalar reduction feeds the full source pair multiplier. Retain all five products, both sums, zero-coordinate work and the cubic read; derive bounds and signed scalar cost without requiring a trimmed zero constant. |
| [SchoofPairNormWork](../lean/SchoofPairNormWork.lean) | 6 | The source-order three-product norm has generated values/cache, literal manual-array equality, canonical output of degree below the modulus, full work and a potential charging a lazy cubic fill once. |
| [SchoofNormInverseWork](../lean/SchoofNormInverseWork.lean) | 7 | Generated checked inverse attempts succeed exactly on the unit-gcd branch. Nonunit rejection is charged. Every successful inverse has a derived canonical shape/degree and an actual Bezout certificate. The complete work bound assumes no inverse success or supplied inverse. |
| [SchoofPairPrimitiveMeaning](../lean/SchoofPairPrimitiveMeaning.lean) | 8 | Actual add/negate/subtract/signed scale and norm values have the exact rootwise field meaning at every compatible modulus root and cubic ordinate. |
| [SchoofUnitCacheLookupWork](../lean/SchoofUnitCacheLookupWork.lean) | 7 | A manual linear cache has exact membership semantics, reached search work, full structural pair-comparison envelopes and bounded immutable entry-copy work. |
| [SchoofUnitCacheQueryWork](../lean/SchoofUnitCacheQueryWork.lean) | 5 | Zero and hit paths skip norm/inverse work. A fresh query generates its norm and checked inverse. Exact result/cache erasure and complete potential/work bounds cover both acceptance and rejection while preserving the arithmetic state. |
| [SchoofUnitCacheInvariantWork](../lean/SchoofUnitCacheInvariantWork.lean) | 10 | Start from an empty cache; derive unique, bounded, inverse-certified entries on every insertion. Retain prior entries, grow by at most one per call, and insert nothing on an inverse rejection. |
| [SchoofUnitCacheMeaning](../lean/SchoofUnitCacheMeaning.lean) | 5 | A checked unit norm excludes zero at every compatible curve point for either ordinate sign. Successful retained-cache replies refine the field zero predicate; no successful inverse is a premise of the query algorithm. |

Every source has a corresponding exact `Audit...` module.
[The proof receipt](benchmarks/schoof-pair-primitive-work-proofs.json) records
all theorem names and their standard-axiom dependencies.
[The native receipt](benchmarks/schoof-pair-primitive-work-checks.json) pins
the source-only arithmetic harness and its results.

## Important source distinctions

Python's quotient negation maps every coefficient and keeps its length.
C# normalizes and trims. The literal-array equality theorem therefore
requires normalized input; arbitrary high-zero raw arrays are not asserted
to have equal native negations. The source-sized cost envelopes remain
explicit.

Both scalar methods call the **full pair product**, including when the
reduced scalar is zero. Its second coordinate is empty, but the source
still performs the corresponding products/sums and reads the cubic.
The theorem does not replace that source algorithm with a two-product
scalar shortcut.

For a pair `u + v*y`, the norm is generated in this order:

1. Reduce `u*u`.
2. Reduce `v*v`.
3. Read the stored cubic, performing its lazy first fill if necessary.
4. Reduce the second product times that cubic.
5. Negate it using the actual host policy, then perform the reduced sum.

The polynomial reducer cache is threaded through every operation.
A potential pays the lazy fill once. Python's actual caller enters with
the cubic eagerly prepared; C# may enter with the lazy slot empty.

## Complete elementary work envelopes

Let `H` bound the modulus/coefficient bit lengths, `W` the coordinate
and raw-cubic lengths, and `d` the positive modulus degree. Raw constructor
coefficients can require a larger `H` than the field bit length.
The signed scalar has its own input-height parameter.

Using the previously proved modular-product/sum budgets `M` and `A`,
the new norm unit budget is

```text
3*M(H,d,W) + Neg(H,W) + A(H,d,W) + 14.
```

The actual norm cost plus the resulting cubic potential is at most this
budget plus the entering potential. Returned norm length is at most `d`,
so the generated inverse's coefficient potential uses `d+2`:

```text
Inv(H,d) = d*EuclidRound(H,d+2) + InverseFinish(H,d+2) + 4.
```

This covers nonunit terminal rejection and all reached successful
post-Euclid work: computed scalar inverses, scaling/reduction, product
division, reconstruction and both final literal checks.

For the manual cache reference, let

```text
Eq(H,W) = 2*ArrayComparisonBudget(H,W) + 4
Search(H,W,E) = E*(Eq(H,W)+1) + 1.
```

A query on `E` retained entries has the complete envelope

```text
Eq + Search + Norm + Inv + (2*W+4) + 8,
```

again with the cubic potential on both sides. Exact reached work skips
unexecuted norm/inverse branches on zero/hit paths. The envelope
conservatively includes unused branch budgets.

A failed inverse adds no unit entry, but its norm can already have filled
the cubic or grown the reducer cache. That resulting arithmetic state and
all reached work are retained; rejection is not a state reset. A successful
fresh inverse inserts an immutable value snapshot. The C# source explicitly
copies its two arrays; Python tuples are immutable.

The cache-cost theorem concerns a proved **manual linear reference**.
Efficient native hash tables remain in place and are checked against its
membership/result behavior. The arithmetic model does not prove native
hash-table/compiler/ABI/allocator internals or wall time.

## Native mathematical evidence

```text
python scripts/check_schoof_pair_primitive_work.py
python scripts/check_mathematical_proofs.py --refresh
python -m pytest tests/test_mathematical_configuration.py -q
```

The offline C# harness preserves original source bodies and compares them
with instrumented copies. Python runs both original methods and a
source-preserving observed variant with an independent manual unit cache.
Their full primitive input/output/cache traces match independently generated
arithmetic reports.

Per language, **16 retained sessions** execute **288 calls**:

| Call kind | Calls |
| --- | ---: |
| Pair addition | 16 |
| Pair negation | 16 |
| Pair subtraction | 16 |
| Full-product scalar multiplication | 48 |
| Direct norm | 32 |
| Zero/unit query | 160 |

The query cases include **32 literal-zero returns**, **41 cache hits**,
**39 verified insertions**, and **48 nonunit inverse rejections**.
There are 87 fresh inverse attempts. Repeated nonunits repeat and charge
their failed work; they never become cached units.

Each backend observes exactly **597 polynomial products, 279 polynomial
sums, 183 negations and 167 cubic reads**. These satisfy the literal source
operation identities, rather than merely fitting an aggregate budget.
C# fills its lazy cubic exactly 16 times; Python's entries are already
eagerly prepared. All **16 C# input-array mutation probes** preserve the
previously stored unit, checking the source snapshot behavior.

Cases include characteristic 2/3, fields through 127 bits, raw signed
constructor inputs through 133 bits, signed scalars through 131 bits,
zero scalars/coordinates, nonunits, repeated hits, and modulus degrees
1/2/3/7/95/96/97. Independent manual convolution, division and generated
Euclid models check the arithmetic, inverse results and rejection paths.
Inner inverse arithmetic reuses the separately proved and checked
[Euclid source model](SCHOOF_EUCLID_WORK.md).

The subsequent [50-endpoint precheck component](SCHOOF_ODD_TORSION_CHECKS_WORK.md)
also closes reached failure-operand bounds and once-only global checks.
The [92-endpoint proper-factor component](SCHOOF_PROPER_SPLIT_WORK.md)
closes A6d.2c.2a. The [80-endpoint whole-norm component](SCHOOF_WHOLE_NORM_WORK.md)
also closes A6d.2c.2b and the full construction gate.
Generated retry composition (A6d.2c.3) remains.

## Next mathematical exit

**A6d.2b.1 is now closed in 61 endpoints:** see [the source-order block map](SCHOOF_POINT_SCHEDULE_WORK.md).
**A6d.2b.2 is also closed in 65 endpoints:** see [the complete point-branch map](SCHOOF_POINT_BRANCH_WORK.md).
**A6d.2b.3 is also closed in [33 endpoints](SCHOOF_POINT_LOOP_WORK.md).**
**A6d.2b.4 is also closed in [38 endpoints](SCHOOF_PREPARED_ATTEMPT_WORK.md).**
Continue with **A6d.2c: complete factor/sign retry**, using these generated
primitive/cache reports and the established Frobenius construction.
Its source-specific branches must charge the repeated norm, gcd and factor
certificates, sign-root construction and both eager child constructors.
They must derive inherited-root bounds and each child's new cache state.
See [the remaining counter cost map](SCHOOF_COUNTER_COST_GAPS.md).
