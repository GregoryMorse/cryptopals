# Exact order of the standard P-256 curve

Checkpoint: 2026-10-26. A4 contains **99 directly compiled endpoints in
seven modules**, with no diagnostics. The combined current-source audit
passes **5,763 exact endpoints** across **2,233 local modules**, with
all **2,240 main source pins** matching and only the standard axioms.
The three existing query families keep 2 GiB caps; the twelve-endpoint
Hasse-consumer family uses 4 GiB. **A4 is closed for the stated
mathematical domains.** See the
[focused proof receipt](benchmarks/p256-curve-order-proofs.json).

This discharges the standard curve's point-annihilator premise left
explicit in [A3c.2b](P256_SCALAR_GROUP.md). It proves the actual curve
cardinality, then supplies every point's period to the public scalar
theorem. No curve order, generator period or Hasse estimate is an input
assumption of that concrete theorem.

## Exact parameters and certificates

All five values come from `initP256` in the retained, byte-pinned
[Go 1.8.1 source](../data/research/go181/p256_amd64.go): the field modulus,
scalar order, curve coefficient and generator coordinates. Their source
copyright and BSD license remain retained. The curve is
`y² = x³ - 3*x + b` over the actual prime field.

`P256CurveParameters` proves nonsingularity, constructs the generator as
an actual curve-group point, proves it nonzero and identifies its exact
canonical integer coordinates. The field's existing nine-node Lucas
certificate is reused. The new
[scalar-order certificate](../data/research/go181/p256-order-primality.json)
has ten recursive Lucas nodes. Every factorization, smaller prime, full
power and prime-divisor power is kernel checked. Discovery software is
outside the trusted argument.

The generator's complete scalar multiple is divided into 32 byte blocks.
The [cached trace](../data/research/go181/p256-generator-order.json) records
every integer prefix and Jacobian checkpoint. Each block equality is
computed by the Lean kernel from the actual reduced arithmetic, and the
generic prefix theorem supplies its group meaning. A corrupted checkpoint
does not provide a period premise: it must satisfy its exact block
equality. The final checkpoint is projective infinity.

## Cardinality argument

The proof composes these steps:

1. The checked generator period, nonidentity and prime scalar order imply
   that the generator has exact order `N`.
2. The curve-point group is finite. Lagrange therefore gives
   `N ∣ Nat.card curve.Point`.
3. The existing complete Hasse proof gives
   `(#curve - (p + 1))² ≤ 4*p`. Exact integer inequalities then show that
   `0 < #curve < 2*N`.
4. The only positive multiple of `N` below `2*N` is `N`. Thus the actual
   curve cardinality equals the pinned scalar order.
5. Every point is annihilated by `N`; every nonzero point has exact order
   `N`. The sixteen-point table's sufficient order condition follows.

The Hasse bound comes from the repository's complete isogeny/Frobenius
development, attributed in `TauCeti/UPSTREAM.json`. The public
`CurveCardinalityHasseBound` bridge exposes its mathematical statement.
The cardinality proof does not assume a numerical point count, a sampled
distribution or a probabilistic primality test.

This is a deterministic certificate that the source's published order is
the actual cardinality. The previously completed general Schoof/SEA
algorithms cover curve-order discovery.

## Public scalar consequence

`P256PublicConcrete.public_group` covers every point of the actual curve
and arbitrary-length scalar byte input. It reuses the proved manual
byte reduction and the source-shaped word caller, supplying the
annihilator from `P256CurveCardinality.every_point_period`.

The theorem still states the historical caller's computed sufficient
range/geometric domain and the input's representation of a curve point.
Those are distinct from the order premise now discharged. The historical
noncanonical raw arithmetic and its exceptional formulas are unchanged.
No theorem asserts correct group output on every arbitrary bounded raw
triple.

## Exact proof inventory

| Module | Endpoints | Mathematical content | Direct compiler cap |
| --- | ---: | --- | ---: |
| `P256CurveParameters` | 5 | Exact field/curve, generator, coordinates and widths. | 2 GiB |
| `IntegerJacobianScalar` | 4 | Complete binary updates, canonical states and represented prefixes. | 2 GiB |
| `P256OrderPrime` | 11 | Ten recursive Lucas nodes and the scalar-order primality theorem. | 2 GiB |
| `P256GeneratorOrder` | 67 | Initial state, generic generator refinement, 32 raw blocks, 32 group prefixes and period. | 2 GiB |
| `CurveCardinalityHasseBound` | 1 | Public interface to the complete Hasse theorem. | 2 GiB |
| `P256CurveCardinality` | 9 | Exact generator order, Hasse, Lagrange, cardinality and every point's order. | 4 GiB |
| `P256PublicConcrete` | 2 | Derived table-order condition and complete public scalar result. | 4 GiB |
| **Total** | **99** | **Exact names listed in the seven audit modules.** | |

The legacy cardinality consumer exceeded the 2 GiB cap while loading the
complete development. Both Hasse consumers' source and audit targets use
4 GiB for that shared dependency. The Hasse bridge's legacy audit also uses
4 GiB; its source itself compiles at 2 GiB. A separate Hasse-consumer
axiom batch keeps this exception separate from the other 2 GiB batches.
These are compiler caps, not measured physical-memory claims.

## Independent arithmetic evidence

The [checker](../scripts/check_p256_curve_order.py) and
[receipt](benchmarks/p256-curve-order-checks.json) compare **3,279 complete
binary prefixes** using Jacobian and independent affine arithmetic in
both Python and C#. They include small fields, infinity and vertical
branches, arbitrary projective scales, all scalars in widths zero through
five on the selected small-curve points, and standard-curve scalar/order
boundaries through 257 bits.

Both languages check all 32 exact generator checkpoints. Recursive Lucas
validation compares handwritten modular powers with the efficient
reference powers. The isolated C# build treats warnings as errors and
uses checked arithmetic. Its integer-square-root dependencies are copied
as an exact source slice from the existing arithmetic implementation;
no unrelated challenge runner is executed. Both languages reject six
invalid arithmetic inputs, and five audit-configuration regressions pass.
The latter now include exact dependency-family partitioning and duplicate
query rejection, added by the coefficient-work audit.

The general and cardinality claims are Lean results. These finite host
checks provide implementation evidence alongside them.

## Reproduction and scope

```text
python scripts/generate_p256_curve_order.py
python scripts/check_p256_curve_order.py
python scripts/check_mathematical_proofs.py --refresh
python -m pytest tests/test_mathematical_configuration.py -q
```

This work is pure arithmetic and group mathematics. It adds no parent
challenge row and closes no delegated protocol, observation, recovery,
native ABI or total-failure-probability obligation.
