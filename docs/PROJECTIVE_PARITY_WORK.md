# General projective parity: P29-R1.1

**R1.1 is source-closed**, with the six full-cycle and five local
factor/root results needed by R1.2 also checked. The package contains
**45 exact public theorem names in five modules**, each compiled with
zero diagnostics and audited using only standard Lean axioms. The
[receipt](benchmarks/projective-parity-proofs.json) records the exact
sources, imported prerequisites, final query and retained development.

This advances the [primary-audit worksheet](CURVE_PAPER_SCOPE_WORK.md),
whose pending statements describe the earlier `c5b22d11` checkpoint.
Its source/name evidence is retained unchanged. **R1.2, R1.3, R10.4c.2
and A6e.2 remain open.** The new result does not yet identify the cycle
count with the polynomial factor count in the actual guarded eta fiber.

## Complete theorem and actual source action

For every odd prime `ell`, every invertible matrix `g` over `ZMod ell`
induces the genuine permutation of all `ell+1` projective lines, and

```text
sign(projectivePermutation(g)) = Legendre_ell(det(g)).
```

`ProjectiveDeterminantSign.determinant_legendre` proves the integer
equality. There is no supplied sign law, diagonalizability, nonsquare
discriminant or observed table in its hypotheses. Scalar, repeated-
eigenvalue, split and nonsplit matrices are all covered.

`ProjectiveMatrixAction` uses the existing source convention:
`none` represents `(1,0)` and `some r` represents `(r,-1)`.
The actual matrix and its inverse supply bijectivity. Normalization
supplies the composition law and hence a group homomorphism to
permutations. `source_power_image` identifies **every matrix power**
with `SEAAtkinProjectiveCoordinate.powerImage`; it is not a resemblance
between two unrelated abstract actions.

## Proof route

1. `FiniteFieldScalingSign` compares the determinant of the Vandermonde
   matrix of all field elements after scaling and after reindexing by the
   actual multiplication permutation. Its determinant is nonzero. Exact
   finite-index summation and Frobenius reduce the exponent to `ell/2`.
   Euler's criterion gives the Legendre symbol; odd characteristic makes
   the two integer signs distinct after reduction.
2. Upper and lower unipotents have `ell`th power one. Their signs are one
   because `ell` is odd. A diagonal matrix acts by multiplication by `a/d`
   with infinity fixed; its character equals that of `a*d` by the nonzero
   square factor `d^2`.
3. The full Gaussian decomposition applies when the leading entry is
   nonzero. Otherwise the proved determinant-one rotation gives a
   nonzero pivot. The rotation is itself a product of three unipotents.
   Both branches are proved as actual matrix equalities.

The finite matrix enumeration from the primary audit remains independent
supporting evidence. It is not used as a premise of any theorem here.

## R1.2 results already checked

`ProjectiveCycleParity.cycleCount` is the number of nontrivial cycles
**plus every fixed point**. Its general sign theorem, even-cardinality
corollary and projective Legendre theorem cover every permutation type.
`equivariant_cycle_legendre` transports the result through any supplied
genuine equivariant equivalence; the actual fiber consumer must still
construct that equivalence.

`FrobeniusFactorCycles` proves, over any finite base field and any field
extension containing a root of an irreducible polynomial, that

```text
Frobenius^n fixes the root  <->  factor.natDegree divides n;
the exact minimal root period equals factor.natDegree.
```

It also proves root coverage for a complete finite factor product and
unique root membership when the factors are pairwise coprime. These
factorization and coprimality premises remain explicit. They must be
supplied by the actual separable fiber/factor consumer, not inferred
from the permutation sign theorem.

## Exact remaining repair order

| Internal round | State | Next required result |
| --- | --- | --- |
| R1.1 | Checked | Reuse this 45-name package and its exact source hashes. |
| R1.2 | Open; cycle core and local factor facts checked | Prove that two roots of one irreducible factor form one Frobenius orbit, identify the complete factor count with all cycles including fixed points, and retain the precise separability/multiplicity domain. |
| R1.3 | Open | Construct the actual equivariant eta/kernel/projective correspondence, substitute determinant `p mod ell`, and connect the factor-count result to the real guarded observation before accepting the four-paper scope. |

R1.2 should next use exact root period and the polynomial root-count
bound to prove that a single irreducible root's Frobenius orbit exhausts
that factor's roots. The complete coprime root partition then identifies
the orbit quotient with the factors. Do not replace that identification
by a supplied factor-count equality or merely an abstract equivariant
permutation hypothesis. R1.3 must discharge that latter hypothesis from
the actual accepted fiber construction.

The original R1.1 allowance of 1.5-3 focused hours is retired. Keep the
remaining R1.2/R1.3 reserve of **1.5-3 focused hours plus builds**, low
confidence. The parent mapping still has its separate 0.25-0.75 allowance.
No part of R1.2 is marked complete merely because its cycle core passes.

## Verification and resources

All five final source checks and the full 45-name query use Lean
4.35.0-rc3 with `-M2048`, one compiler at a time. The scaling module
passes with a 4096 MiB OS ceiling after its retained 2048 MiB import
failure. The action module has both a retained 2048 MiB import failure
and an exact final-source 4096 MiB job-memory failure. Its final pass
and dependent checks use a 6144 MiB OS ceiling for headroom; their
measured committed job memory is about 4 GiB. OS commitment and Lean's
internal allocation limit are distinct measurements.

Only the selected local prerequisite pins are reused, including the
source's projective-coordinate and finite-field period modules. No
unchanged counter construction was rebuilt, no native code ran or
changed, and all six protected hashes remain unchanged. This is a
component source build and exact-name query, not R11's combined build.
The published combined baseline remains 8,691.

```text
python -X utf8 outputs/research/mathematics/checkpoint_projective_parity.py verify
```
