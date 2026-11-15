# Complete factors and Frobenius cycles

This is the R10.4c.2/O1/P29-R1.2 component worksheet. It extends the
accepted [projective parity core](PROJECTIVE_PARITY_WORK.md); that
earlier worksheet and its receipt remain unchanged historical evidence.
The actual guarded eta/kernel/projective consumer remains R1.3.

## Mathematical statements

`IrreducibleFrobeniusOrbit.roots_one_orbit` proves that for an
irreducible polynomial `f` over any finite field F, any two roots x and
y in any field extension K satisfy

```text
Frobenius^i(x) = y for some 0 <= i < f.natDegree.
```

The exact-period theorem already checked in R1.1 makes the first
`f.natDegree` iterates distinct. Frobenius is an F-algebra homomorphism,
so every iterate is a root. The polynomial root-count bound makes this
injection onto the entire root set. Transitivity is proved, rather than
assumed; K need not itself be finite or algebraically closed.

`PermutationOrbitCount.orbitEquiv` constructs an equivalence from the
actual `SameCycle` quotient to the disjoint sum of nontrivial cycle
factors and individual fixed points. `orbit_card` identifies its
cardinality with the existing full `cycleCount`. No fixed point is
discarded because Mathlib's `cycleType` omits singleton cycles.

`FrobeniusFactorCount.rootPermutation` constructs the permutation on a
polynomial's complete root set by the literal map `x -> x^(Nat.card F)`.
Injectivity of the Frobenius algebra homomorphism and finiteness of the
root set supply bijectivity. Every power of this permutation agrees with
the actual field-map iterate.

`factor_count` then proves

```text
factors.card = cycleCount (rootPermutation fiber)
```

under these explicit premises:

- `fiber` is the product of the supplied finite set of factors;
- each factor is irreducible and factors are pairwise coprime;
- each factor has a root in K.

The complete product gives root coverage. Coprimality gives unique
factor membership. The preceding orbit theorem proves that membership
in one factor is exactly membership in one Frobenius cycle. The proof
constructs the bijection between factors and the actual orbit quotient.
It does not assume a factor count, orbit identification, or cycle law.
In particular, degree-one factors contribute one cycle each. The empty
factor product and empty root set are also covered. A repeated-factor
product is outside this square-free domain; multiplicities are not
silently counted as distinct cycles.

## Verification and precise boundary

Three sources and a fresh literal query check all 11 new theorem names
with Lean 4.35.0-rc3 and `-M2048`. Each source must finish with no
diagnostics, the exact source/import hashes unchanged, and only the
standard allowed axioms in the name query. The contained-import memory
exception is reused from the prior parity package: a 6144 MiB Windows
job ceiling, with measured commitment around 4 GiB. Compiler and OS
limits measure different resources. Failed development checks remain
labelled development evidence.

```text
python -X utf8 outputs/research/mathematics/checkpoint_frobenius_orbit.py verify
```

The [component receipt](benchmarks/frobenius-factor-count-proofs.json)
closes R1.2 only. R1.3 must construct the actual eta-root/kernel/torsion-
line/projective equivalence, prove it intertwines Frobenius, identify
the actual determinant with `p mod ell`, and supply the factorization,
coprimality and root-existence premises on the checked guarded domain.
Only then may Proposition 6.3's factor-count interpretation be accepted.

No native route runs or changes. Protected draft hashes remain unchanged.
This is a scoped source/name build, not the final combined build; the
published combined baseline remains 8,691.
