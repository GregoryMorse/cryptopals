# Finite algebraic selection and exponent reconstruction

This is the mathematical part of M05 in
[the mathematics-first queue](MATHEMATICAL_GAPS.md). It concerns fields,
modules, finite group searches and integer CRT. Protocol execution and the
remaining host adapters belong to parent rows 23–24.

The new program definitions compute their results from the group elements,
period and factor list. An exponent occurs only in correctness theorems as
a witness to the input equation; it is not an argument to the program.

| Source | Mathematical result |
|---|---|
| `FactoredGroupOrder` — 6 endpoints | A complete prime-factor list makes the finite period/quotient-power screen equivalent to exact order. Repeated factors are allowed. First-success selection is sound, completes when the finite list contains a valid element, and checks at most the list length. |
| `FiniteAffineSelection` — 10 endpoints | A nonconstant affine expression has at most one root. For nondegenerate coefficients, three distinct candidates include a nonzero admissible parameter. The finite selector has a proved cost bound; its invertible change of generator reconstructs the original vector and preserves exact additive order. |
| `ConcreteAffineSelection61` — 5 endpoints | The published prime scalar field and selected parameter instantiate the general construction. The first candidate is computed to succeed in one check. The vector-space results apply to any module over that scalar field. |
| `ConcreteAffineCurveOrder61` — 3 endpoints | The actual published verification point, selected generator and selected public point all have the exact prime subgroup order. These proofs use scalar multiplication in the actual curve group; they require no module structure on its full cofactor-bearing group. |
| `FactoredPowerReconstruction` — 9 endpoints | Actual projected finite searches produce every exponent residue; manual generalized CRT combines them. Any positive divisor moduli whose LCM is the full period suffice, including overlapping/composite moduli. Range and power verification cover the final return. |
| `ConcreteFactoredGroups61` — 10 endpoints | All four published modular values have their full claimed order, rather than merely that period. Both complete factor lists have the computed LCM and positive divisor properties required by reconstruction. |
| `ConcreteFactoredReconstruction61` — 6 endpoints | The general computed program returns both published local exponents, with at most 4,434 and 3,668 counted search iterations. No successful local-search premise is supplied. |
| `SquarefreeSourceGroupSearch` — 7 endpoints | The helper's ceiling-square-root width equals `sqrt(order-1)+1`. Its first-insert table and inclusive last giant slot preserve soundness/completeness. A successful prefix keeps its first result and cost after that slot is appended. |
| `SquarefreeSourceReconstruction` — 5 endpoints | The source-shaped projected-search loop includes the complete-product guard, actual manual CRT, returned-period check and final power check. Every in-range power exponent is recovered under the stated exact-order and complete-factor conditions. |
| `ConcreteSquarefreeReconstruction61` — 2 endpoints | Both published computations instantiate the exact square-free helper model, with the same 4,434/3,668 search bounds. |
| `ManualIntegerSquareRoot` — 15 endpoints | The integer Newton loop computes the exact floor root, preserves positive estimates on its valid input path and takes at most `log2(n)+2` loop tests. The program definition invokes no square-root primitive. |

These eleven source/audit pairs add **78** endpoints. The two array/lattice
modules in [the lattice refinement](LATTICE_ARRAY_REFINEMENT.md) add another
15. All 93 bodies compile under `-M 2048`. The original 165-endpoint gate
is now included in the expanded 1,029-endpoint/433-local-module gate, which
also covers the [next LLL mathematics checkpoint](LLL_RATIONAL_ARITHMETIC.md).
All 440 pinned inputs match; only standard foundational axioms occur.
See the [completed receipt](benchmarks/mathematics-first-proofs.json).

## Manual and reference numerical routes

Python's shared manual Newton implementation now lives in
`Python/Set8/number_theory.py`; the curve helper imports it, preserving its
existing public import. The manual square-free search uses it for the
ceiling width. The efficient `math.isqrt` route remains available.

C# retains its optimized bit-length-seeded integer Newton route and its
floating-point reference width. The manual square-free search uses a
value-seeded integer Newton route. Both integer routes share one loop,
and the manual route uses no floating-point root or bit-length helper.

`python scripts/check_integer_square_root_routes.py` checks both hosts on
4,112 values, including large perfect-square boundaries up to 513 bits,
plus nine finite group-search cases and C# rejection controls. It verifies
the defining squared inequalities, all reference/manual results, and the
absence of a native root call on Python's manual search route. The seven
focused Python tests also pass, and C# builds with no warnings/errors.
The [runtime receipt](benchmarks/integer-square-root-host-routes.json) pins
the tested sources and assembly. Runtime parity is separate from the
universal Lean theorem.

## Scope of the bound and paper coverage

The search bounds count baby-table iterations and giant-table probes.
They do not count machine bytes, wall time, every modular multiplication
inside exponentiation, or failures of the operating system. Integer-root
iterations have their own logarithmic theorem.

The shared helpers are explicitly named `pohlig_hellman_squarefree` and
`PohligHellmanSquareFree`. This formalization covers that implemented
square-free specialization and its Shanks searches, with exact source
width and return guards. It does not claim a formalization of general
prime-power digit lifting. The more general divisor/LCM reconstruction
theorem uses complete projected searches; it is not presented as the
optimal prime-power algorithm from the paper.

The general selector's finite-list membership premise is explicit. It
does not say that every arbitrary candidate list contains a generator.
The affine three-candidate theorem derives its own existence statement;
the published modular instances use independently checked exact-order,
factor and exponent-equation certificates. No statistical distribution
or cryptographic collision hypothesis enters these mathematical results.
