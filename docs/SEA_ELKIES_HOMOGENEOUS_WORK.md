# Complete homogeneous-kernel program

Source checkpoint: **2026-11-04**. Subgate **A6d.2e.3d.2b is source-closed**
in **35 new program endpoints across six modules**, together with **five
generic Horner endpoints freshly rebuilt and checked**. All seven source
modules have zero diagnostics. The complete **40-name** axiom inspection
passes at **2048 MiB**, using **Lean 4.35.0-rc3** and standard axioms only.
The [source receipt](benchmarks/sea-elkies-homogeneous-source-checkpoint.json)
pins every source/audit, theorem name, axiom set and direct compiler result.
The generic theory was outside the registered audit's source-pin set, so it
was rebuilt before rechecking all six dependent modules.

Combined registration is pending. The registered audit remains **8,691
endpoints**, and all source pins for the preceding [67-endpoint preparation](SEA_ELKIES_IMAGE_WORK.md)
remain current. The [complete signed row](SEA_ELKIES_SIGNED_ROW_WORK.md)
is now source-closed in 40 endpoints at 2 GiB. The [complete half
scan](SEA_ELKIES_HALF_SCAN_WORK.md) is now source-closed in 49 endpoints.
The [eager recursive split package](SEA_ELKIES_EAGER_RETRY_WORK.md) is now
source-closed in 76 endpoints at 2 GiB. The wrapper and complete Elkies/SEA
costs remain open. Next is **3d.4**, the checked eigenvalue wrapper, in the
[ordered mathematics queue](PURE_MATH_NEXT.md).

## Exact arithmetic and traversal

The nonempty original kernel is represented as `low++[leading]`. Its
coefficients may be arbitrary signed integers. The program executes:

1. One full pair product for `Z²`.
2. One full pair scale of the literal one by the raw leading coefficient.
3. Every coefficient of `low.reverse`, in source order:
   update the projective power; multiply the current value by X; reduce the
   signed coefficient and scale the updated power; add the two results.
4. The final loop test and the subsequent literal empty-pair comparison.

Both hosts evaluate those arithmetic arguments in that order. A zero
coefficient still executes its scale and all row operations. Scale retains
the existing full five-product pair multiplication and cubic read. The
array reversal/slice and descending-index administrative envelope are
charged; the final C# comparison at signed index −1 is paid explicitly.

The row and loop models carry the complete reciprocal/lazy-cubic state.
Their potential bounds telescope through every source operation, including
the first cubic load. The returned value is canonical and bounded, and
the arithmetic state remains correct. Each returned coefficient array has
length at most the current component degree, a tighter statement than the
working-width bound. Manual-array erasure is proved for each row, the
entire loop and the complete kernel evaluator.

## Original-input cost

The current component context supplies its actual positive canonical
modulus, degree/field/cubic bounds and valid arithmetic state. The previous
preparation package derives those conditions from original component inputs.
The current projective point supplies the established canonical/bounded
point invariant.

The kernel arguments remain independent of the component modulus. The
complete bound derives:

- the raw coefficient height from the maximum bit length in the original
  `low++[leading]` array;
- the number of rows from `low.length`;
- counter bit bounds from `(low.length+1).size`;
- every intermediate scalar, pair and cache bound from the executed calls.

Consequently, recursive children still pay for the original full kernel.
No child-modulus degree is substituted for its row count. No canonical raw
kernel, intermediate envelope, successful transcript or callback price is
assumed. The final inequality includes the resulting cache potential.

The runtime lift and literal comparison satisfy the existing complete
projective-runtime specification. The certified-unit cache is unchanged,
and the number of unit queries is **zero**. Both true and false closure
outcomes retain the reached arithmetic work and state. The returned
Boolean is proved equivalent to the complete manual-array value being
the literal empty pair.

## Polynomial and field meaning

The descending traversal is proved equal to the original ascending
coefficient array, before any specialization. Integer coefficient casts
commute with every field embedding. Over **every field extension**, at
**every root of the current component modulus**, and for either valid
ordinate sign, the complete source evaluator agrees with the homogeneous
Horner recurrence for the original full kernel.

The base quotient coordinates x,y and the current point's affine abscissa
u are distinct variables. Writing X,Z for the evaluated current projective
coordinates, whenever `X = u·Z²`, the returned field value is

`(Z²)^d · kernel(u)`, where `d = low.length`.

When **Z ≠ 0**, that value is zero exactly when the original kernel
polynomial vanishes at u. Accepted literal closure therefore implies that
root condition for each finite affine specialization. A single
specialization supplies a field-value statement; literal array equality
retains its own complete source check.

At **Z = 0**, the separately proved value is `leading·X^d`. An affine-root
conclusion is not made in this case. The later signed-scan geometry must
derive the relevant finite-coordinate/nonzero-denominator conditions from
the actual scalar/torsion argument. This gate does not assume that every
reached input point is finite or that a closure test succeeds.

| Module | Checked endpoints |
| --- | ---: |
| `SEAElkiesHomogeneousHorner` — existing generic theory | 5 |
| `SEAElkiesHornerCoefficients` | 8 |
| `SEAElkiesKernelRowWork` | 5 |
| `SEAElkiesKernelLoopWork` | 3 |
| `SEAElkiesKernelPointWork` | 5 |
| `SEAElkiesKernelPointMeaning` | 8 |
| `SEAElkiesKernelRuntime` | 6 |
| **Total** | **40** |

The [complete signed row](SEA_ELKIES_SIGNED_ROW_WORK.md) is now
source-closed in 40 endpoints at 2 GiB, including both comparisons and
every reached append and split prefix. The [complete half scan](SEA_ELKIES_HALF_SCAN_WORK.md)
is now source-closed in 49 endpoints, including whole fresh-entry costs and
signed eigenvalue/trace meaning. The [eager recursive split package](SEA_ELKIES_EAGER_RETRY_WORK.md)
is now source-closed in 76 endpoints at 2 GiB. Next prove the checked
wrapper and complete Elkies attempt.

The five coarse mathematical gates remain open. These are mathematical
algorithm and bit-work proofs, with no literal AST/compiler, native
allocator or wall-clock claim. Protocol/recovery files were preserved.
Permanent individual audits retain all 40 names; the temporary aggregate
query was removed after its exact hash was verified, and its receipt
retains the self-contained evidence.
