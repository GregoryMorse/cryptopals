# Actual guarded eta-fiber factor parity

This is the final P29-R1.3 mathematical component of R10.4c.2.
It uses the unchanged [general projective sign proof](PROJECTIVE_PARITY_WORK.md)
and [complete factor/cycle bridge](FROBENIUS_FACTOR_COUNT_WORK.md).
Their historical receipts remain unchanged. Full four-paper acceptance
also requires the eta and supported-cost reconciliation.

## Actual parent result

`SEAGuardedFiberParity59.actual_fiber_factor_parity` proves

```text
(-1) ^ (normalizedFactors (actual_eta_fiber ell terms j)).card
  = legendreSym ell p.
```

Its inputs are prime characteristic p, an odd prime ell, the actual
localized coefficient-ring map, j, and nonvanishing of the actual
denominator norm. No root labeling, torsion basis, correspondence,
Frobenius law, factor-count equality, trace, or determinant is a premise.
The exponent counts the complete irreducible factor multiset, including
all degree-one factors. Separability is derived, so this multiset has
no repetitions on the admitted domain.

`unit_checked_fiber_factor_parity` supplies that norm condition from
the actual successful whole-quotient `checkedValue` result. Its explicit
domain is `ell > 2`, `ell + 1 < p`, prime p and ell, and the literal
quotient unit-check program returning `some result`. There is no supplied
geometric certificate. A failed guard makes no fast-fiber claim; the
already checked complete counter retains its exact fallback.

## Four completed mathematical steps

1. Reuse `actual_eta_norm_and_frobenius`. That construction derives a
   complete injective eta coordinate from all accepted kernels, actual
   cyclic subgroups and a chosen existing torsion basis. Its inputs have
   no supplied root/subgroup equivalence. `norm_root_equivalence` now
   constructs a genuine equivalence between the entire polynomial root
   set and the projective directions from that derived norm.
2. The actual eta one-step law and the proved root-equivalence meaning
   give equivariance between the literal root permutation `x -> x^p`
   and the same actual torsion matrix's projective permutation. The
   `source_power_image` theorem identifies the coordinate conventions.
3. The actual matrix determinant theorem supplies `p mod ell`.
   Injectivity of the derived eta coordinate makes its split norm
   separable. `normalized_factor_count` derives the complete product,
   irreducibility, coprimality, root existence and no-multiplicity facts
   from the canonical normalized factors. No supplied factorization or
   count is substituted for this step.
4. Compose the actual equivariance, full-cycle sign theorem and canonical
   factor count. The result is Proposition 6.3's factor-count parity on
   the actual guarded eta fiber. All matrix types and fixed points are
   covered by the general core. This does not silently enlarge the guard
   domain to every exceptional or repeated classical modular fiber.

## Source/name checks and resource evidence

Two new sources contain four public theorem declarations. Both sources
must compile with zero diagnostics, and the fresh literal query must
report every name with only the standard allowed axioms. Exact selected
source/import hashes are frozen for each owned compiler. The small
canonical-factor source uses Lean `-M2048`; the actual consumer and its
query use `-M3072` after a retained interpreter-memory failure on the
consumer at 2048. The selected actual dependency closure is reused by
hash rather than rebuilt. The OS job ceiling is 6144 MiB, with measured
consumer commitment about 5.5 GiB. This exceeds the soft convenience
preference for an evidenced import requirement.

The first consumer attempt exposed a merged setup overwriting a selected
external artifact's private data-file group. The runner now merges all
public setup data before installing the final selected artifact groups.
That failure and subsequent memory/source-development failures are retained
as development evidence; they are not successful source checks. New
failure-memory filenames distinguish setup and internal cap.

```text
python -X utf8 outputs/research/mathematics/checkpoint_guarded_fiber_parity.py verify
```

The [component receipt](benchmarks/guarded-fiber-factor-parity-proofs.json)
closes P29-R1 only. The [four-paper acceptance](CURVE_PAPER_ACCEPTANCE.md)
separately checks all required P28/P29/P30/P30a rows and costs. Neither
receipt is R11's fresh combined build or a native/host execution guarantee.
The published combined baseline remains 8,691. All six protected drafts
remain unchanged, and no native program or external upload runs here.
