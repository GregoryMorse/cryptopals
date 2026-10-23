# Regular signed SEA targets

The outstanding exceptional-target gate in Challenge 59 is a finite-field
identification problem. A root of the eta relation must produce the actual
cyclic quotient, including when the weighted j partial `dj` vanishes.
Checking an assumed square root or an assumed kernel does not identify it.

The [40-endpoint Lean receipt](benchmarks/sea-regular-target-audit.json)
closes the analytic and differentiation part of that gate. Every module
and exact axiom audit passes with a 2,048 MiB Lean limit. The dependencies
contain only the repository's allowed standard Lean axioms.

Write `D = (2πi)⁻¹ d/dz`, `s` for the eta exponent parameter,
`dg = g Φ_g`, `dj = j Φ_j`, and `h = E₂ − E₂,target/ℓ`.
Differentiating the actual generated eta relation gives

```
s E₄ dg h = −12 E₆ dj.
```

Differentiating this product directly, rather than dividing by `h` or `dj`,
gives a regular expression for `D h − E₂ h/6`. In Lean:

```
H = −12 E₆ dj / (s E₄ dg)
S = −12/s · ((−E₄/2 + E₆²/(3 E₄²)) dj/dg
             + E₆/E₄ · (D(dj) dg − dj D(dg))/dg²)
A = (E₄ + H² + 12 S)/ℓ².
```

`SEAEtaRegularFourthAnalytic59.actual_regular_fourth_target` proves
`A = E₄,target/ℓ⁴` whenever source `E₄` and `dg` are nonzero.
It includes `dj = 0` and source `E₆ = 0`. The algebra module also proves
agreement with the existing generic formula and the corrected exceptional
formula containing the j-j partial. It does not discard intermediate
inverse guards from the existing generic program.

For signed sixth-weight recovery, normalize by `q = E₄/E₆` on the usual
nonspecial source domain. The canonical source forms are both
`t = E₄³/E₆² = j/(j−1728)`. Lean proves

```
q D j = −j,
q E₂ + 6 D q = 3t − 2.
```

Let `A_c` be the regular fourth expression in these canonical coordinates.
Ramanujan's derivative identity on the actual ordinary or Fricke quotient
then gives the signed expression

```
B_c = ((3t − 2 − qh) A_c − 3q D A_c)/ℓ
    = q³ E₆,target/ℓ⁶.
```

`SEAEtaCanonicalRegularTarget59.generated_signed_sixth` proves this for
every actual conjugate of the computed relation, including `dj = 0`,
without a target-E₄, target-j, dual-partial or preferred-square-root guard.
The only nonvanishing assumptions are source `E₄`, source `E₆`, and `dg`.
The generated relation/root identity is derived internally.

`SEAFieldJet59` and `SEAFieldJetAnalytic59` prove structural forward
differentiation of the guarded rational syntax, its actual complex
derivative, linearity, field-map compatibility, and preservation of the
source's nonzero-value guards. This is a finite algebraic construction;
it does not call a numerical derivative or a symbolic algebra library.

Still required before closing the exceptional finite-field gate: identify
the literal compiled program with these analytic expressions, transfer
its kernel and discriminant identities through the localized eta norm,
and compose both host signs and all rejected/accepted controller branches.
The analytic receipt alone does not close rounds 16, 17 or 19.
