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

The [53-endpoint kernel receipt](benchmarks/sea-regular-kernel-audit.json)
now identifies the literal compiled program, reconstructs the actual
indexed complex kernel, and transfers its division and scalar-closure
identities through the localized eta norm. In particular,
`SEARegularCyclicKernel59.accepted_kernel_is_cyclic` proves that every
accepted specialized root produces a genuine prime cyclic kernel.
`SEARegularDiscriminant59.specialized_discriminant` transfers the signed
target's discriminant identity, including exceptional targets. Source
smoothness and every kernel-loop inverse follow from the branch guards
and the localized small-integer units; they are not extra success inputs.

The [13-endpoint original-curve receipt](benchmarks/sea-regular-original-audit.json)
adds the corrected zero-j-partial formula, true-sign coverage or explicit
bounded exhaustion for the square-root reference, original-curve transport
and the complete signed retry. The direct native kernel is identified
through rational coordinate unscaling, including nonsquare scales.
`SEARegularRetry59.accepted_regular_retry_bounded` derives the initial gcd
checks and a true signed eigenvalue in at most `4d−1` component attempts.
It requires an actual eta root and branch acceptance, without a supplied
kernel, subgroup, callback receipt, completed scan or eigenvalue.

Both hosts now use this regular signed proposal in native Elkies recovery:
[Python](../Python/Set8/sea_regular.py), [C#](../CSharp/Set8/SeaRegular.cs).
The former dual-partial/two-sign proposal remains an independent reference.
The [host receipt](benchmarks/sea-regular-target-host-routes.json) checks
494 paired cases: 486 accepted targets, six zero-j-partial targets, and eight
explicit rejections. It checks reconstructed kernels, Vélu coefficients,
division factors, signed eigenvalues and exhaustive small-field counts.
Field/integer coefficient generation and coordinate rescaling are included.
The 36 complete-count and prior scaling, quotient and square-root receipts
have also been refreshed for the current native sources.

The [17-endpoint source-return receipt](benchmarks/sea-selected-root-return-audit.json)
now closes round 17 as well. It proves the literal generated linear/quadratic
selector, exact inverse-rejection law and complete first-return loop.
`SEARegularRootLoop59.rootScan` computes the actual signed retry using a
context prepared solely from the initial kernel/gcd certificates; its
result is not selected by choice from a correctness theorem.
`elkies_return_some_actual` identifies every return, while
`elkies_return_none_iff` identifies every empty return with rejection of
all selected candidates' checked denominator programs. Unsupported degree,
nonsquare and finite root-search exhaustion produce an empty candidate list.

The exceptional finite-field geometry, complete Elkies return and full
fast-controller gates are now closed. `SEAFastNativeCount59.count_correct`
composes the actual generated-root return with guarded cached Atkin,
computed points, matching, CRT and finite exact fallback. It returns actual
cardinality without a proposed order or successful optimization premise.
See [the complete controller proof map and scope](SEA_CONTROLLER.md).
