# Vélu validation arithmetic

Source checkpoint: **2026-11-04**. The first arithmetic portion of
**A6d.2e.3d.1** has **15 checked endpoints in two modules**, with zero source
diagnostics and an exact-name standard-axiom audit at **2048 MiB** on
**Lean 4.35.0-rc3**. The
[source receipt](benchmarks/sea-velu-row-source-checkpoint.json) pins all
source/audit hashes, endpoint names, axiom sets and compiler results.
These endpoints are not yet registered in the combined audit. This does
not close the public Vélu helper or parent validation package.

The actual division-free scalar schedule uses 39 fresh-register instructions
and five reductions: `s1`, `s2`, `s3`, `targetA` and `targetB`. Slots 0–5 hold
the selected coefficients `c1,c2,c3`, signed curve parameters `a,b` and
degree `d`. Its complete budget follows statically from the original input
bit envelope and modulus, with no measured intermediate or supplied cost.
Every instruction is total on the mathematical arithmetic model; positive
modulus gives canonical outputs. Public input guards are the next boundary.

The returned triple is proved equal to the existing division-free Newton
target `targetFromHead(a,b,d,Head(c1,c2,c3))`. Its root-sum interpretation
reuses the established Newton identities. Canonical representatives upgrade
that common field result to literal Python/C# integer-triple equality.
These are mathematical models of the arithmetic schedules; no new native
execution or literal AST/compiler verification is claimed.

All 45 shared register values satisfy a finite certificate checked against
the actual instruction list. This preserves sharing instead of expanding
the whole interpreter into a duplicated expression tree. The certificate
proves every operand is already available and every computed equation is
correct. It introduces no new assumption or unchecked numerical snapshot.

| Module | Checked endpoints |
| --- | ---: |
| `SEAVeluRowPrograms` | 11 |
| `SEAVeluRowMeaning` | 4 |

Still open: derive the conditional coefficient reads and frame heights from
the original kernel array; price the actual field/length/monic guard,
including rejection; compose the complete helper and parent tuple comparison.
Then finish the derivative/cubic gcds, both independent Bézout certificates,
fresh division-polynomial membership and the remaining validation packages
in [the ordered queue](PURE_MATH_NEXT.md).

The temporary aggregate query source was removed after checking. Permanent
individual audit files retain all 15 names. The aggregate log SHA-256 is
`9a458f23aca4a9d8065f4f88c179aca79b9765e885495a9c4d38081574944da6`.
