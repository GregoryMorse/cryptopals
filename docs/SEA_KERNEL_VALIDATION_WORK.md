# Kernel validation mathematics

Source checkpoint: **2026-11-04**. Derivative/cubic preparation and the
complete ordered gcd screens are source-proved in **68 endpoints across
ten modules**, with zero source diagnostics and exact-name axiom checking
at **2048 MiB**, **Lean 4.35.0-rc3**. Standard axioms only. The
[source receipt](benchmarks/sea-kernel-gcd-source-checkpoint.json) pins all
names, axiom sets, compiler results and source/audit hashes. This includes
the earlier 32 endpoints committed in `8b6d0755`.

The [registered publication](benchmarks/sea-kernel-gcd-proofs.json) passes
the combined **8,641-endpoint** freshness/axiom audit, preserving all 8,573
preceding names and axiom sets: 3,498 local modules, 3,505 main pins, 86 current
focused receipts, 23 configuration tests and owned lint. The separate
68-endpoint validation query stays at 2048 MiB; every prior query group,
endpoint count and cap is unchanged. Full validation and Elkies/SEA costs
remain open.

The derivative executes the actual indexed products, each host's signed
reduction policy, and final trim/copy; its field meaning is the formal
derivative. The separately prepared array `[b mod p,a mod p,0,1]` is exactly
`X³+aX+b`. All widths and heights come from original inputs. Both arrays are
prepared before the first gcd, including when that first screen rejects.

The monic kernel is `low++[1]`, with arbitrary signed interior coefficients.
The first gcd division pays its real input normalization; subsequent left
buffers are the preceding canonical divisors. A decreasing right length
bounds all division work. The common extended-Euclid model's plain-gcd
projection charges its division path, excluding unexecuted coefficient
updates. Terminal monic scaling is included. If the derivative is empty,
the source scales the original raw kernel directly; the manual inverse of
the leading one and fast/reference product equality are proved.

The parent executes the cubic gcd only after a derivative gcd of length
one. Exact failure-prefix and gcd-count theorems account for this early
exit. Complete budgets use the original kernel length, fixed cubic width
four, signed parameter heights and raw coefficient heights, with no supplied
successful run or intermediate-height certificate. No `ell<p` assumption is
used for these public algebraic checks.

Acceptance is equivalent to a square-free kernel coprime to the curve cubic.
It gives separability and nonzero cubic value at every kernel root, including
roots in extension fields. A positive-degree kernel with zero derivative
rejects after exactly one gcd; the cubic gcd is not reached. Both hosts have
the same acceptance result. These conditions do not yet certify prime-order
torsion; that comes from the later division-polynomial membership check.

| Module | Checked endpoints |
| --- | ---: |
| `SEAKernelDerivativeWork` | 11 |
| `SEAKernelCubicWork` | 7 |
| `SEAKernelValidationInputs` | 8 |
| `SEAKernelGcdLoopWork` | 6 |
| `SEAKernelGcdRawFinish` | 12 |
| `SEAKernelGcdWork` | 7 |
| `SEAKernelGcdBudgets` | 4 |
| `SEAKernelGcdScreens` | 5 |
| `SEAKernelGcdMeaning` | 5 |
| `SEAKernelGcdRejection` | 3 |

Next: **3d.1d**, both independent Bézout checks. Their polynomial inverse
already has internal certificate checks; the two external schoolbook
certificates must still be executed and priced separately. Existing inverse
work theorems require a canonical modulus. The
[raw-divisor and extended-Euclid foundations](SEA_BEZOUT_VALIDATION_WORK.md)
now have 14 source-checked/axiom-audited endpoints at 2 GiB, pending combined
registration. Next compose inverse finishing/internal checks and both
external certificates without assuming canonical kernel interiors. Then close the
fresh membership helper (**3d.1e**) and the remaining
[ordered mathematical packages](PURE_MATH_NEXT.md).

These are mathematical algorithm models. No literal AST/compiler/library,
allocator, wall-clock or new native-execution verification is claimed. The
temporary aggregate query was removed after checking; its hash is retained
in the self-contained receipt. Permanent individual audit files retain all
68 names.
