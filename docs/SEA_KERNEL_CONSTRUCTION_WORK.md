# Kernel-construction mathematics

## K1 source checkpoint: 2026-11-04

**80 endpoints in nine modules** pass direct source checks and one exact-name
axiom audit at **2048 MiB**, using Lean **4.35.0-rc3**. The axiom audit allows
only `propext`, `Quot.sound` and `Classical.choice`. Permanent individual audit
files list all 80 names. This checkpoint is committed before continuing K2–K4;
the published combined audit remains **8,255 endpoints** until registration.

The actual logarithm loop over prime `p>2` returns exactly when `2*d<p`;
the exponential loop returns exactly when `d<p`. Every inverse actually
reached is necessary, even with a zero numerator. For native calls `d>=1`,
the completed composition computes the literal Elkies logarithm and its
exponential coefficients through degree `d`. Both language switches are
independent. Initialized, written and future cells are accounted for.

Complete costs use the original modulus, auxiliary level, degree and signed
coordinate-sum height. Canonical input coefficient arrays supply the incoming
operand envelope; K4 must derive these arrays from both actual coefficient
calls. No measured intermediate, assumed recurrence, cost callback or successful
transcript is a cost premise. Initialization, buffers, guards, increments,
weighted sums and failed-prefix propagation are included.

Every reached exponential row evaluates all its weighted terms before its
inverse. After a failing row, later prefix dispatches add no terms. Through
degree `d<p`, there are exactly `d*(d+1)/2` terms and `d*(d+1)` multiplication
operations. Both counts have unconditional upper bounds allowing rejection.

Native counter/index bounds follow from the original odd auxiliary level.
The series composition alone has boundary `ell<=p`; the earlier coefficient
calls have the stronger boundary `ell<p`, which suffices for all series units.
Denominator products and coefficient arithmetic remain arbitrary precision.
The native interface always derives `d>=1` from `ell>=3`.

| Module | Endpoints |
| --- | ---: |
| `SEAKernelSeriesPrograms` | 10 |
| `SEAKernelSeriesCost` | 10 |
| `SEAKernelSeriesStructure` | 8 |
| `SEAKernelSeriesUnits` | 8 |
| `SEAKernelSeriesCompletion` | 10 |
| `SEAKernelSeriesMeaning` | 10 |
| `SEAKernelSeriesVisits` | 9 |
| `SEAKernelSeriesCompose` | 8 |
| `SEAKernelSeriesNativeBounds` | 7 |

## Remaining ordered work in A6d.2e.3c

1. **K2 retained powers:** derive the complete stored table from the actual
   multiplication loop, all allocation/reference-copy costs and original-input
   height bounds. Python skips zero products; C#'s kernel multiplier does not.
2. **K3 descending extraction:** derive each pivot/kernel/residual update;
   account for every cell, normalization and final residual/monic check,
   including rejected outputs.
3. **K4 complete constructor:** compose both coefficient calls, K1–K3 and
   guards/failures. Connect the executed arrays to the existing cyclic-kernel
   identification theorem under its actual geometric and characteristic domain.

Validation/signed eigenvalues and the whole Elkies attempt follow, then the
Atkin, controller/fallback, parameter-bound and asymptotic gates in
[the ordered queue](PURE_MATH_NEXT.md). Full kernel construction and full SEA
costs are still open. This is deterministic algebra and cost mathematics.
No new native execution, allocator, literal AST or wall-clock claim is made.

## Source evidence

The temporary aggregate query source is removed after checking. Its permanent
individual audit files retain every queried name. The checked aggregate log
has SHA-256 `3b3524000d1584e64da1f2c208c0db30acbbcba4eb86736802c0e99bd0b5371d`. Direct checks and the exact-name
query completed with zero errors; direct sources had zero diagnostics.
The following source hashes identify this checkpoint:

- `SEAKernelSeriesPrograms`: `510024d2a6a81add8775d3603618f64817e709e8e4069d1a5cb8676ab2cf856f`
- `SEAKernelSeriesCost`: `c324e91e7de2523c14b9d92eb0dbd36271d796358bdcdcbb470bc1411e1a1ad5`
- `SEAKernelSeriesStructure`: `635417e1702bcbc5c0e447935284bf75a0d45369600917784a6f66efa0ab876e`
- `SEAKernelSeriesUnits`: `c5f4d53b0a7a3c3f3083758d59b653116bc7878fa1d9fa442fb62ba232528cee`
- `SEAKernelSeriesCompletion`: `356e3c14a71974531f27ee9e50462c96288a27e03eb80c403c5e6037fca053f0`
- `SEAKernelSeriesMeaning`: `cea8fb7f1632c91a3662f6bf56e4b6acb249563a0d882e612124dbe7b75a999b`
- `SEAKernelSeriesVisits`: `1e7060aff0bf5c0f5ee2f10265fc3a7c999b7741807a4261d7a44306ea69321c`
- `SEAKernelSeriesCompose`: `b1daaf2c70b373a4de4eeb98a2b17e9854b76146044b5e8310c306224f2561e4`
- `SEAKernelSeriesNativeBounds`: `903eb6f5013c5a06a160794c9bba90606dbaf5f1088803ee08db76930e461098`
