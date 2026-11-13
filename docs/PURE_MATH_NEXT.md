# Remaining pure mathematics

## Current exit — 2026-11-13

**R0–R7, R8.1–2 and R8.3a are source-closed. Next: R8.3b.**
The [quantitative prime-product package](SCHOOF_PRIME_PRODUCT_WORK.md) has
19 endpoints in three modules, fresh zero-diagnostic source checks and
a literal exact-name standard-axiom query at 2048 MiB. See
[the source receipt](benchmarks/schoof-prime-product-source-checkpoint.json).

For `p >= 3`, primes up to `65536+16*p.size`, excluding two and `p`, have
product greater than `8*p`, covering both elementary and Hasse stopping
targets. A generic scale theorem covers arbitrary selector targets.
The bound follows from a proved explicit Chebyshev inequality, with no
empirical density law or numerical small-field sweep. C1 is retired
without activation. The source selector has not been changed.

R8 has 80 checked component endpoints across fourteen modules, not a
fresh combined 80-name build. R7 retains its closed 358-name controller
audit. Current native source/checker closure matches 2,118 next-prime and
35 skip-selector cases per host without a new run. All six delegated
hashes match. Whole R8/SEA/1–66 acceptance stays open; combined published
baseline remains 8,691 until R11's fresh combined source publication.

## Exact next execution round

**R8.3b: actual generated prefix, stopping, skips, fuel and overshoot.**

1. Read actual odd/classical selector policies plus `SchoofPrimeSearch`,
   `SchoofAuxiliaryPrefix`, R8.1–2 source reports and the new product bound.
   Carry exact emitted/tested/cursor/product and excluded-prime provenance.
2. Derive completeness of the consecutive permitted prime prefix from
   the actual least-next-prime theorem, not an ideal stream. Use R8.3a's
   permitted product to prove stopping before the conservative cutoff.
3. Execute exact odd-prefix fuel/postcheck and classical leading-two/
   characteristic-skip policies. Bound emitted/tested/skipped counts,
   largest tested/emitted prime and modulus overshoot. Include a final
   unused next-prime call where the source actually makes it.
4. Sum real R8.2 searches/comparisons/append/product/stop costs and derive
   typed prefix readiness/coprimality/width. Cover both original targets
   and the generic leaf-selector target. Audit/commit, then continue R8.4.

Use `SchoofPrimeProductBound.product_wide` / `stopping_targets` for original
curve targets. `product_wide_at` / `generic_stopping_target` cover arbitrary
leaf targets using `max field (target+1)`. The optional Int32 corollary is
explicit; do not assert every selected auxiliary is below the characteristic.
R8.4 handles strict fast-kernel guards and small fields through actual routes.

## Entire remaining schedule

Follow [PURE_MATH_ROUNDS.md](PURE_MATH_ROUNDS.md): **23 acceptance rounds
in four milestones**, each with ordered steps, inputs and an exact exit.

| Milestone | Rounds left | Required final exit |
| --- | ---: | --- |
| R8 | 3 | Actual stopping/selection and complete supported numeric domains/cost. |
| R9 | 6 | Every degree/precision/raw-height/cache/modulus substitution and both complete finite budgets. |
| R10 | 9 | Supported asymptotics, all 43 required paper scopes, probability laws and errata. |
| R11 | 5 | Fresh combined source/name/axiom/hash build and consistent publication/handoff. |

Current provisional allowances total **20.25–44 focused hours plus build
waits**. The plan preserves closed-round compiler/failure evidence separately
from active development. Next measured reforecast: R8.5. C1 is retired;
C2 remains inactive pending a precisely identified height/cost inequality.

Pure mathematics only. Preserve conditional RC4 and delegated primality/
protocol/distribution/host obligations. Whole-challenge 2^-128 budgets
include wrong answers, no answer and exhaustion. One owned compiler,
initially 2048 MiB, with evidence for larger-cap retries. Never edit a
compiling source or restart a quiet live build. No global challenge runner
or new remote export. Commit checked progress and exact handoffs.
