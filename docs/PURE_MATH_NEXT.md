# Remaining pure mathematics

**Current round: R9.2b. 18 acceptance rounds remain.** R0-R8, R9.1
and R9.2a remain source-closed. Continue the [authoritative work cards](PURE_MATH_ROUNDS.md)
in their existing order; the full 1-66 goal remains active.

## Latest checked progress - 2026-11-14

Five newly committed components add **125 endpoints in twelve modules**:

| Component | Endpoints | Commit |
| --- | ---: | --- |
| [Regular scalar/jet targets and complete proposal](CURVE_REGULAR_TARGET_PRICES_WORK.md) | 38 | `5b19e072` |
| [Reduction and prepared contexts](CURVE_PREPARED_INPUT_PRICES_WORK.md) | 20 | `dfa1af49` |
| [Norm queries and source Frobenius images](CURVE_QUOTIENT_IMAGE_PRICES_WORK.md) | 26 | `d750311a` |
| [Complete retry split envelope](CURVE_RETRY_SPLIT_PRICES_WORK.md) | 9 | `93760829` |
| [Points, signed scan and initialized retry](CURVE_ELKIES_RETRY_INPUT_PRICES_WORK.md) | 32 | `f1ed7b40` |

Each has a fresh full exact-name standard-axiom query. Source checks have
zero diagnostics: 43 endpoints at 2048 MiB and 82 at 3072 MiB, with each
larger-cap source's exact-source 2048 MiB memory failure retained. Their
final source passes total 426.423 compiler seconds and fresh queries
95.349 seconds; these are build times, not measured active development.

Reuse the earlier [sharper auxiliary](CURVE_AUXILIARY_SHARP_WORK.md),
[35-name root-prefix](CURVE_ROOT_INPUT_PRICES_WORK.md) and
[70-name kernel/ODE/Velu](CURVE_KERNEL_INPUT_PRICES_WORK.md) receipts.
The eight R9.2b components total 254 distinct endpoints in 24 modules;
all ten R9 receipts total 480 in 48 modules. These are separately queried
components, with no fresh combined 254- or 480-name query.
**R9.2b stays open.** Published combined baseline stays 8,691.

## Exact next work: finish R9.2b

1. Finish `SEAElkiesCheckedTail.budget`: outer gcd screens, raw Bezout
   work and fresh membership. Reuse
   `CurveElkiesRetryInputPrices.initializedPrice`; its complete signed
   scan and recursive split costs are checked.
2. Join the checked guards/kernel envelope, trace finish and actual
   `SEAElkiesCheckedAttemptWork.budget`, then complete regular/Elkies
   parents. Consume the checked proposal price rather than repeating it.
3. Bound the actual `SEAAtkinParentProgram.budget`, including its prelude,
   generated specialization, degree work, candidate list and finish.
4. Finish fresh classical residue and exact certification prices, using
   proved division-polynomial suppliers and existing finite caps. Pay
   every retry child, reducer policy, abandoned parent and fallback.
5. Compose actual `SEAObservationStepWork.budget` and
   `SchoofCounterResidueWork.budget`. Export only named global leaves;
   pass the complete R9.2b gate, commit and continue R9.3.

The [detailed current card](PURE_MATH_ROUNDS.md#r92b--kernel-quotient-torsion-and-fallback-heights)
names each consumer and its acceptance condition. Preserve raw signed
`a,b`, original characteristic guards and valid small-field/large-auxiliary
fallbacks. R9.3 owns global cache/state lifetime; R9.4-5 consume every
producer in both complete original-input prices.

## Remaining acceptance milestones

| Milestone | Rounds | Acceptance result |
| --- | ---: | --- |
| R9 | 4 | Remaining operand/global-state substitutions and both full finite budgets; A6e.1 closed. |
| R10 | 9 | Implemented cost model, both supported asymptotics, all 43 paper scopes, probability compositions and errata; A6e.2 closed. |
| R11 | 5 | Registration/preflight, fresh combined mathematical source build, release and exact delegated handoff. |

The provisional allowance remains 14.75-32 focused hours plus build
waits; it has not been reset or represented as measured historical work.
Reforecast from the actual remaining formulas at the R9.2b and R9.5 exits.

## Session checks and boundaries

```text
python -X utf8 outputs/research/mathematics/checkpoint_elkies_retry_inputs.py verify
python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify
python -X utf8 outputs/research/mathematics/validate_round_plan.py
```

Preserve all six delegated hashes. Pure mathematics only; no protected
source imports/compilation, global challenge runner or new remote export.
Use one owned compiler, initially 2048 MiB, retaining exact-source memory
failures before larger retries. No compiler is live at this checkpoint;
recover any subsequently recorded live handle and never restart a quiet
process. Continue the current work card across context/turn boundaries;
a helper file or short turn is not a round exit.
