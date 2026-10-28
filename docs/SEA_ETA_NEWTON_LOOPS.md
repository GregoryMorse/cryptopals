# Complete Newton-loop composition

This is the pure-mathematics **A6d.2e.2c.2b** workstream. It remains open.
The arithmetic kernels are closed in [59 endpoints](SEA_ETA_NEWTON_WORK.md);
the last published combined audit passes 6,868 endpoints. The extension
here is being validated and is not yet registered in that published audit.

The intended exit covers both actual array layouts, true multiplication
fees, interleaved writes, stage controls, eager division and the outer loop,
including first inexact/nonunit rejection and all preceding work. Bounds
must come from the original source rows and derived reached coefficient
heights. Mathematical norm recurrences must discharge acceptance without
assuming an already-successful execution transcript.

## Source checkpoint in progress

| Module | Intended contract |
| --- | --- |
| `SEAEtaNewtonLayout` | Retained precision and floor carries, polynomial stage precision, source domains, signed/native counter controls and stage height interfaces. |
| `SEAEtaNewtonGeneration` | True source-row/previous-row multiplication, prepared products as a denotational view, exact coupling to the interleaved loop, actual counts and generated preparation costs. |
| `SEAEtaNewtonStageBounds` | Derive every prepared-product height and dimension; combine all computed multiplication and accumulation costs; bound raw totals from original inputs. |
| `SEAEtaNewtonStage` | Complete allocation/setup/accumulation/division cost, accepted-prefix heights, exact success/failure counters and composite-unit acceptance. |
| `SEAEtaNewtonLoop` | Full outer-loop cost from original source inputs, derived reached histories, eager stopping and finite array-history views. |
| `SEAEtaNewtonLoopCounts` | Exact completed/failed prefixes, all products before failure, checked cells, retained rows and native/source-cache index domains. |
| `SEAEtaNewtonSemantics` | Actual generated totals equal independent mathematical Newton totals; integer exactness and composite cancellation derive acceptance. |
| `SEAEtaNewtonLoopRecovery` | Complete-loop recovery from norm recurrences and finite support, without assuming runtime acceptance. |
| `SEAEtaNewtonHostAgreement` | C#/Python normalization/division conventions agree on values, failure position, prefix data and counters; costs stay separate. |

The first four modules, the complete outer-loop cost module and the
recurrence/acceptance module compile directly with zero diagnostics at
2048 MiB: 60 endpoints on Lean 4.35.0-rc3. The exact-count, complete-recovery
and host-agreement modules are under validation. The extended native
checker passes 134 calls per host, preserves all arithmetic-kernel
coverage, and now prices generated multiplication, setup and outer controls
and checks exact triangular product counts and first-failure divisions.
Remaining work includes validating exact-count, complete-recovery and
host-agreement proofs, refreshing native source pins,
registered compilation and the combined freshness/axiom audit. Actual eta
inputs and retained positive residuals remain the subsequent **2c.3** gate.
The parent Newton/extraction, eta-generator and SEA gates stay open.
