# Complete Newton-loop composition

The pure-mathematics **A6d.2e.2c.2b** gate is closed in **83 endpoints**
across nine modules. All compile with zero diagnostics at 2048 MiB on
Lean 4.35.0-rc3. The registered combined current-source audit passes
**7,598 exact endpoints**, retaining all preceding 7,215 names, with
standard axioms only. Its **3,029 local source/audit modules**, **3,036
main pins** and all **76 focused receipts** are current.
See [the proof receipt](benchmarks/sea-eta-newton-loop-proofs.json).
The earlier [59 arithmetic-kernel endpoints](SEA_ETA_NEWTON_WORK.md)
remain included. Actual eta-input **2c.3** is closed in [122 further
endpoints](SEA_ETA_NEWTON_COMPOSITION.md); parent **2c** is complete.

The proved contract covers both actual array layouts, true multiplication
fees, interleaved writes, stage controls, eager division and the outer loop,
including first inexact/nonunit rejection and all preceding work. Bounds
come from the original source rows and derived reached coefficient
heights. Mathematical norm recurrences discharge acceptance without
assuming an already-successful execution transcript.

## Verified contracts

| Module | Verified contract |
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

## Mathematical boundary

The recurrence is an independent commutative-ring Newton identity. Integer
exact division follows from that identity and positive stage indices.
Composite recovery uses the actual manual inverse and unit denominators,
without a primality hypothesis. Target support is the finite zero-extended
array contract. These generic premises are not a successful-execution
certificate: the acceptance and output equalities are conclusions.

Cost bounds apply to arbitrary bounded source rows, including the first
inexact/nonunit rejection. Reached coefficient heights follow by induction;
no product values, preparation fees or intermediate heights are supplied.
Prepared products and the final matrix are denotational views of the
interleaved computation and stored row history. C#/Python values, first
failure, retained prefix and counters agree; arithmetic costs remain
host-specific. Capacity-copy allowances avoid assuming constant-time append.

## Native validation

The [native receipt](benchmarks/sea-eta-newton-work-checks.json) pins all
source. Both literal source bodies and their coefficient-ring methods
pass **134 calls per host**, including integers and prime/composite moduli.
The matrix retains **468 stages, 1,338 products, 4,219 writes, 1,378
divisions, 151 carry-one products, 469 zero additions and 76 rejections**;
raw totals reach **816 bits**. Independent column convolutions and
constructed integral recurrences check the outputs. Exact event equality
checks the first rejected cell and absence of later cells/stages.

Full generated work is **1,674,171,272** units for Python and
**1,675,286,985** for C#, below the input-derived allowance
**24,000,499,783**. Every earlier accumulation/division budget still passes.
Stable replay, all **11** audit-configuration tests and owned lint/format pass.

## Next mathematics

Actual eta inputs **2c.3** are closed in [122 further endpoints](SEA_ETA_NEWTON_COMPOSITION.md):
both complete priced recovery orders, one computed basis, integral and
composite acceptance, every retained residual and exact host/order arrays.
Parent **2c** and whole eta generation **2d** are closed. The latter adds
[142 complete-entry endpoints](SEA_ETA_GENERATOR_WORK.md). Five mathematical
gates remain, starting with Elkies arithmetic costs. Complete SEA costs and
asymptotic bounds remain open. This arithmetic result makes no protocol or
cryptographic probability claim.

## Current Elkies continuation

Scalar partials **A6d.2e.3a** are closed in [148 endpoints](SEA_ELKIES_COST_WORK.md):
all raw/reduced scalar routes, complete original-input costs, general-ring
iterated derivatives and actual eta caller/native bounds.
The complete target, Elkies and SEA cost gates remain open.

Scalar inverse/division and literal tangent operation bodies **3b.1** are
now closed in [73 endpoints](SEA_FIELD_TANGENT_WORK.md). Quotient-polynomial
bodies, complete sparse tangent/quotient partials and all target-program
cost compositions remain the next **3b.2** boundary.
