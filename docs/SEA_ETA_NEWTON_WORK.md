# Newton source-order arithmetic work

This is **A6d.2e.2c.2a**, a pure-mathematics kernel substep of the two
complete Newton loops. The parent **2c.2** is closed by the [83 complete-loop endpoints](SEA_ETA_NEWTON_LOOPS.md). Actual-input **2c.3** is closed in [122 further endpoints](SEA_ETA_NEWTON_COMPOSITION.md), completing parent **2c**. Whole eta generation is closed in [142 further endpoints](SEA_ETA_GENERATOR_WORK.md); complete SEA costs remain open.

## Exact proof contracts

All **59 endpoints** in the five modules compile directly with zero
diagnostics at 2048 MiB on Lean 4.35.0-rc3. The endpoints and native checker
are registered; the combined current-source audit passes **7,531 exact
endpoints**, retaining all preceding 6,868 names. Its **3,011 local
source/audit modules**, **3,018 main pins** and all **75 focused receipts**
are current. Standard axioms only. See [the exact proof receipt](benchmarks/sea-eta-newton-work-proofs.json).

| Source | Endpoints | Contract |
| --- | ---: | --- |
| `SEAEtaNewtonSum` | 12 | Literal left-to-right additions, including zeros; every raw prefix, exact counts, append order and full scalar costs. |
| `SEAEtaNewtonHeights` | 11 | Original-input linear coefficient heights, product headroom for all raw totals, precision clipping and integer/composite-modulus division output heights. |
| `SEAEtaNewtonDivision` | 14 | Eager ascending divisions, accepted prefix values, exact first failure and rejection-prefix cost, all prior work and no subsequent processing, output heights and host agreement; integer exactness and composite-ring unit contracts. |
| `SEAEtaNewtonWrite` | 11 | Every `total[k+shift] += value` in ascending k, source-state refinement, exact writes, native-index costs and final failed test. |
| `SEAEtaNewtonProducts` | 11 | Increasing product order and increasing cell order, complete prepared-product accumulation costs and every complete/partial row prefix. Product generation remains a caller component. |

The source boundary is the retained and polynomial Newton loops in
`Python/Set8/eta_modular.py` and `CSharp/Set8/EtaModular.cs`. The generic
division model is used for positive stage denominators; stage zero returns
the initial unit without calling division. Both full-loop caller proofs are closed in the subsequent
[83-endpoint composition](SEA_ETA_NEWTON_LOOPS.md). No successful whole transcript is an input to a cost theorem.

If positive source row j has height at most j*C, let
`K=C+precision.size+stages.size+1`. Previous coefficient row i has envelope
`1+i*K`. A j-th product has height at most
`j*C+1+(i-j)*K+precision.size`, leaving `stages.size` bits of headroom
under `i*K`. A mass bound therefore covers every unreduced sum prefix.
No intermediate or returned height is an oracle.

For a modular context, products are canonical but totals are not reduced
after every addition. The total envelope includes `modulus.size+stages.size`.
Every coefficient division pays its actual manual inverse again. Its unit
acceptance theorem supports composite rings and does not assume primality.

Collection pays a conservative capacity-copy allowance for each visited
cell. This covers growing-array collection without assuming constant
amortized append or proving library internals. Prices use the existing
arithmetic bit-work convention; they are not measured CPU cycles.

## Literal native validation

Run `python scripts/check_sea_eta_newton_work.py`.

The matrix passes **134 calls per host**, invoking both original Newton
loop bodies with observations added. Coefficient-ring methods are original
source. Independent column convolutions and constructed integral weighted
recurrences check returned rows, and every native event agrees across
Python and C#. Integers, prime modulus 101 and composite moduli 4, 9 and
121 are included. The unused zeroth power-sum row deliberately contains
an unreduced 200-bit value; no positive-j loop reads it.

Per host the matrix checks **468 stages**, **1,338 products**, **4,219
writes**, **1,378 divisions**, **151 carry-one products** and **469 zero
additions**. Raw Newton totals reach **816 bits**. There are **76 deliberate
inexact/nonunit rejections**; exact event equality includes their first
rejected division and the absence of later cells/stages.

Accumulation and eager-division kernel work totals **312,695,074** units for
Python and **312,718,291** for C#, each below the original-input allowance
**1,006,816,572**. Product generation and full stage/outer controls remain
separate caller costs; these totals are not a whole Newton-loop bound.

The raw bodies are invoked directly. Nonunit fixtures intentionally bypass
the generator prelude so that the kernel's rejection contract is exercised;
they do not assert that valid full-generator inputs reach a nonunit divide.
These are mathematical refinement checks, not an actual eta-input or global
modularity proof. Native replay is byte-stable; the [native receipt](benchmarks/sea-eta-newton-work-checks.json)
pins all source. All 11 audit-configuration tests and owned lint/format pass.

## Remaining ordered obligations

1. **2c.2b is closed in [83 endpoints](SEA_ETA_NEWTON_LOOPS.md):** actual generated products, stage/outer controls, both complete loops, recurrence-derived integer/composite recovery and complete host agreement. The earlier kernel totals above retain their narrower scope; the extended native receipt also prices full loops.
2. **2c.3 is closed in [122 endpoints](SEA_ETA_NEWTON_COMPOSITION.md):** actual weighted sums and j basis, both complete recovery orders and costs, all retained residuals and exact returned arrays.
3. **2d is closed in [142 endpoints](SEA_ETA_GENERATOR_WORK.md):** complete entry and rejection, final trim/copy/reversal and exact metadata. Elkies/Atkin/controller costs and asymptotic bounds remain open.

## Current Elkies continuation

Scalar partials **A6d.2e.3a** are closed in [148 endpoints](SEA_ELKIES_COST_WORK.md):
all raw/reduced scalar routes, complete original-input costs, general-ring
iterated derivatives and actual eta caller/native bounds.
The complete target, Elkies and SEA cost gates remain open.

Scalar inverse/division and literal tangent operation bodies **3b.1** are
now closed in [73 endpoints](SEA_FIELD_TANGENT_WORK.md). Quotient-polynomial
bodies, complete sparse tangent/quotient partials and all target-program
cost compositions remain the next **3b.2** boundary.
