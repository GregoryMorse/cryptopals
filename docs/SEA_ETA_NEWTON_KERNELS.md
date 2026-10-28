# Eta Newton and extraction kernels

This checkpoint advances **A6d.2e.2c**, a pure-mathematics component of
the existing SEA coefficient-cost gap. Parent Newton/extraction and whole eta
generation are closed; complete SEA costs remain open.

The preceding weighted power-sum gate is closed in
[166 exact endpoints](SEA_ETA_POWER_SUM_WORK.md). The published combined audit has
6,713 endpoints, retains all preceding 6,662 names, and passes with
standard axioms only. It includes every kernel described here.

## Mathematical contracts

| Module | Exact endpoints | Contract |
| --- | ---: | --- |
| `SEAEtaNewtonWeights` | 12 | The floor carry is zero or one; the literal signed subtractions are nonnegative; retained precision is positive; shifted writes and native temporaries stay in range. |
| `SEAEtaJBasisWork` | 16 | Each degree is computed by a separate binary power, including degree zero. Complete basis setup cost, exact rounds/squares, update bounds, lengths, raw leading one, and input-derived integer/modular heights. |
| `SEAEtaJBasisSemantics` | 4 | Every priced basis coefficient equals the coefficient of the corresponding power of the formal j unit. Identity and `ZMod` normalization preservation are discharged, including composite moduli. |
| `SEAEtaExtractionPrefix` | 12 | Literal source-update equation with a saved incoming pivot; injective targets, untouched cells, raw product/subtraction bounds, once-per-degree integer height growth, pivot cancellation, and canonical completed zero-shift rows. |
| `SEAEtaExtractionWork` | 7 | Complete single-degree arithmetic cost and exact updates, including unreduced products/subtractions, normalization, index/control fees and final loop test. Earlier cells and cleared pivots are proved directly. |

These statements total **51 endpoints**. Verification status and exact
source hashes are recorded in [the exact proof receipt](benchmarks/sea-eta-newton-kernel-proofs.json). The
matrix heights and prices are functions of original parameters or bounded
incoming operands; no bound on an already-computed answer is assumed.

For weights `w(i) = floor(i*v/ell)`, Euclidean division gives

```
0 <= w(i) - w(j) - w(i-j) <= 1,    0 <= j <= i, ell > 0.
```

Consequently a source product retains either `P` or `P-1` cells. The
integer extraction bound for one degree is `R+B+1` bits, where `R`
bounds the incoming residual and `B` bounds that basis row. It does not
multiply the height increase by the number of writes: different inner
indices touch different residual cells.

The saved pivot is essential. The first inner write clears its source
cell; all later writes in that degree still multiply the original pivot.
The source-step theorem states this explicitly rather than silently
reading the cleared cell again.

## Native mathematical checks

Run `python scripts/check_sea_eta_newton_kernels.py`.

The checker copies the original C# arithmetic methods into an isolated,
offline project and inserts observations into the original Python methods.
It compares every write and eager residual scan against a separate prefix
model. Independent repeated products provide j-basis coefficients.

The matrix contains **96 calls per language**: 36 basis calls and 60
extraction calls, using integers and moduli 4, 9 and 101. It checks 88
separate powers, 2,016 writes, 744 residual tests and 24 deliberately
rejected cases. Raw extraction values reach 155 bits. Rejected cases also
verify that rows after the first failure are never processed.

The endpoints and component checker are registered in the standard build,
mathematical audit and full application check command. All five source
modules compiled cleanly at 2048 MiB, and an independent 51-name axiom
query passed. The subsequent extraction and Newton-kernel extensions bring the
current freshness/axiom audit to 7,436 exact endpoints across 2,991 local
source/audit modules, with 2,998 matching main pins and all 74 focused
receipts current. The parent **2c** gate is closed below.

## Completed 2c composition

1. **Closed in [96 further endpoints](SEA_ETA_EXTRACTION_WORK.md):** complete
   descending row/outer extraction, derived residual heights, all copies,
   allocations and controls, and eager success/first-failure scanning. The
   current-source combined audit passes 7,436 exact endpoints and retains
   all preceding names, with standard axioms only.
2. [The 59-endpoint arithmetic kernels](SEA_ETA_NEWTON_WORK.md) close
   **2c.2a**: every raw prefix, linear stage height, shifted write and eager
   accepted/rejected division. **2c.2b** is closed in [83 endpoints](SEA_ETA_NEWTON_LOOPS.md): generated products, both complete loops, stage controls and recurrence-derived acceptance.
   Reindex only the final mathematical sum, preserving source order in
   intermediate states and prices.
3. **Closed in [122 actual-input endpoints](SEA_ETA_NEWTON_COMPOSITION.md):**
   actual weighted sums and computed basis, both complete priced recovery
   orders, integer/composite acceptance, every retained residual and exact
   returned arrays across hosts and orders. Native replay and combined
   freshness/axiom audit pass, completing parent **2c**.

Whole eta generation **2d** is closed in [142 further endpoints](SEA_ETA_GENERATOR_WORK.md):
validation, every rejected prefix, final trim/copy/reversal, exact returned
coefficients and metadata, and original-input complete cost. Next is
**A6d.2e.3 Elkies arithmetic costs**; complete SEA costs remain open.

## Current Elkies continuation

Scalar partials **A6d.2e.3a** are closed in [148 endpoints](SEA_ELKIES_COST_WORK.md):
all raw/reduced scalar routes, complete original-input costs, general-ring
iterated derivatives and actual eta caller/native bounds.
The complete target, Elkies and SEA cost gates remain open.

Scalar inverse/division and literal tangent operation bodies **3b.1** are
now closed in [73 endpoints](SEA_FIELD_TANGENT_WORK.md). Quotient-polynomial
bodies, complete sparse tangent/quotient partials and all target-program
cost compositions remain the next **3b.2** boundary.
