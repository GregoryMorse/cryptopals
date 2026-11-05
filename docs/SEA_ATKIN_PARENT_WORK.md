# Atkin parent: R2 work in progress

R2 / A6d.2e.4f remains open. This is a progress map, not a source-closure
receipt. The complete scope and exit remain in
[PURE_MATH_ROUNDS.md](PURE_MATH_ROUNDS.md). The closed R0 and R1 receipts
remain prerequisites; the published combined baseline is still 8,691.

## Actual entry and domain

The source entry points are `atkin_restriction` in
[Python](../Python/Set8/sea_atkin.py) and `TraceRestriction` in
[C#](../CSharp/Set8/SeaAtkin.cs). Both compute the curve discriminant,
manual inverse and special-j decision before relation generation. They
do not execute the Elkies parent's early `7 < p` / `ell < p` boundary.

The generated relation is specialized and passed to the full factor-degree
routine first. Only after an order returns does the independently executed
all-roots guard impose `max 7 ell < p`. Its second specialization, quotient
construction and generic proposal are real additional work. The complete
cost must retain generation and degree work later discarded by this guard.

## Proved arithmetic components

- `SEAAtkinParentPreludeWork` and `SEAAtkinParentPreludeMeaning` model the
  actual prelude without an inserted precision boundary. Complete costs
  start from original signed curve coefficients. The accepted curve guard
  proves inverse existence and ellipticity; returned j is canonical and
  has its field formula, and the special-j guard proves both coefficients
  nonzero.
- `SEAAtkinParentRelationDomain` proves the actual eager denominator
  domain: integer generation has no characteristic bound; modular
  generation succeeds exactly when its Newton denominators are units.
  For the reached odd primes this is `ell < p`. A returned generator
  derives admissibility, row count, coefficient bounds and the leading row.
- `SEAAtkinParentGeneratedWork` composes the original generator and first
  specialization across both routes, including the rejected modular
  denominator case. Its all-outcome cost has no supplied successful
  relation or early `ell < p` premise.
- `SEAAtkinWholeHeaderWork` preserves C#'s normalization before the
  all-roots boundary and Python's normalization after that boundary. It
  derives the strict geometric domain at the actually reached guard.
- `SEAAtkinWholeScaleWork` executes the fresh manual inverse for
  `j/(j-1728)`, pricing the signed subtraction and unreduced product.
- `SEAProgramCheckedSemantics` composes checked-expression evaluation
  through the actual shared-register interpreter. Successful values alone
  from a totalized inverse would not establish the guard domain. The
  concrete quotient primitives must discharge this checked contract.
- `SEAUnitCheckedPolynomial` supplies the quotient-ring polynomial and
  sparse-partial lemmas needed by that concrete discharge. Its current
  compilation state is recorded in the WIP inventory.

The [WIP inventory](benchmarks/sea-atkin-parent-wip.json) pins the current
sources and records passing versus pending compilation explicitly. No
axiom-audit or complete-parent claim follows from this progress snapshot.

## Remaining work inside the same R2 round

1. Construct the whole-fiber quotient from the second, actually executed
   specialization and derive its canonical monic array and positive degree.
2. Execute the scale, both raw constant embeddings, literal X and the
   shared 122-instruction generic proposal with its actual retained cache.
   Bound all attempted work, including nonunit rejection and copies.
3. Discharge the checked-expression interpreter contract from concrete
   quotient arithmetic and inverse certificates. Derive compatibility of
   every actual relation partial with the compiled norm; connect accepted
   output to the existing whole-fiber inverse-domain theorem.
4. Compose the original parent through R0 degree, the independent all-roots
   guard and R1 full signed candidates, preserving each exception, deferral
   and empty-list branch. Bound the proposed order and every downstream
   parameter from the actual returned metadata and original inputs.
5. Connect the actual Frobenius trace and canonical/original curve sign
   handoff. Preserve any geometric premise still required by the existing
   mathematics; squarefreeness cannot stand in for ordinary reduction.
6. Prove literal host output agreement, complete original-input cost and
   accepted restriction meaning. Run exact-name standard-axiom inspection,
   repin dependencies, publish the final proof map/receipt and commit R2.

No protocol/recovery source is part of this work. Lean starts at 2048 MiB;
any larger retry requires retained evidence of an exact-source memory exit.
