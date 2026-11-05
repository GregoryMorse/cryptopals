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
  sparse-partial lemmas needed by that concrete discharge.
- `SEAPartialCommutation` proves both derivative-order commutation and
  coefficient-map compatibility over arbitrary commutative rings.
  `SEAProgramCheckedRing` and `SEAQuotientCheckedProgram` discharge the
  interpreter's checked contract from actual quotient division/inverse
  certificates and the concrete partial semantics. Generated compatibility
  is discharged by `SEAAtkinWholeChecked` below.
- `SEAAtkinWholeInput`, `SEAAtkinWholeFiberWork`, `SEAAtkinWholeTargetWork`,
  `SEAAtkinWholeProgram` and `SEAAtkinWholeWork` compose the entire
  independent all-roots guard and prove its original-parameter price for
  every outcome. This includes the second specialization/shape test,
  fresh quotient before the fresh scale inverse, two unreduced constant
  embeddings, literal X, all 122 generic instructions, retained cache,
  nonunit failures and discarded work.
- `SEAStoredBivariate` identifies the exact nested coefficient layout with
  the polynomial used by the sparse interpreter. `SEAStoredNorm` and
  `SEALocalizedIntegralNorm` prove its exact connection to the integral and
  localized research norm. This is coefficient-exact polynomial equality,
  transferred through an injective complex embedding and genuine ring
  maps; finite-field point samples do not substitute for that identity.
- `SEAAtkinParentCandidateBudget` proves monotonicity through all divisor,
  matrix-power and traversal prices. It removes the computed order from
  the final candidate bound using the actual degree return's
  `order <= ell+1` guarantee.
- `SEAAtkinParentProgram` models the entire original parent, including
  argument exceptions, deferrals, empty candidates and the final record.
  `SEAAtkinParentWork` proves the complete original-input all-outcome price
  without an accepted-result or successful-transcript premise.
- `SEAAtkinWholeChecked` discharges generated polynomial compatibility
  using the actual source specification and exact localized norm identity.
  `SEAProgramValueAgreement` supplies the full value/None register-program
  composition needed for literal host agreement. Their current compilation
  checks pass at 3072 and 2048 MiB respectively. `SEAGenericTargetChecked`
  passes at 2048 MiB: it transfers every successful output of
  the actual 122-instruction program to checked expression evaluation and
  extracts its returned b-expression.
- `SEACanonicalCheckedInputs` proves checked canonical-curve expressions
  in an arbitrary whole quotient, including repeated factors and
  nilpotents. `SEAAtkinWholeInitial` decodes the two actual unreduced
  constant embeddings and literal X from the fresh manual scalar inverse.
  They pass at 3072 and 2048 MiB respectively.
- `SEAAtkinWholeBranch` proves that successful actual execution supplies
  a checked branch witness. `SEAAtkinWholeNorm` identifies the actual
  second specialization's modulus with the universal fiber and derives
  the research denominator-norm condition from the executed guard. Both
  pass at 3072 MiB; a successful witness is not a public input.
- `SEAAtkinParentGeometry` composes the actual prelude, generation,
  accepted degree and executed whole-fiber guard with existing Frobenius
  geometry. It proves original-curve trace retention and uses the proved
  canonical/original twist-sign handoff. Source checks pass at 3072 MiB.
  No ordinary-reduction premise is inferred from squarefreeness.
- `SEAAtkinParentMeaning` is the source-checked public original-input
  accepted-return wrapper at 3072 MiB. It derives auxiliary primality,
  canonical ordered duplicate-free output, exact complete field candidate
  membership, and membership of the original trace and its negative. It
  has no supplied successful subcall transcript or inverse-domain premise.
- `SEAQuotientHostValues` and `SEAQuotientProgramAgreement` compose
  literal primitive and register-program value/None agreement across
  independently retained correct caches. Both pass at 2048 MiB, including
  rejected division and every sparse partial.
- `SEAAtkinPreludeAgreement` and `SEAAtkinGenerationAgreement` pass at
  2048 MiB. They include argument exceptions, special-j deferral, fresh
  scalar preparation, both coefficient routes/Newton orders, modular
  denominator rejection and integer generation without an early ell<p
  premise. `SEAAtkinTargetAgreement`, `SEAAtkinWholeAgreement` and
  `SEAAtkinParentAgreement` are the final host-composition wrappers;
  their passing/pending checks are recorded individually in the inventory.

The [WIP inventory](benchmarks/sea-atkin-parent-wip.json) pins the current
sources and records passing versus pending compilation explicitly. No
axiom-audit or complete-parent claim follows from this progress snapshot.

## Remaining work inside the same R2 round

1. Finish the two-constant/target, independent whole-fiber and final
   parent host-composition checks. The accepted-return, geometry,
   executed unit-domain, original all-outcome price, concrete interpreter,
   prelude and complete generation agreement already pass source checks.
2. Run exact-name standard-axiom inspection, repin dependencies, publish
   the final proof map/receipt and commit R2. R3 remains queued.

No protocol/recovery source is part of this work. Lean starts at 2048 MiB;
larger passing caps are recorded per source after retained exact-source
memory exits. Several full quotient/parent compositions require 3072 MiB;
their mathematical scope has not been weakened to fit the preferred cap.
