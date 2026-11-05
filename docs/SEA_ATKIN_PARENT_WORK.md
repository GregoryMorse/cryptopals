# Atkin parent: complete R2 source checkpoint

**R2 / A6d.2e.4f is source-closed in 155 endpoints across 38 modules.**
Every source has zero diagnostics. Six grouped exact-name axiom queries
check every declared endpoint; only the standard `Classical.choice`,
`Quot.sound` and `propext` principles occur. See the self-contained
[receipt](benchmarks/sea-atkin-parent-source-checkpoint.json).

The complete 891-module local dependency closure is pinned. This includes
134 unchanged historical geometry/helper sources matched to the earlier
clean Schoof/SEA build certificate; those checks are reused, not described
as new source builds. Of the 38 new source checks, 25 use 2048 MiB and 13
use 3072 MiB, with exact-source failed-cap evidence retained. The
definition-only `SEAAtkinWholeProgram` is compiled and pinned without a
dummy theorem. Temporary aggregate queries are removed only after their
hashes and exact results are verified; per-module audit sources remain.

This finishes the Atkin source gate A6d.2e.4. The closed R0/R1 receipts
remain prerequisites. Combined publication is separate; its published
baseline is still 8,691. No whole-SEA or whole-challenge closure follows.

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
  `SEAAtkinParentAgreement` finish literal complete host agreement, including
  both Newton routes and every exception/deferral. All 38 R2 modules now
  pass with zero diagnostics: 155 declared theorem endpoints. The final
  two host wrappers use 3072 MiB; the target wrapper uses 2048 MiB.

## Boundary and next work

The final receipt supersedes the historical WIP inventory. The original-
input parent price covers every reached exception, deferral, rejected
modular denominator, failed degree/whole-fiber attempt and empty return.
It does not assume an accepted order, supplied inverse certificate or
successful transcript. Returned restrictions contain the original trace
and its negative and have exact complete canonical field membership.

The optional fast path need not be available. Its rejected work is a
priced transition to the existing deterministic fallback. Complete
controller/fallback arithmetic is R3-R7; original-field auxiliary/height/
degree substitutions are R8-R9; supported asymptotics are R10; fresh
combined registration/publication is R11. Follow
[the detailed plan](PURE_MATH_ROUNDS.md). Three coarse mathematical source
gates plus publication remain. No delegated protocol/recovery source was
edited, compiled or run.
