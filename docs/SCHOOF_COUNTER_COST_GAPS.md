# Remaining curve-counter cost mathematics

This is the next pure-mathematics work after
[complete division-polynomial memo preparation](SCHOOF_WEIGHTED_DIVISION_WORK.md).
It decomposes A6d.2 and A6e without reopening established geometric
correctness, finite termination or source-result refinements.

A call-count theorem and a per-primitive arithmetic theorem do not yet
prove their composition. Each exit below must connect an actual generated
execution report to the existing value algorithm, derive its operand/state
bounds, and charge successful and discarded work. Numerical native traces
supplement those universal proofs.

## Ordered proof exits

| Order | Exit | Existing mathematical foundation | Missing theorem before closure |
| --- | --- | --- | --- |
| 1 | A6d.2a: remaining quadratic-pair primitives | [Pair product](../lean/SchoofPairProductWork.lean), [modular sums](../lean/SchoofModularSumWork.lean), [modular products](../lean/SchoofModularProductWork.lean), [Euclid work](../lean/SchoofPolynomialEuclidWork.lean) | Compose the exact pair add/negate/scale/norm and source zero/unit-test paths. Derive all returned coordinate and state bounds. Charge structural comparisons/cache search, the actual checked norm-inverse attempt on a fresh nonzero value (including failure and certificate checks), copied positive-unit insertions, cache hits and split requests. A semantic gcd-equivalence theorem alone does not bound the native inverse work. |
| 2 | A6d.2b: complete projective attempt | [Integer projective algorithms](../lean/SchoofIntegerProjective.lean), [literal query program](../lean/SchoofTraceQueries.lean), [query budget](../lean/SchoofQueryBudget.lean), [constructed Frobenius](../lean/SchoofConstructedFrobeniusWork.lean) | Give reached double/add/equality/scalar/trace branches arithmetic reports with erasure to the existing algorithms. Compose actual coordinate costs and query costs with preparation. Include duplicated source expressions, the final scalar-loop square/double where executed, and the omitted final trace-scan addition where not executed. |
| 3 | A6d.2c: complete factor/sign retry | [Split complexity](../lean/SchoofSplitComplexity.lean), [retry query budget](../lean/SchoofRetryQueryBudget.lean), [integer split request](../lean/SchoofIntegerSplitRequest.lean) | Charge squarefree/cubic-unit verification, polynomial factor/sign-root construction, exact quotient/inverse checks, child initialization and every aborted parent attempt. Derive child degree/height and reset/retained cache contracts. Compose the generated retry tree with the proved degree/sign weight bound; an assumed successful split cost is not an exit. |
| 4 | A6d.2d: complete classical counter | [CRT algorithm](../lean/SchoofTraceCRT.lean), [prime selection](../lean/SchoofPrimeSearch.lean), [count report](../lean/SchoofCountReport59.lean) | Bound source CRT intermediate sizes, computed modular inverses, sign centering, integer square-root bound, the two-torsion residue branch, curve-input/discriminant guards and outer-loop arithmetic. Sum full preparation/retry work over the actual supplied auxiliary-prime list. Keep prime-search cost as an explicit later component until A6e. |
| 5 | A6d.2e: complete SEA controller/fallback | [Source controller](../lean/SEAControllerSourceBudget.lean), [fallback](../lean/SEAControllerFallback.lean), [checked retry budget](../lean/SEACheckedRetryBudget59.lean), existing observation refinements | Charge exact integer/direct-field eta-series generation and Newton extraction, modular derivatives, Elkies kernel and Atkin factor-degree arithmetic, exceptional checks, derived coefficient-height/precision envelopes for both generation routes, observation refinement, balanced grouping, all CRT combinations, signed representatives, actual table/bucket work, candidate point operations and arithmetic point-validation/search work, rejected budget scans and subsequent deterministic Schoof completion. Existing correctness and finite operation-count proofs remain in force; they are not yet a complete coefficient bit-work composition. |
| 6 | A6e.1: actual search and degree parameters | [Exact trial-prime/search correctness](../lean/SchoofPrimeSearch.lean), [division-polynomial degree bounds](../lean/SchoofDivisionMemoBounds.lean) | Bound all tested integer candidates and trial divisions, final selected auxiliary prime, accumulated CRT-modulus size and selected polynomial degrees as functions of field bit size. Handle the skipped field characteristic and both stopping-bound policies. A finite fuel bound alone does not establish the usual polynomial-in-bit-size asymptotic. |
| 7 | A6e.2: stated end-to-end asymptotic | Exits 1 through 6 and the documented literature audit | Substitute the actual prime/degree bounds into the complete counter budget. State precisely the proved classical bound and the SEA guarantee supported by its deterministic fallback. Keep any faster SEA expectation or prime-type heuristic explicit; do not turn it into an unconditional worst-case theorem. |

The first three exits feed the classical counter; its proved complete
cost then supplies the controller's deterministic fallback. Parameter
bounds are substituted last so that no intermediate arithmetic theorem
silently assumes a favorable auxiliary-prime distribution.

## Specific facts already proved

* The projective attempt has a finite reached-query bound. A query that
  requests a split is counted; later unexecuted queries are not.
* The factor/sign retry tree has at most `4*d-1` attempts from a
  degree-`d` initial component under the proved source split invariants.
  This includes internal aborted attempts.
* Exact auxiliary-prime search has no probable-prime premise. Bertrand's
  theorem supplies existence and a finite search envelope.
* The selected prefix needs at most `bitlength(2*stoppingBound)` primes,
  because every reached prime at least doubles the accumulated modulus.
  This is not yet a sharp bound on the largest selected prime in field
  bit size.
* Division-polynomial memo work is now fully composed for each supplied
  root and retained selected-root session. No successful seed, inverse or
  prepared-factor initialization is assumed.
* Existing classical/SEA correctness theorems retain their exact geometric
  and accepted-input hypotheses. Cost composition neither removes those
  hypotheses nor introduces cryptographic recovery assumptions.

## Scope and handoff

These seven exits are deterministic algebra, number theory, arithmetic
complexity and finite algorithms. They can be completed in this workstream.
Cryptographic output-distribution assumptions, attack/protocol execution
and whole-challenge recovery probability accounting remain in the
separately delegated queue. No delegated source file is needed for these
exits.

New source/audit targets should retain the 2048 MiB default. A larger cap
needs a measured mathematical import/elaboration justification; elapsed
compilation time alone is not a justification.

For each exit, publish exact theorem names, source/algorithm correspondence,
native mathematical cross-checks, standard-axiom output and a commit.
A partial primitive bound must retain an open status for the complete
counter until its remaining composition exits are proved.
