# Actual manual trial-prime loop

Checkpoint: 2026-11-13. **R8.1 is source-closed in 25 endpoints across
four modules**, with zero-diagnostic source checks and a fresh exact-name
standard-axiom query, all at the configured **2048 MiB** cap. See
[the source receipt](benchmarks/schoof-trial-prime-source-checkpoint.json).
Next is **R8.2**, bounded next-prime traversal and characteristic skipping.
The complete R8 selector milestone remains open.

## Algorithm and exact correctness

This formalizes the actual loops in
[Python `trial_prime`](../Python/Set8/schoof_primes.py) and
[C# `SchoofPrimes.TrialPrime`](../CSharp/Set8/SchoofPrimes.cs), beyond the
earlier full-range manual reference predicate. Neither implementation
calls a primality library or uses randomness.

Raw signed input below two rejects before entering the natural-number
loop. The cursor starts at two and increments by one. Python's guard is
`divisor * divisor <= value`; C# uses `divisor <= value / divisor`.
For the reached positive cursor these guards are equivalent to
`divisor <= sqrt(value)`. The program executes its actual first failed
remainder or final failed guard; no successful execution transcript,
externally supplied loop fuel or favorable factor is assumed.

`natural_correct` proves acceptance iff the input is prime. `raw_correct`
proves the exact signed contract: acceptance iff the raw input is at least
two and its natural value is prime. `first_factor` proves a reported
factor is the least divisor at or after the starting cursor, lies at or
below the square root, and divides the input. Squares and even values
above two have explicit rejection corollaries.

The report tracks the terminal cursor, tested remainders and increments.
For a loop starting at `d >= 2`, cursor equals `d + increments`, increments
are at most remainder tests, and tests are at most `sqrt(value)+1-d`.
These bounds cover early composite rejection and prime acceptance.

## Complete cost and host domain

The elementary arithmetic charge reuses
`EuclideanWorkBound.divisionCharge(left,right) = (left.size+right.size+1)^2`.
The report separately pays each host's guard arithmetic/comparison,
every actual remainder, increment and return, including the last guard.
Raw below-two comparison/return work is paid as well.

The public complete budget is a function of original signed input only:
raw guard cost plus `(value.toNat.sqrt+2) * unitBudget(value.toNat.size)`
and outer administration. The square root appears in the mathematical
bound; the source loop makes no square-root library call. The proof
derives every reached operand width from original bit size, including
Python's unreduced guard product and C#'s quotient. No observed early
factor or successful output size is a price parameter.

Both source policies compute the same Boolean and agree with the already
proved manual full-range reference predicate. For a natural input at
most `Int32.MaxValue`, the C# loop's terminal cursor is at most **46,341**,
and it tests at most **46,339** remainders. Each active divisor is at most
46,340; its increment and quotient/remainder operands remain representable.
Negative raw C# inputs reject first. This establishes the arithmetic-domain
facts, not native compiler/runtime correctness.

Manual auxiliary primality itself therefore has no probabilistic false
acceptance or rejection on its stated mathematical domain. This does not
assign zero risk to the separate original field's probabilistic validator
or close a whole challenge's remaining probability composition.

## Exact source map

| Module | Endpoints | Contract |
| --- | ---: | --- |
| [SchoofTrialPrimeProgram](../lean/SchoofTrialPrimeProgram.lean) | 3 | Equivalent source guards, actual cursor termination, paid source program and signed below-two rejection. |
| [SchoofTrialPrimeMeaning](../lean/SchoofTrialPrimeMeaning.lean) | 6 | Loop divisor coverage, natural/signed prime iff, exact cursor/count relation and least first factor. |
| [SchoofTrialPrimeWork](../lean/SchoofTrialPrimeWork.lean) | 8 | Original-width primitive bounds, complete host guard/remainder/increment costs, loop and public all-outcome budgets. |
| [SchoofTrialPrimeHost](../lean/SchoofTrialPrimeHost.lean) | 8 | Host-policy/manual-reference agreement, square/even rejection and C# Int32 cursor/operand bounds. |

The three local prerequisites are pinned to the closed controller receipt;
Mathlib/toolchain configuration is pinned by the Lean package manifest and
Lean 4.35.0-rc3 configuration. All fresh source checks have zero diagnostics;
the fresh query compares all 25 names literally and permits only the
standard `propext`, `Classical.choice` and `Quot.sound` dependencies.

## Independent native evidence and remaining work

The isolated [native checker](../scripts/check_schoof_trial_prime_routes.py)
passes **10,250 cases per host**, using independent full/segmented sieves
to mark multiples instead of mirroring the candidate's trial-divisor loop.
Fixtures include every input 0–8,192, the final 2,048 Int32 values, negative
rejection and additional large squares. Only the two leaf prime sources
are loaded/compiled; no global challenge runner or delegated draft is used.
See [the native receipt](benchmarks/schoof-trial-prime-routes.json).
These fixtures corroborate the universal Lean results; they are not the proof.

No native arithmetic changed. Source and checker pins, all six delegated
hashes, toolchain configuration and fresh source/axiom evidence are retained.
R8.2 still composes every candidate search and characteristic skip;
R8.3–4 supplies the quantitative product/stopping/domain/selector join.
R9–R11 and delegated parent reliability remain open. The published combined
baseline stays **8,691** until the fresh R11 combined publication.
