# Actual bounded next-prime search and characteristic skip

Checkpoint: 2026-11-13. **R8.2 is source-closed in 36 endpoints across
seven modules**, with zero-diagnostic source checks and a fresh exact-name
standard-axiom query, all at **2048 MiB**. See
[the source receipt](benchmarks/schoof-next-prime-source-checkpoint.json).
Next is **R8.3a**, the quantitative original-field-size prime-product bound.
R8.1–2 have 61 checked component endpoints in eleven modules; this is not
a fresh combined 61-name build or the final R11 publication.

## Source-shaped search, first return and failure boundaries

The actual loops in [Python](../Python/Set8/schoof_primes.py) and
[C#](../CSharp/Set8/SchoofPrimes.cs) reject signed `previous < 1` first,
then visit candidates from `previous+1` through `2*previous`, returning
immediately after the first accepted manual trial-prime call. Python
also constructs the exclusive range endpoint. C# checks doubling before
cursor setup; overflow is an explicit earlier failure, with no trial call.

The source-shaped `scan` terminates by its actual remaining upper-bound
distance, not supplied loop fuel. `scan_return_iff` characterizes the
complete first-return result: a returned candidate lies in the interval,
is prime, and has no earlier prime candidate. An accepted return's cursor
is exactly that prime and its tested count is exactly
`prime+1-start`. All-outcome bounds cover terminal exhaustion too.

Bertrand's already checked finite existence result supplies a prime in
the original interval for every positive previous value, including one.
Thus no terminal search error occurs on the supported domain. This is
a finite existence/completion theorem, not the stronger quantitative
primorial bound still required by R8.3a.

## One-time characteristic skip and product invariant

The actual skip executes a second bounded search exactly when the first
prime equals the characteristic. Otherwise it immediately returns the
first prime. The second call is strictly above the first, so one skip
suffices even without assuming the field itself prime in this helper.

The returned value is the **least prime above the original previous value
other than the characteristic**, lies at most four times the original
previous value, and is distinct from the characteristic. If all prime
factors of the existing modulus are at most the previous value, the new
prime is coprime to that modulus and the multiplied modulus preserves
the updated factor-coverage invariant. R8.3b derives this invariant along
the actual selector; it is not an assumed ideal prime stream.

At most two searches occur. Their total tested-candidate count is at most
three times the original previous value on the completion domain. Invalid
or overflowed first entry invokes no second call; a second overflow is
also represented and priced. There is no favorable prime-gap premise.

## Complete arithmetic price and C# representability

Each actual loop guard, manual trial-prime call, failed candidate,
increment and return is paid. The all-outcome search budget depends only
on original signed previous value and host policy. Its candidate unit
price uses the R8.1 complete trial budget at `2*previous`, with proved
monotonicity; no successful candidate or observed transcript is a parameter.

The skip budget adds first-search price, original-input comparison price
and a second-search allowance at twice the original previous value.
The source report executes that second work only on the skip branch;
unused budget is a conservative allowance. Invalid, exhausted and overflow
outcomes retain their real paid prefix.

C# single-search completion requires `2*previous <= Int32.MaxValue`;
the branch-independent skip guarantee uses `4*previous <= Int32.MaxValue`.
Python needs no fixed-width bound. C#'s doubled endpoint is even, hence
at most 2,147,483,646, and even the final cursor/increment is representable.
Every trial input then lies in the R8.1 Int32 domain. Source-policy
agreement proves both hosts return the same least prime on this domain.
The checked-overflow classification is separate from search completeness;
it is not silently removed or assigned a probabilistic interpretation.

## Exact source map and evidence

| Module | Endpoints | Contract |
| --- | ---: | --- |
| [SchoofNextPrimeProgram](../lean/SchoofNextPrimeProgram.lean) | 2 | Actual bounded scan, invalid entry and checked-overflow-before-setup behavior. |
| [SchoofNextPrimeMeaning](../lean/SchoofNextPrimeMeaning.lean) | 8 | Least first success, finite existence, reached/last cursor and counts, Bertrand completion and unconditional accepted-input properties. |
| [SchoofNextPrimeWork](../lean/SchoofNextPrimeWork.lean) | 9 | Monotone manual-trial prices, actual guard/increment/search costs and all-outcome original-entry budget. |
| [SchoofNextAuxiliaryProgram](../lean/SchoofNextAuxiliaryProgram.lean) | 3 | Actual one-time skip, first-error propagation and exact reached second call. |
| [SchoofNextAuxiliaryMeaning](../lean/SchoofNextAuxiliaryMeaning.lean) | 4 | Least excluded-characteristic prime, size/increase, coprimality and product-factor invariant. |
| [SchoofNextAuxiliaryWork](../lean/SchoofNextAuxiliaryWork.lean) | 3 | Original-input comparison/full skip cost and total tested-candidate bound. |
| [SchoofNextPrimeHost](../lean/SchoofNextPrimeHost.lean) | 7 | Host agreement and complete C# endpoint/cursor/increment/trial/counter arithmetic domains. |

Seven unchanged local prerequisite sources are pinned through the closed
R8.1 receipt. Toolchain/package configuration is pinned to Lean
**4.35.0-rc3**. All 36 literal names pass a fresh standard-axiom query;
no placeholder/custom axiom is introduced. Development failures and a
zero-exit warning run are retained separately and were not accepted as
clean checks. No larger memory retry was needed.

The isolated [native checker](../scripts/check_schoof_next_prime_routes.py)
passes **2,118 next-prime cases per host**, using independently sieved
ordered prime lists. Three invalid and three C# checked-overflow cases
are explicit; the upper supported previous-value boundary is exercised.
Python's unbounded route continues correctly beyond that C# boundary.
Another **35 selector cases per host** exercise characteristic skipping
through the actual public leaf selector. These are corroborating fixtures,
not the still-open general selector/stopping proof. See
[the native receipt](benchmarks/schoof-next-prime-routes.json).

No native arithmetic changed. Only the two leaf prime sources are loaded
or compiled. Source/checker pins and all six delegated hashes match.
R8.3a–5, R9–R11 and delegated parent reliability remain open. The published
combined baseline stays **8,691** until the fresh R11 publication.
