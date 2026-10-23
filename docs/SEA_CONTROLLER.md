# Complete fast Schoof–Elkies–Atkin controller

This closes Challenge 59, round 19, under the repository's agreed
mathematical and algorithmic proof scope. The principal endpoint is
[`SEAFastNativeCount59.count_correct`](../lean/SEAFastNativeCount59.lean).
It identifies the computed result with the cardinality of the actual
elliptic-curve point group. Its inputs are a prime field of characteristic
greater than three, smooth short-curve coefficients, generation parameters,
a backend and a nonnegative matching budget. There is no proposed trace,
order, accepted-root certificate, successful matching receipt, ordinary-curve
assumption or supplied point list.

The Python and C# implementations remain independent host programs. This
is an algorithmic correspondence proof, not an interpretation of their ASTs,
compiler correctness, or a machine resource guarantee. Progress callbacks,
OS failures, arbitrary external composite inputs and wall-clock limits are
outside that scope. The published field and curve certificates are separate
from the optional probabilistic validation of arbitrary input integers.

## Computed branches

| Source operation | Formal connection |
|---|---|
| Bounded deterministic matching-point selection | `SEAFastNativeCount59.liftX`, `scanPoints`, `matchingPoints`: actual manual Tonelli roots construct genuine points; a nonsquare skips an x-coordinate and nonresidue-search exhaustion stops the scan while preserving earlier points. At most `bitlength(p)` points are collected. |
| Automatic odd-prime prefix | `SchoofAuxiliaryPrefix.prefix_correct`: actual trial-prime selection, field exclusion, recursive coprimality, product wider than twice the Hasse stopping bound, and finite prefix length. |
| Generated-root Elkies | `SEARegularRootLoop59` and `SEAFastObservation59.fast_some_contains`: the selected linear/quadratic roots, checked regular signed target and actual eigenvalue retry return the true residue. Unsupported roots and denominator failures hand off to fallback. |
| Guarded cached Atkin | `SEAUnitGuardedAtkin59` and `SEAFastObservation59.fast_some_contains`: generated integer/field rows, the whole-fiber unit check and actual cached degree scan retain the original curve trace, including signs. |
| Exact per-prime fallback | `SEAFastObservation59.observation_completes`: invokes the manual source Schoof residue theorem. It computes rather than assumes the residue. Memoized division-polynomial generation is connected separately by `SchoofMemoizedResidue59`. |
| Ordinary witness flag | `SEAControllerObservations59.nextOrdinary` follows the singleton/nonzero update. Observation soundness holds for either flag value; enabling Atkin does not require an unproved ordinariness premise. |
| Singleton CRT fold | `SEAControllerSingletonState59.single_state_correct`: actual chosen singleton values, manual inverses and source CRT updates produce the canonical true residue modulo the product. |
| Balanced two-list matching | `SEAControllerCompleteMatching59.matching_some_contains_actual`: derives group validity, positive moduli, coprimality, both composite inverses, signed CRT representatives and the true point collision internally. |
| Additional point filtering and uniqueness | `SEAControllerResolve59.resolve_some_actual`: full-point buckets retain all colliding representatives; budget-aborted partial scans return no set. Every additional point filter preserves the true trace. A returned singleton must therefore be actual. |
| Exact refinement and first return | `SEAControllerRefinement59` proves the descending-ambiguity schedule, in-place updates, prime/product preservation and finite length. The complete singleton state is an actual scheduled state. `SEAFastCount59.recover_trace_correct` proves the first-return scan completes with the true trace. |
| Finish guards and cardinality | `SEAFastCount59.recover_order_correct`: derives the Hasse check, canonical stored residue membership and `p + 1 - trace = #E(F_p)`. |

Pure observation collection and refinement are represented as ordered
candidate states and a first-return scan. The source interleaves their
evaluation and stops at the same first successful state. The empty initial
state is proved to decline at the source's positive Hasse bound. Refinement
does not add a new answer-producing fallback after the schedule: its last
singleton state itself must resolve. Source metadata and exact instruction
counts are regression-checked rather than part of the erasure theorem.

## CRT arithmetic and totality

Let the singleton CRT state be `(t0, m)`, and let `m1, m2` be the products
of the two balanced multivalued groups. Prime-prefix selection and list
permutation prove the coprimality conditions needed for

```
(m*m2)^(-1) mod m1       (m*m1)^(-1) mod m2.
```

`SEAControllerCompositeInverse59` proves the actual extended-Euclid
implementation for these composite products. Primality of a product is
neither needed nor assumed; modulus one is included.

The true trace has the source's signed representatives and satisfies

```
t = t0 + m * (m2*r1 + m1*r2),      -B <= t <= B.
```

The true group order kills **every** curve point by the finite-group
cardinality theorem. Thus low-order points, infinity and colliding buckets
can leave ambiguity, but cannot remove the true candidate. If no bounded
matching attempt resolves it, exact Schoof refinement replaces every
remaining multivalued observation by its true singleton. Its prime product
is unchanged and exceeds `2B`; manual CRT and centering force the unique
true trace. This also proves completion when the matching budget is zero
or the bounded point list is empty.

For `n <= bitlength(2B)` selected primes there are at most `n` ambiguous
refinements and `2n+1` candidate states including the harmless empty state.
Each prime source/retry and each bounded matching routine has its separate
finite proof. This establishes mathematical termination, not a promise that
an arbitrarily large count finishes within a fixed machine time or RAM cap.

## Failure probability and validation

`SEAFastReliability59.failure_event_empty` includes both a wrong result and
no result. The event is empty over valid prime/smooth-curve inputs.
`engineering_failure_bound` therefore proves a probability at most
`2^-128` for **any** distribution of valid point lists, generation choices,
backends and matching budgets. `SEAFastNativeCount59` instantiates it with
the actual bounded manual point scan. No IID-point or matching-success law
is assumed. This is stronger than a conditional assertion about successful
runs and does not spend a failure budget on an optimization's exhaustion.

Evidence is recorded separately from those general theorems:

- [Clean Linux source build](benchmarks/curve-order59-clean-build.json):
  1,614 local modules, 6,241 successful Lake jobs and a subsequent no-build
  freshness check. All 1,624 pinned inputs match the current checkout.
- [Combined exact axiom audit](benchmarks/schoof-source-audit.json):
  1,632 endpoints from 233 audit files plus the split-termination namespace.
  Only `Classical.choice`, `Quot.sound` and `propext` occur. This Linux run
  uses the documented 6 GiB remote allocation ceiling; the individual
  Windows receipts below retain their original, smaller limits.
- [Controller arithmetic audit](benchmarks/sea-controller-core-audit.json):
  27 endpoints, five source/audit pairs, all at 2 GiB.
- [Complete fast-controller audit](benchmarks/sea-fast-controller-audit.json):
  computed observation, refinement, cardinality, reliability and native
  point-selection endpoints. The composed imports use a documented 3 GiB
  allocation cap; this is inherited from their geometry dependencies, not
  a claim of a measured 2 GiB failure in each wrapper.
- [Published fast host receipt](benchmarks/sea-published-host-routes.json):
  all 16 complete executions, four independently certified 128-bit curves,
  Python/C#, field/integer generation. Both Elkies and Atkin contribute;
  orders and control metadata agree.
- [Small and 31-bit counts](benchmarks/sea-host-routes.json), plus
  regular signed targets, coordinate scaling, quotient-domain guards and
  manual roots in their source-pinned receipts. The 122 focused Python
  SEA tests also pass.

The full repository-wide generated axiom gate remains a separate open
task. These focused receipts do not certify unrelated challenge modules.

## Reproducing the closure checks

The focused proof gate checks Lake freshness before auditing the exact
theorem list. Its refresh mode builds stale dependencies with one compiler
at a time; it does not bypass the freshness check or permit extra axioms:

```console
python scripts/check_schoof_source_proofs.py --refresh
```

The source tests and independent complete fast counts are separate checks:

```console
python -m pytest tests/test_sea_small_prime.py tests/test_sea_count.py tests/test_sea_elkies.py tests/test_sea_atkin.py -q
python scripts/check_sea_count_routes.py
python scripts/check_sea_count_routes.py --published
```

The published fast command checks four independently certified 128-bit
curves in both generation modes and both languages. The sixteen slower
complete Schoof executions remain in their source- and assembly-pinned
receipt; rerunning the fast checks preserves that assembly.

An optional source-only bundle for a separate Linux build host is prepared
without copying credentials or existing build artifacts:

```console
python scripts/check_curve_order59_remote.py prepare
```

Its manifest lists the complete local dependency closure and every file's
SHA-256 hash. The launcher refuses an existing result directory and checks
the unchanged snapshot before and after the build. It uses the pinned
Mathlib cache, compiles the local proofs from source, checks Lake freshness,
then audits the exact same 1,632 endpoints. It supports the build host's
Python 3.9 without changing the proof sources. Thirty-two compiler slots
limit concurrency. Its Linux worker uses a 6 GiB allocation ceiling per
compiler, including the final combined audit, and records that override.
This is a ceiling, not a reservation; the host must have enough memory.
Transfer and launch are
separate explicit steps; preparing the bundle performs no upload.

The bundle retains the original `lakefile.toml` and separately generates
`lakefile.order59.toml`. The full repository currently registers 9,629
libraries, which makes Lake repeat source directories until Linux's
per-environment-variable limit is exceeded. The focused configuration
retains the complete dependency closure, library dependencies, options and
allocation caps; it changes only the default targets and unrelated library
registrations. Both configurations and all proof sources are hash-pinned.
This avoids changing proof inputs to work around an operating-system limit.
The repository-wide Linux launch issue remains part of the release gate.

The Linux allocation exception is measured rather than assumed:
`SchoofDivisionSteps` and `SchoofOddVertical` failed at 2 GiB during native
import/interpreter setup. The former passed at 3 GiB with 2,561,552 KiB
peak RSS. The latter failed at 3 GiB and passed at 4 GiB with 3,488,396 KiB
peak RSS. The remote worker gives the complete graph 6 GiB of allocation
headroom; the original local Lake limits remain unchanged. These limits
affect resource policy, not theorem premises or accepted axioms.

The [Linux environment receipt](benchmarks/curve-order59-build-environment.json)
records these probes, the cache client's source/binary hashes and the
process file limit. On the 128-core host, cached Mathlib unpacking exceeded
the default 1,024-descriptor soft limit. Set `ulimit -n 65536` before
launching there; this changes the build process's limit, not system policy.
The cache-private curl is linked to the system OpenSSL and retains normal
TLS certificate verification. Use a new result directory for a new launch.
