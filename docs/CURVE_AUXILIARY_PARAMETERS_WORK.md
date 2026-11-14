# Complete auxiliary-prime and original-entry milestone

Checkpoint: 2026-11-14. **R8 is source-closed: 236 distinct endpoints in
46 modules**, with a fresh full exact-name standard-axiom query. The audit
and refreshed native evidence are committed in `8a71be4d`. See the
[milestone receipt](benchmarks/curve-auxiliary-parameters-source-checkpoint.json)
and [remaining execution plan](PURE_MATH_ROUNDS.md). R9.1 is also closed in the [complete substitution map](CURVE_AUXILIARY_SUBSTITUTION_WORK.md). R9.2a is also [source-closed](CURVE_GENERATOR_INPUT_BOUNDS_WORK.md). Continue R9.2b.

## Complete proof chain

| Component | Endpoints | Modules | Public contract |
| --- | ---: | ---: | --- |
| [Actual trial predicate](SCHOOF_TRIAL_PRIME_WORK.md) | 25 | 4 | Signed rejection, literal divisor loop, exact primality equivalence and all-outcome work. |
| [Bounded next prime and skip](SCHOOF_NEXT_PRIME_WORK.md) | 36 | 7 | First returned prime in the bounded interval, characteristic skip, coprimality, no exhaustion on the supported domain and complete fees. |
| [Quantitative prime product](SCHOOF_PRIME_PRODUCT_WORK.md) | 19 | 3 | An unconditional cutoff linear in field bits, including omission of two and the characteristic. |
| [Complete actual selectors](SCHOOF_SELECTORS_WORK.md) | 97 | 22 | Both stopping policies, typed readiness, actual tested/emitted bounds, overshoot and paid selection/search administration. |
| [Original entries and boundaries](CURVE_ORIGINAL_ENTRIES_WORK.md) | 59 | 10 | Generated classical cores, raw-input SEA, actual admission costs, original selector/matching domains and exact boundary fallback. |
| **Total, deduplicated** | **236** | **46** | Original entry → actual selection → complete core; raw-height and global finite-budget substitutions remain R9. |

No caller supplies a favorable prime stream, successful trace, cheap residue
body or unpriced field-predicate body. Actual primality is an explicit
mathematical domain; a probable-prime Boolean is never treated as its proof.
The raw sampler word-width premise describes input shape. Entry acceptance
is explicit for cardinality completion; distribution, exhaustion probability
and whole-parent reliability remain separate delegated obligations.

The cost model counts arithmetic and source administration. Native runtimes
and optional external progress I/O are outside it. Efficient native reference
routes are preserved alongside the explicit manual routes. This is algorithmic
mathematical refinement, rather than verification of Python/.NET internals.

## Exact parameter and boundary table

Write `n=p.size`, `L=65536+16*n`, and let `B` be `p` for elementary stopping
or `2*sqrt(p)+2` for Hasse stopping. Write `N=(2*B).size`.

| Quantity or boundary | Checked result |
| --- | --- |
| Finite prime product | For `p>=3`, the product of primes up to `L`, excluding two and `p`, is strictly greater than `8*p`. No prime-density hypothesis or sampled table is used. |
| Both source targets | `B<=4*p`; the product exceeds `2*B`. The actual classical and odd selectors terminate on their supported original-input domains. |
| Raw next-prime return | Least prime above positive `previous`, at most `2*previous`; the actually tested interval ends at that returned prime. Invalid signed entry and checked C# doubling overflow have separate earlier failures. |
| Characteristic skip | At most two bounded calls; least returned prime above `previous` other than the characteristic, at most `4*previous`. All tested candidates are charged. |
| Odd preselector | Exactly `finalPrevious-2` tested integers and at most `L-2`; contiguous search intervals include the skipped characteristic. |
| Classical leading-two selector | At most `N+1` visits and at most emitted-count plus one. Total tests are at most `L*(N+1)`. The final unused advance is performed and paid. |
| Emitted/tested values | Emitted primes are at most `L`; actually tested classical candidates and the final unused prime are at most `2*L`. |
| Reconstructed modulus | Strictly greater than `2*B`, at most `1+2*B*L`, for both policies. |
| C# selector/root counters | `n<=33550335` gives `4*L<=2147483647`. The next bit length exceeds that signed limit. |
| C# default matching budget | `n<=46340` gives `n*n<=2147483647`. Configured negative budgets reject; accepted configured values lie in the declared signed domain. |
| Strict kernel acceptance | Exactly `7<p` and `ell<p`; positive denominator indices up to `max(7,ell)` are nonzero. This is a local accepted-guard fact, not a restriction on every selected auxiliary. |
| Valid small fields | Fields five and seven remain supported by the actual paid exact fallback. Field five selects `[3,7]` in both modes, so a universal `ell<p` premise would be false. |
| Original admission | Classical checks size → actual manual predicate → signed discriminant; SEA checks curve → predicate → matching. False/aborted admission reaches no selector/core. Each executed phase is paid once. |

Full polynomial allocation/index domains, raw coefficient/partial-sum heights,
cache/retained-state bounds and both prices expressed entirely in original
size parameters remain R9. R8 does not close A6e.1 or assert an asymptotic bound.

## Native evidence reconciliation

Historical receipts remain unchanged. Their affected whole-file pins are
listed explicitly in this milestone's `historicalNativeReconciliation`:

| Historical evidence | Affected source pins | Current replacement |
| --- | --- | --- |
| `sea-refinement-routes.json` | C# Schoof; Python Schoof and division polynomials | [432 C# / 864 Python controller cases](benchmarks/sea-refinement-r8-exit.json), both coefficient/verification/ordering/table routes, both Python group routes, exact progress/counter parity and up to two refinements. |
| `sea-validated-residue-routes.json` | C# Schoof and SEA controller | [186 residue comparisons, 36 controller cases per host, five standalone rejections](benchmarks/sea-validated-residue-r8-exit.json), including independent certification and tamper rejection. |

The refreshed checkers accept `--receipt` and `--work-dir` so CI can preserve
historical evidence too. They pin the Python and C# source closures, the
checker and its dependencies, and verify stability during the check.
The refinement fixtures additionally check 78,124 pending-order cases and
20,170 cache reads against independent expected results.

Unchanged current-source evidence is reused: 10,250 trial-prime cases per
host, 2,118 next-prime and 35 skip cases per host, 124 counter boundary cases,
188 manual/reference public-route cases with 50 polynomial comparisons per
host, and 630 original admission-prefix cases per host. The latter inject
predicate outcomes; they are not a primality-distribution certificate.
No protected source or global challenge runner was compiled/imported.

## Verification and remaining gates

All 46 checked component sources and 2,587 prerequisites are hash-matched;
the full milestone query is fresh. Component source records cover 179
endpoints at a 2048 MiB compiler limit and 57 at 3072 MiB. The fresh
236-name query passed at 3072 MiB in 14.256 seconds after a retained
262.706-second exact-source 2048 MiB memory failure. The component source
checks total 1,959.094 compiler seconds across their original checkpoints;
that is not measured active development time or a fresh source rebuild.

All six delegated hashes match. R7 retains its full 358-endpoint controller
milestone; R8 adds this complete 236-endpoint auxiliary/entry milestone.
The published combined baseline remains 8,691 until R11's fresh combined
source/name/axiom/hash publication. Whole SEA/1–66 acceptance remains open.

Next: R9.1 auxiliary substitutions and price monotonicity, followed by the
raw-height/degree/state substitutions, both complete finite budgets, supported
asymptotics, all 43 paper scopes/probability/errata, and final publication.
