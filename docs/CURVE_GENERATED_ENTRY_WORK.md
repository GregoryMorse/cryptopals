# Generated curve-counter entries: R8.4 component

Historical component: the [full R8.4 exit](CURVE_ORIGINAL_ENTRIES_WORK.md) now closes the remaining items recorded below. Continue R8.5.

Checkpoint: 2026-11-14. **35 theorem endpoints in six modules are source-checked
and committed in `6a028286`. R8.4 remains open.** The fresh exact-name query
passes with standard axioms only. See the
[source receipt](benchmarks/curve-generated-entry-source-checkpoint.json)
and [remaining execution plan](PURE_MATH_ROUNDS.md).

## Checked mathematics

| Module | Endpoints | Checked contract |
| --- | ---: | --- |
| `SchoofCounterGeneratedCandidates` | 8 | Actual classical selector at the original elementary/Hasse target: completion, primality, ordering, distinctness, sufficient characteristic-filtered product and exact agreement with the counter model. The final unused candidate is retained. |
| `SchoofGeneratedSearchPrice` | 4 | The actual raw next-prime search fee equals the sum over visited candidates, including failure outcomes, and has a generated budget. Selection administration already paid by the counter is not charged again. |
| `SchoofCounterGeneratedOddInputs` | 5 | Actual odd selector completion, prime/distinct inputs, characteristic exclusion and sufficient product at the original counter target. |
| `SchoofCounterGeneratedCore` | 6 | Both generated policies discharge the complete classical core's prime/distinct/product premises. Completion, actual curve cardinality and total core-plus-selection cost follow without a supplied prime list. |
| `SEAControllerGeneratedEntry` | 6 | Original SEA admission followed by generated selection, typed conversion and the complete controller. Rejected entry performs no selection; all outcomes have a cost bound; actual acceptance gives the curve cardinality. Root preparation is paid once. |
| `CurveCounterEntryDomains` | 6 | Explicit C# field-bit/default-or-configured-matching domains imply root, selector, fuel, allowance and accepted matching-value integer bounds. |

The generated lists and their prime/product/ready facts come from the actual
selector computations. Core budgets still contain generated component-size
parameters; R9 must substitute those by original inputs. A prime-field instance
is an explicit mathematical domain premise. Boolean admission is not used as
a proof of primality. SEA sampler width is explicit for all-outcome cost;
sampler/primality distribution and whole-parent failure laws remain delegated.

The domain lemmas characterize `Supported`: for C#, field bit length at most
33,550,335; absent a configured matching budget, bit length at most 46,340;
every configured matching value at most `Int32.MaxValue`. Negative matching
values are rejected by the actual entry. These selector/entry bounds are not
claims that every polynomial allocation or raw coefficient height is already
bounded; those are R9 obligations.

## Native arithmetic correspondence

Commits `cbc39ab1` and `cd78ae8a` expose the bounded manual route at the
original Python and C# classical entries while preserving reference routes:

- Python `count_points_schoof`, `count_points_schoof_elementary` and
  `count_points_schoof_odd`: keyword `manual=True`.
- C# `Schoof.Count`, `CountElementary` and `CountOdd`: `manual: true`.
- Python division-polynomial routines use explicit scalar cube
  multiplications by default; `reference_powers=True` retains reference powers.
- C# `DivisionPolynomials` uses explicit scalar cube multiplications by
  default; `referencePowers: true` retains `BigInteger.Pow` references.

The manual entries use the bounded next-prime route and handwritten root
arithmetic. Manual discriminants and both division-polynomial base cubes use
explicit multiplications. C# already had a handwritten shifted-Newton root.

Fresh isolated arithmetic evidence:

| Receipt | Scope |
| --- | --- |
| [Counter boundary work](benchmarks/schoof-counter-boundary-work-checks.json) | 124 cases per host, including 112 accepted and 12 rejected cases, characteristic skips and the final unused characteristic. |
| [Public manual/reference routes](benchmarks/schoof-manual-counter-routes.json) | 188 cases per host, 94 manual, plus 50 polynomial manual/reference comparisons per host. Manual C# runs forbid library powers; Python manual runs forbid legacy next-prime/root helpers. |

These checks extract actual polynomial, torsion and counter bodies and literal
public wrappers. C# field admission is isolated with an exact trial predicate;
the checks do not certify the full probabilistic primality implementation or
the native compiler/runtime. No protected delegated source or global challenge
runner was compiled/imported. Older receipts' whole-native-file pins remain
historical after these source changes; R8.5 must reconcile the milestone pins.

## Evidence and memory

All six sources were checked afresh. Four endpoints passed at 2048 MiB;
31 required 3072 MiB after retained exact-source 2048 MiB memory failures.
The fresh 35-name query passed at 3072 MiB after its retained 2048 MiB failure.
The receipt separates final checks, failed development checks and memory
retries. Its 2,619 unchanged source prerequisites are hash-matched to prior
receipts, rather than described as a fresh dependency rebuild.

R8 now has **212 checked component endpoints in 42 modules**. This is not
a fresh combined 212-name audit and does not close R8. R7 retains its full
358-name milestone query. The published combined baseline remains 8,691
until R11's fresh combined build. All six delegated hashes match.

## Exact remaining R8.4 exit

1. Compose the original classical signed guards and actual manual
   primality-admission/sampler-abort report with the generated core. Price
   the actual predicate rather than leaving a free `fieldPredicateWork`
   callback. Rejected/aborted admission must execute no selector or core.
2. Wire the original integer-domain predicate into the public entries;
   reconcile strict accepted kernel guards, valid small fields, and the
   exact fallback. Do not assume all selected auxiliary primes are below
   the field characteristic. Then run the full R8.4 exact-name audit.

Continue R8.5 immediately after those gates. Full size substitution,
asymptotics, the 43-paper audit, whole-parent reliability and fresh combined
publication remain assigned to their existing rounds/delegated workstream.
