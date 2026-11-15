# P16-P18: finite search and complete work repair

Status: a **51-name component in five modules is source-checked** in the
[receipt](benchmarks/collision-search-source-checkpoint.json). The complete
P16-P18 acceptance remains open at R10.4b.2. The later
[47-name counter/cache package](COLLISION_REPRESENTATION_WORK.md) completes
R10.4b.1. Reuse both checked packages and the Joux/expandable/herding
algebra; full construction controllers and failure composition remain.

## Checked component

| Source | Names | General result |
| --- | ---: | --- |
| [FiniteCollisionSearch](../lean/FiniteCollisionSearch.lean) | 10 | Cached first-collision scan, distinct equal-output soundness, exact failure/injectivity equivalence, one evaluation per candidate and finite-output pigeonhole completion. |
| [FiniteCrossSearch](../lean/FiniteCrossSearch.lean) | 12 | Cached two-image and target-set scans, soundness, exact disjointness/rejection, completion from an actual intersection and bounded calls. A kernel counterexample retains disjoint-image exhaustion. |
| [CollisionSearchSchedule](../lean/CollisionSearchSchedule.lean) | 8 | Exact geometric retry schedule, every discarded batch, cache-slot cap and a source-shaped abstract 65-call/64-reported counterexample. |
| [CollisionConstructionCosts](../lean/CollisionConstructionCosts.lean) | 13 | Full cascade scoring/verification, expandable dummy/target/bridge/verification work, diamond merge/edge counts, dense versus sparse storage and herding commitment/prefix/final-digest work. |
| [CollisionSearchProbability](../lean/CollisionSearchProbability.lean) | 8 | Adaptive finite-uniform failure count, complete sample-space cardinality, exact rational probability, a general 128-bit union trial budget and probability-one exhaustion when no branch succeeds. |

All five sources have zero diagnostics; the full 51-name standard-axiom
query passes with only `propext`, `Classical.choice` and `Quot.sound`.
Source checks total **22.240 compiler seconds**, and the query takes
**9.155 seconds**. Four sources pass an OS-enforced 2048 MiB cap. The
probability source and full query retain actual 2048 MiB failures before
3072 MiB retries; successful peaks are 2174.105 and 2343.227 MiB. Lean's
separate internal flag stays 2048 MiB. This component has no project-source
prerequisites beyond its own five-module graph. External library artifacts
are reused. All six protected hashes match; no native source changed or ran.

For initial batch B and final batch F, the full two-table retry cap satisfies
`cap + 2B = 4F`. It bounds actual calls, allowing an early hit in the last
right scan. `2F` is not a complete-work count. The counterexample uses
abstract Boolean maps and does not claim an observed AES fixture failure.

Writing k for levels, S for state-space size, L for target blocks and P for
prefix blocks, the proved conservative caps include:

- Cascade: `k(S_f+1) + k·2^k(k+1) + (2^k+5)(k+1)`, including all scoring
  levels and the final F/G digest checks.
- Expandable construction: `4kS + 2^k + 3L + S + 1`, with positive L,
  terminal batch at most S and one padding block for aligned messages.
- Pairwise herding: `4S(2^depth−1) + S + 2P + depth + 4`, including root
  padding, prefix hashing, the bounded bridge and final padded digest.
- Dense manual diamond: `depth·S` array slots. The sparse mathematical
  edge count is `2(2^depth−1)`. These are slot/block counts, not measured RAM.

Under fresh uniform choices from N possibilities and at least one successful
choice **at every adaptive history**, `N·(128+bitLength(eventCount))` trials
per event suffice for the exact rational union bound `≤ 2^-128`. This law
is not assigned to deterministic counter-generated truncated-AES outputs.
`no_success_exhausts` proves why such a premise cannot simply be omitted.

## Exact missing statements

1. A cached-observation first-hit search must return distinct equal-output
   inputs, reject exactly when the finite candidate set contains no such
   collision, and evaluate the compression map at most once per candidate.
   A duplicate-free list longer than the finite output space must succeed.
2. A two-image or target-set scan must characterize success and exhaustion
   exactly. Arbitrary images can be disjoint; no pigeonhole argument between
   separate functions supplies an intersection. Any probabilistic success
   claim needs its explicit input/output law and conditional trial bound.
3. Every doubled batch, dummy-prefix hash, target preprocessing pass,
   materialized message, verification hash and diamond merge needs a finite
   primitive-work/storage bound. Include discarded attempts. Compare the
   implemented pairwise diamond with the paper's more efficient variants
   rather than attributing the paper's best cost to different code.
4. Compose those results with distinctness, equal-length padding, suffix
   indexing, commit-before-prefix and exact path reconstruction. Enumerate
   all wrong/no-result events, including absent intersections, bridge
   exhaustion and duplicate-parent rejection. A successful fixture is not a
   uniform-key population law.

## Inspected source evidence

`Python/Set7/toy_hash.py` and `CSharp/Set7/ToyHash.cs` implement bounded
same-state search and doubling two-image scans. The cross-state returned
work is twice the last batch, excluding previously unsuccessful batches.
The challenge-53 and challenge-54 callers also perform target preprocessing
and final hash verification outside their accumulated returned work. These
fields cannot be interpreted as the total primitive calls without a repair.

The finite-search mathematics will keep the actual input functions and
candidate sequences explicit. The manual/reference routes remain in place.
Native counter/interface changes are a handoff; no native challenge is run
or edited by this pure-mathematics repair.

## Exact remaining composition and bounded execution order

The original 51-name component models cached observations and candidate
inputs explicitly. The later 47-name package proves concrete counter-byte
injection/width and dense/dictionary cache correspondence, completing
R10.4b.1. Next couple the actual construction controllers and work reports
at R10.4b.2, then compose all failure events at R10.4b.3. Duplicate-parent rejection, absent bridges,
finite image intersections and the actual source-law/domain must remain
visible. No round or allowance is retired by this component checkpoint.

| Task | Required result |
| --- | --- |
| R10.4b.1 | General cached collision/bridge search programs, soundness, rejection and same-state pigeonhole completion; fresh exact-name source/axiom receipt. |
| R10.4b.2 | Exact geometric retry schedule and conservative complete construction/work/storage bounds, including postverification and reported-counter distinctions. |
| R10.4b.3 | Construction/probability composition and accepted P16-P18 scope with every event and law visible. |

The repair increased the stable cards from 32 to 34 work units. One is
now checked: **ten acceptance rounds and 33 unchecked work units remain**.
The repair added **2-4 provisional focused hours** to the earlier allowance;
the conservative envelope remains **8.5-18.5 focused hours plus builds**.
New primary
distribution theorems are not silently added. Prefer an OS-enforced 2048
MiB per compiler; preserve actual failures before justified larger retries.
No exhaustive RC4 run or protected-source operation is authorized here.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_search.py verify
```
