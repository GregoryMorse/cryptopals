# Accepted R10.4b.2: generated constructions, complete work and storage

R10.4b.2 passes in the [construction/work receipt](benchmarks/collision-construction-work-source-checkpoint.json).
Its fresh joined audit checks **267 results in 29 modules**, including
57 new results in eight modules. Earlier source checks are reused by
exact hash; this is not R11's fresh combined source build, the nine-paper
acceptance or an unconditional challenge-probability claim. Next: **R10.4b.3**.

| New source | Names | Generated-controller contract |
| --- | ---: | --- |
| [CollisionDiamondMerge](../lean/CollisionDiamondMerge.lean) | 4 | Ordered cached cross searches, duplicate-parent rejection, correct child edges/fresh parents, and work retained on failures. |
| [CollisionDiamondEdges](../lean/CollisionDiamondEdges.lean) | 7 | Actual indexed edge-table reads, complete child coverage, correct compression/width/parent membership, bounded unique keys. |
| [CollisionDiamondController](../lean/CollisionDiamondController.lean) | 3 | Generate levels/root, derive their certificate from the run, bound all reached work including unsuccessful construction. |
| [CollisionDiamondFailure](../lean/CollisionDiamondFailure.lean) | 4 | Dense parent flags equal membership and chronological insertion; shape failure is impossible on admitted power-of-two inputs. |
| [CollisionDiamondPaths](../lean/CollisionDiamondPaths.lean) | 7 | Generate a complete saved path from every leaf, with correct root, depth and byte width. Count sparse edges and dense slots. |
| [CollisionHerdingController](../lean/CollisionHerdingController.lean) | 8 | Cached leaf bridge/exhaustion, offline commitment, later-prefix reveal, complete online work, bridge-only online failure after construction. |
| [CollisionHerdingPublic](../lean/CollisionHerdingPublic.lean) | 16 | Manual leaf encoding/admission, distinct leaves/physical keys, saved paths, prefix-byte preservation/committed digest, complete work and a duplicate-parent counterexample. |
| [CollisionConstructionStorage](../lean/CollisionConstructionStorage.lean) | 8 | Actual materialization, pair/stage/diamond byte payload and logical dense-table/bitmap/cache slot accounting. |

## Joined acceptance contracts

1. The [counter/cache package](COLLISION_REPRESENTATION_WORK.md) connects
   finite search to backward counter encoding, fixed width, physical
   indices, cached observations and the already-computed common output.
2. The [Joux/cascade package](COLLISION_JOUX_CONTROLLER_WORK.md) generates
   every pair, proves actual materialization order, distinct byte strings
   and equal ordinary padded digests, and charges all scoring/final checks.
   The manual one-byte/two-byte cascade deterministically finishes by 17 levels.
3. The [stage/selection](COLLISION_EXPANDABLE_CONTROLLER_WORK.md) and
   [target/bridge](COLLISION_EXPANDABLE_BRIDGE_WORK.md) packages generate
   all stages, the binary selector, rolling target cache, actual bridge
   index and suffix. Length, padding, digest, byte distinctness and full
   work follow from that run. Completion retains explicit intersections.
4. The diamond now generates both edges and every parent, then derives
   all saved paths to its returned root. An aligned later prefix with a
   bridge yields the prepublished digest and preserves its prefix bytes.
   The commitment depends on the root/final length, not later prefix content.
5. The earlier [finite-search/cost package](COLLISION_SEARCH_WORK.md),
   complete storage map and [exact native handoff](COLLISION_NATIVE_HANDOFF.md)
   are joined by source/evidence hashes. Native files remain unchanged.
   Physical table/bitmap semantics are algorithmic proofs; native AST,
   compiler, runtime heap and garbage collection are not claimed verified.

## Complete finite prices and storage categories

| Construction | Complete conservative compression-work cap |
| --- | --- |
| Cascade, level `k` | `k*(S_f+1) + k*2^k*(k+1) + (2^k+5)*(k+1)` |
| Expandable second preimage, target blocks `L` | `4*k*S + 2^k + 3*L + S + 1` |
| Pairwise diamond/herding, depth `d`, prefix blocks `P` | `4*S*(2^d-1) + S + 2*P + d + 4` |

Diamond offline work counts unsuccessful searches too. Online work includes
prefix hashing, the bounded bridge and final padded digest; one offline
root-padding call is added separately. Saved edge reads do not rehash.
For the manual schedule, `S=65,536` and each complete cross-search cap is
at most 262,144. These are worst-case calls, not birthday expectations.

One complete cascade materialization contains `2^k` messages of `16*k`
bytes; stored pairs use `32*k` bytes. Expandable short/long payload has
`2*k+2^k-1` blocks. The generated sparse diamond has `2*(2^d-1)` edge
blocks of 16 bytes, while manual dense edge tables have `d*S` cells.
The temporary parent bitmap and one cross-search cache add two more
`S`-cell arrays: `(d+2)*S` logical named cells of different types. Cached
state records, references, byte copies and allocator lifetimes stay
separate; these equations are not a runtime byte-RAM bound.

## Remaining probability and paper gate

- Joux/cascade wrong-or-none is empty on its admitted mathematical domain.
- Expandable no-result comprises stage-search or bridge exhaustion;
  distinctness and final length/digest checks are derived on the target domain.
- Diamond construction can reject for cross-search exhaustion or duplicate
  parents. Admitted shape is proved valid. After construction, online
  no-result is exactly failure to reach a leaf with the bounded bridge.

`constant_map_duplicate_parent` checks a finite source-shaped example whose
cross images all intersect, yet it rejects a repeated parent after four
calls. It is not an observed AES failure. Cross-intersection alone cannot
close herding's full completion gate.

R10.4b.3 must map every event, quantitative law/domain, finite cap and
amplification/union allocation. Counter inputs have no inferred IID/AES
law. Keep the confirmed one-level solver admission issue and native
counter/reliability follow-up explicit. All P16-P18 scopes and the complete
P16-P24 manifest remain open.

## Checked evidence

All eight new sources have zero diagnostics. The 57-name and fresh joined
267-name queries allow only `propext`, `Classical.choice` and `Quot.sound`,
including axiom-free reports. New sources take **42.143 compiler seconds**,
the unchanged thin prerequisite **0.990 seconds**, the new-name query
**4.921 seconds**, and the joined query **6.602 seconds**. Thirty-four
project prerequisites and all earlier source/evidence/configuration pins match.

The thin prerequisite passes an OS-enforced 2048 MiB cap. New roots and
queries use 3072 MiB with the unchanged counter module's retained lower-cap
failure as a verified contained-import baseline. This is baseline reuse,
not exact-target 2048 attempts. The joined query peaks at 2364.770 MiB;
Lean's internal flag stays 2048 MiB. Raw failures/cap evidence are retained.
No native code ran or changed, all protected hashes match, and no owned
compiler remains live.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_diamond.py verify
```

One work unit closes: **10 acceptance rounds and 32 unchecked work units
remain**. No parent-round hour allowance is retired. The conservative
forecast stays 8.5-18.5 focused hours plus builds until P16-P18 acceptance
is reviewed. The full goal and A6e.2 stay active; baseline remains 8,691.
