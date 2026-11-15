# Actual dynamic pairing and certified diamond construction

The [34-name checkpoint](benchmarks/collision-dynamic-core-source-checkpoint.json)
checks **F-D1 and F-D2** inside R10.4b.3/F. It supplies the actual manual
multi-start cache/pairing algorithm and recursively generated diamond,
not an assumed matching or a supplied valid-collision family. F-D3's
fallback/whole-event connection and final paper acceptance remain open.

## Dynamic pairing and actual counter queries

`CollisionDynamicDiamond` maintains active sources, distinct accepted
parents, saved edges, a newest-first cache and a compression-call count.
The cache contains previously computed source/block/output triples.
Each active query computes one compression result. It rejects an already
used parent; a same-line or stale cached hit is replaced. A collision
between two different active sources removes those sources and saves both
actual blocks and their common parent. Inactive sources are not hashed.

The checked invariant proves:

- All cached and accepted edges have their actual compression semantics
  and 16-byte width; accepted parents are distinct.
- Active sources together with saved-edge sources are a permutation of
  the original inputs. Each accepted pair accounts for two sources.
- Sources cannot reactivate; a distinct original list gives distinct
  active sources and saved-edge keys.
- Cache entries are at most the consumed compression calls. The work
  pool's logical record count is at most `2*original_count + calls`.

The schedule is round robin over all original source positions. Each
candidate is an actual manual domain-192 block whose index uses the
checked task/round/source packing. It proves source membership, block
width, exact schedule length, counter-field capacity on the admitted
domain, and at most `rounds * original_count` consumed compressions.
Skipping matched sources can reduce the consumed count.

## Canonical paths and recursive construction

`CollisionDynamicBuild` restores the saved edges to original source
order with the actual cache lookup. It proves lookup completeness when
the active set is empty, rather than supplying a no-hidden-failure
hypothesis. The completed level satisfies the existing `Invariant`,
including the exact half-size parent count and every edge's semantics.

The recursive builder guards distinct inputs, source capacity and the
counter field. Every returned diamond has the requested number of levels
and the existing `Certified` property. Thus the earlier general saved-path
theorem applies to every original leaf and reaches the actual generated
root. Unmatched sources, bad shape/admission or exhausted finite schedules
return no fast result; they are not reported as successes.

Two complete compression-query bounds are checked, including failed
levels. With per-line budget `q(n)` clamped to `stride`:

```text
price(0, n) = 0
price(d+1, n) = min(stride, q(n))*n + price(d, n/2)
```

The actual builder's cost is at most that price, and also at most
`depth * stride * population`. These are finite schedule bounds. No
nominal expected matching-completion probability is inferred from them.
Cache comparisons, materialized schedules and physical heap allocation
are separate from compression-query counts.

## Verification and next obligation

The two zero-diagnostic source checks total **21.748 compiler seconds**.
The fresh exact-name standard-axiom query checks all **34 names** in
**9.149 seconds**. All use a 3072 MiB OS cap and 2048 MiB Lean internal cap;
peak job memory is **2352.758 MiB**. The receipt pins the unchanged
contained-import lower-cap failure and labels its reuse explicitly.
No exact-target 2048 MiB OS attempt is claimed.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_dynamic_core.py verify
```

Next is **F-D3**: attach the bounded fast builder to the unchanged pairwise
retry fallback and actual online reveal; prove source correctness and
wrong-or-none event containment in the checked baseline event. Then finish
the computed per-line budget, complete costs and primary-result manifest
in F-D4. No native code changed or ran. R10.4b.3, A6e.2 and the whole goal
remain open; no new combined publication count is claimed.
