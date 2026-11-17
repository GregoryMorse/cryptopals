# Challenge mathematics 52–54

This checkpoint composes the accepted P16–P18 scopes into challenge results.
It is mathematical only; it does not accept Python/C# runtime correspondence.
Challenges 47–48 remain deferred, and their proofs are not inferred from later
accepted rows. The prior [49–51 component](CHALLENGE_SET7_MAC_COMPRESSION_MATHEMATICS.md)
is reused unchanged.

## 52: complete multicollisions and both cascade scorers

The input compression maps are arbitrary maps on the displayed finite state
types. `CollisionJouxController.build_total` derives every collision pair from
the actual finite counter/cache search. Its pigeonhole completion cap includes
all earlier failed candidates. The generated paths have cardinality 2^k,
distinct blocks and bytes, identical lengths, and equal states after ordinary
strengthening. No supplied successful pair is used as the algorithm input.

`CollisionChallengeEntry.complete52` joins the complete independent-scoring
cascade with the materialized multicollision. The concrete state widths are
8 and 16 bits; the first successful level is derived and is at most 17.
`CollisionCascadeTree` separately proves the shared-prefix scorer, preserves
generated order and cached values, and derives its complete result. Both
routes prove the whole wrong-or-no-result event empty for every compression
map on their admitted finite types. The complete prices include all levels
and final verification; the shared-prefix score price is below 6*2^k, while
the independent scorer has its own larger all-level price. These deterministic
caps are not birthday expectations.

## 53: supplied target, complete second preimage and work

The previous complete public endpoint used a generated domain-tagged target.
`CollisionArbitraryTarget` removes that restriction: `original` is a supplied
sequence of 16-byte blocks of length 2^k, with 2 <= k <= 12 and 65,536 states.
The target content is unrestricted. The level-one limitation of the selected
bridge-index domain remains explicit in the accepted paper-scope proofs.

The manual candidate allocator excludes *every actual target block*. The
field-cap proof derives sufficient counter space from the target size and
the full bridge budget. Consequently any bridge-containing assembled message
differs from the supplied target, even when the target has repeated blocks or
uses the same domain byte. This is a structural distinctness proof.

The actual stage builder uses 23 attempts per reached stage. The manual
descending-weight selector chooses the computed index-minus-one prefix,
then appends the bridge and target suffix starting at the processed-block
index. `returns_on_hit` derives equal byte length, distinctness and equal
ordinary padded digest from the built stages and actual search result.
`returned_correct` checks all final guards. The whole failure event counts
both wrong results and absent results, including rejected or exhausted stages,
bridge misses, and final guards.

`CollisionArbitraryTargetWork.full_query_bound` prices the complete route:

```
k * (23 * (4*S)) + 5 * 2^k + 138*S,  S = 65536
```

This conservative cap charges dummy hashing, every attempted geometric batch,
both target passes (occupied-state preparation and the bridge cache), all
bridge probes, and both final digest computations. Reusing a target cache
can reduce the work; such reuse is not needed for this bound. Manual exclusion
preparation and logical storage have separate proved units in
`CollisionFreshAllocation` and `CollisionConstructionStorage`. Compression-call
caps are not machine-instruction or heap-byte bounds.

`failure_probability` establishes total failure at most 2^-128 under the
displayed offline `CollisionRequestExpandable.FreshModel` and online
`BridgeFreshModel` for the *new reached context and target*. The new target
route must not reuse an online law about the old generated target. These are
conditional uniform-coordinate premises on reached histories, not assumed
numerical success rates. No truncated-AES independence theorem is claimed.

## 54: commit first, reveal later, including the faster route

The accepted pairwise builder certifies every level and saved path, rejects
duplicate parents, and includes all retries. The commitment depends on the
built root and public final length before the prefix content is supplied.
The returned complete message has the actual supplied prefix followed by one
bridge and a path of the requested depth; its ordinary padded digest equals
that same commitment. Both root choices and every returned path are computed.

The dynamic variant performs actual multi-start matching, stops hashing
matched sources, and retains its consumed calls when it falls back. Pointwise
failure containment transfers the pairwise guarantee without a new tail
assumption for the faster search. Depth is at most 10, with 2^depth leaves;
the prefix plus suffix must fit the 64-bit strengthening length. The full
price includes discarded fast work, the executed fallback, prefix processing,
bridge probes, final checks, and commitment publication/recomputation.
The nominal short quantum is separately priced and has no claimed completion
law. The default continues matching and uses the complete pairwise fallback.

## Whole failure budgets and interpretation

Row 52 has an empty whole bad event on its deterministic domain. Rows 53–54
have at most 1023 offline events, each allocated 2^-138, plus an online event
allocated 2^-138. Their union is at most 1024*2^-138 = 2^-128. The online/offline
events need not be independent. Duplicate-parent rejection, stage exhaustion,
bridge misses, and all final guards are included. There is no calibration
stage. Dynamic fallback uses event containment, rather than adding an
unaccounted failure event.

The finite-uniform law is an explicit premise on the whole input universe.
Counting only distinct target indices instead of occupied *states*, or
substituting birthday averages for this whole-event bound, is invalid. The
accepted paper scopes, confirmed indexing errata and conditional-law boundary
remain pinned by `docs/benchmarks/paper-scope-p16-p18.json`.

## Separate native handoff

The supplied-target mathematical route requires Python/C# to accept the actual
target as input, exclude its blocks when allocating bridges, preserve the
computed occupied-state budget and exact target suffix, and retain all work
on failed attempts. Check both scoring routes and both diamond routes against
their distinct proved contracts. This checkpoint neither reads nor executes
native challenge code; these are subsequent correspondence/release tasks.

Evidence is recorded in the collision challenge source/name receipt and the
52–54 row receipt. Reuse unchanged accepted paper proofs by exact hash; the
new sources and joined named endpoints receive fresh Lean/axiom checks. The
combined 1–66 release still requires its final frozen source build.
