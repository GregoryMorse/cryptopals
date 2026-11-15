# Finite cross-search counting and selected-parent symmetry

This component closes **steps B and C inside R10.4b.3**, not the whole
P16-P18 probability/paper gate. It contributes thirty exact theorem names
in two modules, with a fresh literal standard-axiom query. Its
[receipt](benchmarks/collision-counting-source-checkpoint.json) retains
source/dependency hashes, compiler records, memory caps and development
failures. The earlier [budget component](COLLISION_PROBABILITY_BUDGET_WORK.md)
is reused unchanged.

## Exact finite counts

`CollisionUniformCounting` constructs the relevant finite bijections.
For S possible output symbols and m occupied distinct targets, the count
of t-coordinate streams missing every target is exactly `(S-m)^t`.
Equating two distinct stream coordinates leaves `S^(t-1)` choices.
Covering every repeated stream by its ordered equal-coordinate pairs
therefore bounds its count by `t*(t-1)*S^(t-1)`.

For k left outputs and n right outputs, the whole cross-exhaustion count
is at most

```text
k*(k-1)*S^(k-1)*S^n + S^k*(S-k)^n.
```

The first term covers repeated left outputs. On the remaining streams,
the left image has k distinct symbols, so the second term is the exact
right-stream avoidance count. No birthday approximation is needed.

For `S=65536`, `k=16`, and `n=S`, sixteen half-failure blocks prove
`S*(S-16)^S <= S^S`. Hence the scaled cross-exhaustion bound is `241/S`.
A prefix/suffix bijection and explicit coordinate reindexing lift the
bound from the first sixteen left coordinates to the full S-coordinate
left stream. This retains all unused sample-space factors. Large powers
remain symbolic; the proof does not enumerate either stream space.

## The first-hit parent is not assumed uniform

`CollisionSelectionSymmetry` first restricts a sample-space permutation to
selected-value fibers. Output-label swaps prove that all such fibers have
the same cardinality. Disjoint fibers fit inside the whole sample space,
so selecting one of r forbidden parents has probability at most `r/S`.
This permits an arbitrary no-hit probability.

The implementation connection proves relabeling invariance of the indexed
cache query, native cached scan, single cross search and doubled-batch
controller. The returned common output changes by the label permutation;
the selected input pair and stopping batch stay in place. Thus a
first-hit bias in the search schedule cannot invalidate this symmetry
argument. Repeated prefixes in earlier batches are shared coordinates,
not new independent samples.

The source-shaped schedule starts at 256 and uses nine doubled batches.
`source_terminal_coverage` verifies the S-coordinate terminal batch, and
`manual_attempt_rate6` includes both no hit and a duplicate selected parent.
For at most 511 forbidden parents it proves

```text
64 * failing_stream_pairs <= all_stream_pairs.
```

This follows from `(241+r)/65536 <= 1/64`; the retained bound has slack.
The exact event is the union of cross-search exhaustion and selection
into the forbidden set. It does not omit either rejection path.

## Explicit interpretation and remaining connection

All counts are theorems on the displayed finite **uniform, independent
left/right output-stream sample space**. Symmetry and selected-parent
counting are derived within that space. Deterministic AES counter output
has not been proved to have that law. A fresh-output law conditional on
prior construction history remains an explicit premise of the planned
whole-construction reliability theorem.

Next is **R10.4b.3/D**: a bounded retry controller, disjoint fresh counter
ranges and all-attempt work bounds. Then compose every construction event
and bridge with the checked budget arithmetic, derive the admitted-domain
target/parent-count bounds, and accept the P16-P18 paper scopes. The
existing Python/C# routines do not yet implement the proposed retries or
adaptive bridge budgets; those changes need an exact native handoff.

## Rechecking

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_counting.py verify
```

Only the two mathematical modules and their audit are new. Prior checked
sources are reused by exact hash. Larger initial OS caps reuse the pinned
budget import's exact 2048 MiB exhaustion; the compiler retains its internal
2048 MiB limit. Each source has zero diagnostics; the query reports only
standard axioms. Actual timings, peaks and failures are in the receipt.
No native source ran or changed, no combined publication count is updated,
and the whole challenge guarantee remains open.
