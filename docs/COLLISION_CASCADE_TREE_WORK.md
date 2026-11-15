# Shared-tree scoring for the concatenated-hash construction

The [22-name checkpoint](benchmarks/collision-cascade-tree-source-checkpoint.json)
adds the shared-prefix evaluation route from Joux's scoped construction.
It preserves the earlier independent full-message scoring route and its
proved costs. **P16-P18 acceptance remains open** until the remaining
variant/cost audit passes. No native source changed or ran.

## Actual evaluation and complete costs

`CollisionCascadeTree.evaluate` traverses the binary choice tree. It
compresses each outgoing edge once and returns the terminal states in
the same left-first order as the generated messages. The proof identifies
the entire output list with the direct evaluation of every complete
message. Its exact compression count satisfies

```text
edge_calls + 2 = 2^(k+1)
```

`score` then applies the ordinary padding to each terminal state. For the
source's one-block padding, the complete count is

```text
score_calls + 2 = 3 * 2^k
```

The source-shaped cached scan reads these already computed states. It does
not hash every full message again. Its soundness proves distinct messages
with equal second-hash padded outputs; finite pigeonhole completion is
checked. The generator uses the actual manual counter/cache collision
source for each newly constructed first-hash level.

`loop` generates one level at a time, scores that level, and stops at its
first successful level. It retains the scoring work of every earlier
unsuccessful level. The exact cumulative cost is

```text
totalCost(k) + 2*k + 6 = 6 * 2^k
```

`run_total` proves termination with a correct result by at most
`Nat.size(cardinality_of_second_hash_state)` levels, on the admitted
counter-field domain. `returned_combined_collision` proves distinct bytes
and both final padded hashes equal. `whole_failure_impossible` excludes
wrong results and no result on this deterministic domain; it requires no
randomness or desired failure-tail premise.

The complete compression-query majorant is

```text
k * (S_f + 1) + 6 * 2^k + 4 * (k + 1)
```

It includes first-hash construction, all shared-tree scoring passes, and
an allowance to verify the two winning messages under both hashes. The
separate verification-count theorem proves that last term. The loop
itself returns its mathematically correct result; it does not perform
those four extra verification traversals.

## Scope and native follow-up

This proves the shared-tree compression-query saving described in
[Joux, section 4.1, printed page 311](https://link.springer.com/content/pdf/10.1007/978-3-540-28628-8_19.pdf).
It does not assign a birthday expectation or a random-function law to
concrete truncated AES. Its completion cap is a conservative deterministic
one, separate from the paper's model-dependent nominal work estimates.
Message materialization, cache comparisons and physical allocation are
not included in a compression-query count; no tighter memory/runtime
claim is made by this component.

Python/C# still need an alternate shared-tree route and equivalence checks
alongside the existing full-message route. The mathematical implementation
specifies the output order, cache semantics, all-level work and final
result theorem for that handoff. Existing source receipts are retained.
The optimized dynamic diamond construction is a separate remaining F
obligation; this route does not close it.

## Verification

All **22 exact names** pass a fresh standard-axiom query. The final source
check has zero diagnostics and takes **9.832 seconds**; the query takes
**8.159 seconds**. Both use a **3072 MiB OS cap**, with 2048 MiB Lean
internal cap. Peak job memory is **2199.977 MiB**. A retained attempt on
the exact final source exhausted the **2048 MiB OS cap** during import
loading in **1.049 seconds**. The query reuses that unchanged contained
source baseline; its own 2048 MiB attempt is not claimed.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_cascade_tree.py verify
```

The full R10.4b.3/F gate, A6e.2 and whole goal remain open. No fresh
combined source build or new combined publication count is claimed.
