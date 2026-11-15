# Generated expandable stages and constructive length selection

The [25-name receipt](benchmarks/collision-expandable-source-checkpoint.json)
checks three new mathematical modules and two unchanged prerequisites.
This is further progress inside **R10.4b.2**, following the committed
[44-name Joux/cascade package](COLLISION_JOUX_CONTROLLER_WORK.md).
The target-chain table/bridge/suffix controller and the diamond controller
are not yet closed; no acceptance round or work unit is retired here.

| Module | Names | Contract |
| --- | ---: | --- |
| [CollisionCrossController](../lean/CollisionCrossController.lean) | 11 | The actual keep-first indexed left cache and first-hit right scan return the cached common output. Prove soundness, exact image-disjointness failure, completion from intersection, first successful doubled-batch origin and a work cap counting all earlier discarded batches. |
| [CollisionExpandableController](../lean/CollisionExpandableController.lean) | 10 | Generate source-domain counter blocks, dummy prefixes and short/long stages through that search. Prove exact stage count, fixed 16-byte blocks, short/long state equality, final state, every reachable length and complete stage compression work. Characterize attempt rejection exactly; prove whole stage construction complete on its explicitly quantified image-intersection domain. |
| [CollisionExpandableSelection](../lean/CollisionExpandableSelection.lean) | 4 | A constructive high-to-low binary selector has exactly the requested bit count and numeric value. Prove the selected message length and final state for every requested length in the generated expandable range. |

For `k` successfully generated stages, every block length from `k` through
`k+2^k-1` is realized. The selector constructs the choice list by reading
binary place values, rather than relying only on an existential choice
theorem. Native AST/bit-operator/compiler verification is not claimed.
All selected messages reach the state returned by the actual stage search.

For first batch `B`, `r` attempted batch sizes and complete two-table cap
`C = completeBatchCap(B,r)`, the stage controller proves

```text
stage compression calls <= k*C + (2^k - 1).
```

The dummy term counts the whole geometric sequence. `C` counts both sides
of every batch, including discarded attempts; first-hit right scans can
cost less than the cap. This is a mathematical total-work report. The
unchanged native counter still reports twice its final cross-search batch
and is not that total. Target preprocessing, the bridge, final verification
and full-program storage/cost composition remain for the next component.

The search rejects exactly when every attempted pair of candidate images
is disjoint. There is no theorem that bounded deterministic counter inputs
to arbitrary compression maps necessarily intersect. The completion theorem
therefore carries an explicit image-intersection premise over the stated
levels/states. This is a visible mathematical domain, not an established
AES distribution law or a challenge-53 `2^-128` guarantee. R10.4b.3 must
retain missing intersections, bridge exhaustion and final-distinctness
rejection in its complete event accounting.

All three new sources compile with zero diagnostics. The fresh literal
25-name query allows only `propext`, `Classical.choice` and `Quot.sound`.
New-source compiler time totals **15.859 seconds**, unchanged prerequisites
**2.078 seconds**, and the full query **4.932 seconds**. Twenty-one project
prerequisites and all eight unchanged Python/C# source references are
hash-pinned. No native code changed or ran; all six protected hashes match.

The two thin prerequisites pass OS-enforced 2048 MiB budgets. The new roots
and query use 3072 MiB, with successful peaks of 2188.023-2201.320 MiB.
Their receipt verifies the unchanged counter module's retained 2048 MiB
failure and containment of that baseline's entire project closure. These
are baseline-reuse starts, not exact-target 2048 attempts. Lean's internal
flag stays 2048 MiB. Development failures are retained separately.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_expandable.py verify
```

Next: construct the actual target-prefix table with overwrite semantics,
link its saved indices to the target chain, scan for the bridge, select
`index-1` expandable blocks and append the exact target suffix. Prove
length/padding equality and preserve final distinctness/verification
rejection, with every compression call charged. Then finish the pairwise
diamond/path/commitment controller at the same R10.4b.2 frontier.
