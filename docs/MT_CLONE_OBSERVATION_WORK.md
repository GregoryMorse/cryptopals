# MT cloning from actual generated observations

The [source receipt](benchmarks/mt-clone-observation-source-checkpoint.json)
checks eight results in `MTCloneObservation`, four unchanged prerequisites
and a fresh exact-name standard-axiom query. The source compiles with zero
diagnostics in 1.174 seconds; the query takes 1.014 seconds. Both use Lean
4.35.0-rc3, its 2048 MiB internal flag and an enforced 2048 MiB Windows Job
budget. Peak job memory is 862.277 MiB for the source and 851.859 MiB for
the query. Development failures and their resource records are retained.

## The missing statement and its repair

`MTClone.clone_capture` recovers a supplied state window from its tempered
entries. `clone_predicts_future` follows from that equality. The exercise
observes the generator's next 624 outputs, so the required mathematical
bridge must establish which state those observations represent.

The new proof applies to **every 624-word rolling state and every future
output count**. It derives the following chain from the actual recurrence:

1. The output at index `i` is the tempered recurrence of the state after
   `i` advances.
2. Advancing shifts retained history exactly. After 624 advances, entry
   `i` equals the untempered recurrence that produced observation `i`.
3. A vector constructed directly from the next 624 generated outputs is
   therefore the tempered state after those advances.
4. Untempering those observations recovers that exact state. Every later
   cloned output equals the corresponding suffix of the original output
   stream, for an arbitrary requested count.

The exported endpoint is
`Cryptopals.MTCloneObservation.clone_predicts_after_observation`. Its input
is the actual `MersenneTwister.outputs` stream. It has no supplied captured
state, prefix-survival, success or distribution premise. The argument is
general induction and vector indexing, with no exhaustive state search or
single-seed fixture standing in for a theorem.

## Position in the remaining work

This completes a bounded missing bridge identified while preparing **P3
inside the existing R10.4a.1 work unit**. It adds no remaining round or
unfinished repair. The twelve-round/forty-task plan and its provisional
remaining allowance remain unchanged. P3's complete paper/manual-route
audit still belongs to R10.4a; this receipt is not that audit's acceptance.

R10.4a2 remains the active acceptance round. Its suffix sweep was paused
at a completed stage boundary after depth 12 to run this small source/query
check with the sole local compiler, then resumed at depth 13. Its frozen
sources/imports were unchanged. No native code or protected delegated file
was modified or executed. The whole goal and combined publication remain
open; the published baseline stays 8,691 until R11.

```text
python -X utf8 outputs/research/mathematics/checkpoint_mt_clone_observation.py verify
```
