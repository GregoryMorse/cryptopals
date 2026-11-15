# Generated target table, bridge and second-preimage controller

The [43-name receipt](benchmarks/collision-bridge-source-checkpoint.json)
checks four new mathematical modules. Together with the accepted
[stage/selection package](COLLISION_EXPANDABLE_CONTROLLER_WORK.md), these
connect the generated expandable construction to the actual target table,
bridge, selected prefix, suffix, padding and final checks. This completes
the target/bridge/suffix conjunct of R10.4b.2. The diamond controller and
remaining complete storage/counter handoff keep that work unit open.

| Module | Names | Contract |
| --- | ---: | --- |
| [CollisionTargetCache](../lean/CollisionTargetCache.lean) | 6 | Last-write-wins table construction equals lookup in the reversed history, including repeated target states and injective physical state indices. |
| [CollisionTargetChain](../lean/CollisionTargetChain.lean) | 9 | The single rolling preprocessing pass agrees with its saved-entry history, costs exactly `L-1` compressions and saves exactly prefix indices `k < i < L`. Prove both entry soundness and completeness, including an empty-target condition. |
| [CollisionExpandableBridge](../lean/CollisionExpandableBridge.lean) | 9 | The actual indexed bridge scan is the cached first-hit search over that history. Prove hit/index soundness, exact exhaustion and completion from intersection. Construct `i-1` expandable blocks followed by the bridge and the target suffix; derive equal final length, padded digest and fixed byte width. |
| [CollisionExpandablePublic](../lean/CollisionExpandablePublic.lean) | 19 | Generate the source target/bridge domains and final guard controller. Prove byte distinctness, valid returned results, final-check acceptance on a generated hit, complete work, exact no-result events, conditional full completion, block-payload storage and the guarded 16-bit manual specialization. Prove the one-level source configuration always exhausts. |

## Completion and failure domains

Target blocks begin with `0x60`; bridge candidates begin with `0x70`.
Fixed-width flattening is injective, and the forged message contains its
bridge block. It therefore cannot equal the original byte string. This
is a derived domain-separation result, not a supplied distinctness premise.
The generated selector and target-prefix state prove length and digest
equality, so the final checks introduce no additional rejection on a
generated hit.

The exact no-result event for the generated controller is:

```text
stage construction returns no result
OR
stage construction returns, but no bridge candidate hits an eligible target state.
```

The stage and bridge image-intersection premises remain explicit in the
full completion theorem. No AES population/sampling law has been proved
by these results. The wrong-or-none probability bound for challenge 53 is
still an R10.4b.3 obligation; a successful fixture or a conditional theorem
does not make it unconditional. Invalid public parameters are separately
rejected in the mathematical manual wrapper.

## Complete work and stated storage

For levels `k`, target length `L`, state budget `S` and a final doubled
batch at most `S`, the returned controller's compression-work bound is

```text
4*k*S + 2^k + 3*L + S + 1.
```

It charges all stage/dummy hashes, discarded doubled batches, the rolling
target pass, every bridge trial and both final padded digests. For the
manual 16-bit source schedule (`B=256`, nine batches, `S=65,536`, `L=2^k`),
the proved specialization is

```text
262144*k + 4*2^k + 65537.
```

The generated short/long block payload has `2*k+2^k-1` blocks; adding one
final-state unit gives `2*k+2^k`. This is a payload/slot count. Cached
per-stage states, dictionary/array metadata, working buffers and runtime
allocation lifetimes are not byte-RAM claims of that equation. Keep those
storage categories explicit in the final cost/storage handoff. The
unchanged native `CompressionCalls` field still omits some primitive work.

## Confirmed repository parameter limitation

`one_level_always_exhausts` and `manual_one_level_exhausts` prove the issue
for every compression map: at one level the target has two blocks, while
eligible bridge indices must satisfy `1 < i < 2`. No such index exists.
This is an implementation-domain issue, not an erratum in Cryptopals or
the Kelsey-Schneier paper. It follows from the inspected Python/C# source
and a general Lean theorem; no native challenge was run.

Native handoff: preserve the useful one-level `BuildExpandable` capability.
The second-preimage `Solve`/`SolveManual` entry must either require levels
2-12 or change its target/index policy to make one level viable; validate
before allocating the target. The usual eight-level demonstration is the
intended current configuration. Also reconcile partial native telemetry
with the complete compression-work report, keeping each counter's scope
explicit. No native file was changed in this mathematics-only workstream.

## Checked evidence

All four sources have zero diagnostics. The fresh literal-name query
checks all 43 results with only `propext`, `Classical.choice` and
`Quot.sound`. Source compiler time totals **21.241 seconds**; the query
takes **5.065 seconds**. Twenty-eight unchanged project prerequisites,
all eight native source references and all six protected hashes are pinned.

Successful checks use OS-enforced 3072 MiB budgets, with peaks
2128.035-2212.883 MiB; Lean's internal flag remains 2048 MiB. Retained
evidence includes the final target-cache source's actual 2048 MiB memory
failure and its successful retry. Its closure is contained in all four
roots and the audit. The receipt distinguishes supporting cap evidence
from the chronology of initial attempts; it does not claim exact-target
2048 attempts for the other roots. Raw development failures are retained.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_bridge.py verify
```

Next at **R10.4b.2**: generate the pairwise diamond and stored parents,
preserve duplicate-parent rejection, reconstruct every saved path, prove
commitment-before-prefix and exact final length, and connect complete
precompute/online work and storage to that controller. Then accept all
P16-P18 event/law scopes at R10.4b.3. No round or hour allowance is retired
by this component; the full goal stays active and baseline stays 8,691.
