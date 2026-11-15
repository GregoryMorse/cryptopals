# Complete C5 schedules and the B5 entry point

The [91-name component receipt](benchmarks/md4-c5-work-source-checkpoint.json)
checks all six C5 host branches in their actual order, including skipped
edits, selector rejection and post-edit rejection. The counted chain
equals `MD4HostEarlyProgram55.c5` for every sixteen-word block. This closes
the C5 package inside W3.b; B5, the late stages and the verifier remain.

| C5 host branch | Forward cap | Inverse cap |
| --- | ---: | ---: |
| 25 | 240 | 1 |
| 26 | 240 | 1 |
| 28 | 295 | 0 |
| 29 | 351 | 4 |
| 30 | 315 | 4 |
| 31 | 209 | 0 |
| Complete C5 chain | **1650** | **10** |
| Complete initial pipeline through C5 | **3282** | **70** |

`MD4C5Work55.result` proves the complete chain's source equality.
`through_result` composes it with the checked initial/A5/D5 pipeline.
`through_result_and_prices` additionally proves successful return and the
next B5 guard domain, with both complete price bounds, for every initial
block. The combined unit-step cap is **3352**. No successful-guard,
random-input, cached-state or independent-trial assumption is added.

## Derivation of the prices

Each equality target reads second-round prefixes of lengths three and
two: 37 forward steps. The low-bit selector computes a five-step prefix
and three local steps, costing eight. Its m6 inverse correction costs
eight forward/one inverse. Seven protected-output comparisons cost at
most 150, followed by the 37-step target: `37+8+8+150+37=240`.

The signed m8 word costs nine forward steps. Restoring m9-m12 costs 88
forward/four inverse, so the edit costs at most 97/four. Its seven replay
comparisons cost at most 180. The bit-29 equality target costs 37; the
bit-30 set test costs 19. Thus their full branch caps are respectively
`37+97+180+37=351` and `19+97+180+19=315`, with four inverse steps each.

The m14 edits perform no MD4 word step; their word/bit/control operations
are separate units. The bit-28 ready test costs 119 forward steps, retaining
the source's repeated uncached c4/b4/a5 computations. The bit-31 ready test
costs 33. Their three replay comparisons cost at most 102, hence full
branch caps `37+119+102+37=295` and `37+33+102+37=209`.

Optional-result composition charges every reached prefix, including the
branch which returns no candidate. The six forward caps sum to 1650 and
inverse caps to ten. Adding the checked 1632/60 C5-entry bounds gives the
complete 3282/70 B5-entry bounds. Short-circuit conjunctions are bounded
by their full schedules; a rejection never erases already executed work.

## Proof sharing and verification

Generic Boolean and optional-result interfaces are proved without MD4
imports. Each of six opaque stage definitions contains its actual counted
implementation together with checked source-equality and price proofs.
The subtype guarantees are proved in the implementation; they are not
axioms or assumed prices. Kernel-level sharing avoids repeatedly unfolding
the concrete word circuits when composing stages. The complete audit
confirms only standard axioms, including the outputs reporting no axioms.

Six new modules pass source checks with zero diagnostics. Their 93
unchanged project prerequisites are reused by exact hash. Final source
compiler time totals 52.619 seconds; the 91-name query takes 8.875 seconds
and peaks at 2273.723 MiB. Generic modules use 2048 MiB OS caps; concrete
modules and the query use 3072 MiB by the retained contained-import
baseline. Lean's internal cap remains 2048 MiB. Failed development
checks, including the diagnostic 4096 MiB attempt which exposed the kernel
limit, are retained separately and are not counted as accepted checks.

The 91 names are disjoint from the prior 2487-name MD4 receipt union,
giving a 2578-name union. No fresh joined query or R11 build is claimed.
Published baseline stays 8691. No native solution changed or ran, and all
protected hashes match. W3, R10.4b.4 and the broader goal remain open.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_c5_work.py verify
```
