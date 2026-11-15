# Complete B5 schedules and the late-modifier entry point

The [65-name component receipt](benchmarks/md4-b5-work-source-checkpoint.json)
checks the three actual B5 branches in order 28, 29, 31. Every skipped
edit, rejected selector and rejected postcheck is included. The complete
counted chain equals `MD4HostEarlyProgram55.b5` for every sixteen-word
block, including those on which the source returns no candidate.

| Stage | Forward cap | Inverse cap |
| --- | ---: | ---: |
| B5 branch 28 | 190 | 0 |
| B5 branch 29 | 179 | 0 |
| B5 branch 31 | 171 | 0 |
| Complete B5 chain | **540** | **0** |
| Complete initial pipeline through B5 | **3822** | **70** |

`MD4B5Work55.result` proves the complete B5 source equality.
`through_result` joins it to the checked initial/A5/D5/C5 pipeline.
`through_result_and_prices` additionally proves successful return with
all three B5 targets and both full price bounds for every initial block.
The combined unit-step cap is **3892**. No random-input, successful-guard,
cached-state or independent-trial premise is added.

## Actual guard, edit and replay prices

The four local source helpers cost 1, 2, 4 and 8 forward steps. In
particular, `localA4` separately calls `localB3` and `localC3`, while
`localD4` calls all three earlier helpers. Their repeated uncached work
is retained. The m10 guard therefore costs `10+1+2+4=17`; the m11 guard
costs `10+2+1+4+8=25`.

All three edits are literal three-word arithmetic updates. They perform
no forward or inverse MD4 step; their word/bit/array/control operations
remain separate units. This is not a zero CPU-cost claim.

The complete tail replay compares both 16-step first-round states and
both 19-step prefixes through C5, costing at most `32+38=70`. The B3
comparison reads two 12-step prefixes, costing 24. The nonzero masked
XOR test reads both 20-step B5 prefixes, costing 40. Each full postcheck
therefore costs at most **134** forward steps, with short-circuiting
bounded by the full schedule. The bit-29 postcheck retains its exact
B3 increment; bits 28 and 31 retain B3 equality.

The bit-28 target reads two second-round prefixes and costs 39. Bits 29
and 31 each read one prefix and cost 20, testing true and false
respectively. Complete branch caps are `39+17+134=190`,
`20+25+134=179` and `20+17+134=171`. Optional-result sequencing charges
all reached work, including the final rejecting branch. Their sum is 540.
Adding the checked C5-entry-to-B5 pipeline gives 3822/70 through B5.

## Verification and sharing

Generic three-stage composition and model/acceptance lemmas are proved
without MD4 imports. The concrete stage definitions and incoming prefix
use opaque subtypes containing actual implementations and checked source,
price and readiness proofs. These guarantees are proved in the definitions;
no opaque axiom or assumed price replaces an obligation. This prevents
the kernel from repeatedly unfolding the concrete word circuits.

Five new source modules pass with zero diagnostics. Their 99 unchanged
project prerequisites are reused by exact hash. All 65 literal-name audit
outputs use standard axioms only, including the outputs with no axioms.
Final source compiler time totals 39.546 seconds; the query takes 8.667
seconds and peaks at 2274.598 MiB. The generic module uses a 2048 MiB OS
cap; concrete sources and the query use 3072 MiB by retained unchanged
import-baseline reuse. Lean's internal cap remains 2048 MiB. Failed
development checks and intermediate drafts are retained separately.

The names are disjoint from the preceding 2578-name MD4 receipt union,
giving a 2643-name union. No fresh joined query or final R11 build is
claimed. Published baseline stays 8691. Native solutions did not change
or run; all protected hashes match. The B5 package closes inside W3.b,
while late A6/D6/C6, the verifier, full cost composition and W4/W5 remain.
No parent unit, acceptance round or broader goal closes here.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_b5_work.py verify
```
