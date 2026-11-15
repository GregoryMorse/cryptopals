# Complete independent MD4 verifier price

The [48-name component receipt](benchmarks/md4-verifier-work-source-checkpoint.json)
closes W3.c. `MD4IndependentWork55.result` proves that the counted verifier
returns exactly `MD4HostComplete55.independentCheck`, for every 64-byte
candidate. `forward`, `inverse` and `weighted_price` bound every branch,
without assuming that the path, distinctness or digest checks accept.

| Executed component | Forward MD4 steps, at most | Inverse steps |
| --- | ---: | ---: |
| All 126 implemented path conditions | 2005 | 0 |
| One ordinary padded digest of a 64-byte message | 96 | 0 |
| Both candidate/partner digests | 192 | 0 |
| Complete independent verifier | **2197** | **0** |

`MD4PathWork55` reconstructs the actual prefix folds. Index 48 reads the
initial state without a round step; right-hand index 49 denotes the
constant false bit without a prefix read. All other indices retain their
actual `index+1` fold length. The kernel checks the sum of the prices of
the concrete 126 conditions as 2005. The counted list scan short-circuits
on the first rejected condition and is bounded by the full list price.
No cached prefix saving is assumed.

`MD4DigestWork55` instruments the manual 48-round-step compression,
including its result's feed-forward, and composes it over the actual
padding/block list. It proves the general padding-block count from the
byte-list length. A 64-byte message has two padded blocks, so each digest
requires at most 96 forward steps. This is not an assumed two-block price
and does not omit the final padding compression.

`MD4IndependentWork55` combines those counters with both source conjunctions:
path rejection skips the remaining collision check, and non-distinct
messages skip the digest comparison. The digest pair is charged when
reached. Opaque, implemented report subtypes carry their checked value
and price proofs; the axiom audit confirms that these introduce no new
axioms. Equality tests, feed-forward additions, bit/byte conversion,
array access and control work are separate operations, not forward MD4
steps. This component makes no machine-instruction or average-three-hash
claim. W3.d must still verify the selector units and join the complete
preparation/verifier prices with every attempt and fallback.

Four mathematical modules compile with zero diagnostics. Their terminal
source checks total 15.263 seconds. The exact 48-name standard-axiom query
passes in 12.106 seconds, with a 2935.805 MiB job peak. The generic/path/digest
checks use an OS-enforced 2048 MiB cap; the concrete host-verifier check and
query use 3072 MiB by the retained contained-import baseline. Lean retains
its separate internal 2048 MiB limit. Development failures are archived
separately and do not count as passing checks. The dependency graph reuses
140 unchanged prerequisites by exact hash; there is no fresh combined build.

These 48 names are disjoint from the prior 2699-name MD4 receipt union,
giving a 2747-name receipt union, not a fresh joined query or updated
global theorem count. Published baseline stays 8691 until R11. Native
solutions did not change or run, and all six protected draft hashes match.
W3, the paper gate and the full goal remain open. Ten acceptance rounds
and 31 pending work units remain; this component retires no parent allowance.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_verifier_work.py verify
```
