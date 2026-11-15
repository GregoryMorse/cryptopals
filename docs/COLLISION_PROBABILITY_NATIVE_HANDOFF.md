# P16-P18 mathematical acceptance: native handoff

The [accepted result manifest](benchmarks/paper-scope-p16-p18.json)
closes R10.4b.3 for the stated mathematical scopes. Its joined query checks
597 exact names in 50 root modules. Python/C# and mixed challenge guarantees
remain delegated. Preserve the earlier [construction handoff](COLLISION_NATIVE_HANDOFF.md).

| Required native action | Mathematical contract and acceptance |
| --- | --- |
| Retain both cascade routes | Keep independent full-message scoring and add shared-prefix tree scoring in both languages. Check identical generated ordering and cached second-hash values, successful distinct messages, both padded digests and complete counters. Each route has its own price. |
| Use scoped offline retries | Use 23 attempts per reached stage/pair. Encode task, attempt and slot injectively within the finite field; preserve domains 32/160 and count failed geometric batches and retries. A final-batch counter is not a total counter. |
| Derive bridge budgets | Use ceil(S/m)*138 for the number m of distinct occupied target states. Preserve positivity/admission checks, candidate distinctness and exhausted probes. |
| Exclude actual prefix inputs | The manual domain-80 online allocator skips actual prefix compression inputs. Keep domain-128 padding separate and check prefix length against the proved field room. |
| Preserve corrected expandable indices | Generate descending weights in forward state order and use corresponding selector bits. For processed count i, use an i-1-block expandable prefix, one bridge and target.drop(i). Include padding and byte distinctness. |
| Enforce admission | The current level-1 second-preimage route always exhausts. The theorem admits 2<=k<=12. Reject unsupported inputs or supply a separately proved alternate route. |
| Reject duplicate parents | Both diamond routes reject used parents and charge the probe. This event is counted in the engineering bound. |
| Port actual dynamic matching | Use domain 192 and packed task/round/slot counters. Maintain active sources, cached outputs and actual edges; ignore same-line/stale hits. Hash only unmatched lines, stop on empty active state, canonicalize edges in source order and recurse on actual parents. |
| Keep streaming/fallback | Generate one round at a time. The continuing default uses S-sized stride and per-line cap S, then unchanged pairwise fallback on rejection/exhaustion. Retain discarded fast work. |
| Separate the nominal quantum | Compute q(m)=ceil(sqrt(ceil(2*S/m))) and maximum=ceil(sqrt(2*S)) with the manual integer-Newton route. At S=65536 the latter is derived as 363. Its attempted-query cap does not prove completion within that quantum. |
| Preserve commitment semantics | Fast and fallback diamonds may have different roots. Each publishes its own root/length commitment before prefix content is supplied and verifies against that same commitment. Do not require equal roots between routes. |
| Retain complete queries | Include attempted fast levels, failed retries, fallback, commitment publication/internal recomputation, prefix processing, online probes and final checks. The complete bound includes two commitment calls. |

`CollisionDynamicHerding.default_complete_query_bound` proves the full
default cap. Its fast component satisfies
`price(S,const S,d,2^d)+2*S=S*2^(d+1)`; fallback costs at most
`diamondMerges(d)*23*(4*S)`, and online work at most
`2*prefixBlocks+actualCandidates+d+4`. The nominal quantum's attempted
fast queries are at most `4*(ceil(sqrt(2*S*2^d))+2^d)`.
Cache comparisons, list traversal, integer-root preparation and physical
heap bytes are excluded from compression-query units; logical payload
and record bounds have separate units.

The wrong-or-none event counts all constructor failures, rejections,
bridge misses and final guards. Under explicit conditional fresh-coordinate
laws, offline failure is at most 1023*2^-138 and online failure at most
2^-138. Their union is at most 2^-128. Dynamic/fallback failure is contained
in baseline failure for the same leaves and bridge list, without a new
matching-tail premise. The concrete truncated-AES laws remain unproved.

Cross-check efficient/library reference and manual routes during the
delegated port. No native code changed or ran to accept this mathematical
manifest. Protected drafts remain excluded. R11 owns the final fresh
combined mathematical build.
