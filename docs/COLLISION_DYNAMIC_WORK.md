# Dynamic diamond: streaming, safe fallback and complete bounds

The actual streaming source and herding composition pass with **33 new
Lean results**. A fresh joined exact-name query covers **597 results in
50 root modules**, reusing the exact-hash component source checks. This
is not the R11 fresh combined source build. The published baseline stays
8,691. The final P16-P18 result manifest is a separate acceptance gate.

`CollisionDynamicStreaming` executes one round at a time and stops when
the active list is empty. Its full work record equals the finite schedule
specification; unused future rounds are not allocated by the executable
consumer. Recursive levels refine the certified dynamic builder exactly.

`CollisionDynamicHerding` composes that actual builder with the unchanged
pairwise retry fallback and actual online reveal. Every returned result
has the required commitment, padded digest, prefix, byte/block lengths
and saved path. For every fixed prefix and compression function, the
new wrong-or-none event is contained in the old event. The old conditional
fresh-coordinate laws therefore give the complete **at most 2^-128**
bound. No numerical completion law for the fast route is assumed.

The default route continues matching unmatched lines with stride S, then
falls back after its finite cap. A separate nominal quantum uses the
verified manual integer-Newton ceiling square root to compute
q(m) = ceil(sqrt(ceil(2*S/m))). Its complete attempted query count is at
most 4*(ceil(sqrt(2*S*2^d)) + 2^d), including failed levels. That price
does not assert completion within one quantum. Both routes retain every
discarded fast probe and fallback attempt in their complete query bounds.

The source also proves counter-field admission at S=65536, d<=10;
source-generated root maximum 363; generic integer budget scaling and
coverage; and whole offline/online query accounting including commitment
publication, internal recomputation, prefix processing and final checks.
The continuing default satisfies the exact finite cap stated by
`default_complete_query_bound`. Compression-query accounting excludes
list/cache comparisons, integer-root preparation and physical heap usage.

The concrete truncated-AES sampling laws remain explicit unproved
premises. Counter separation is not a proof of those laws. No native code
was changed or executed and no native recovery guarantee is closed.

The source checks for Streaming and Herding have zero diagnostics and
take 24.655 and 27.889 compiler seconds. The joined query takes 10.241
seconds. Each uses an OS-enforced 3072 MiB cap with Lean's 2048 MiB
internal setting; the joined peak is 2446.461 MiB. The receipt pins the
unchanged contained Budget import's prior exact 2048 MiB failure. No new
exact-target lower-cap attempt is claimed. Development failures remain
retained and hashed.

Run the source/evidence/name verifier without a compiler:

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_dynamic.py verify
```

The receipt closes F-D3 and the mathematical cost portion of F-D4. It
does not by itself close R10.4b.3, A6e.2 or the complete goal. The final
primary-version/result manifest and native handoff remain required.
