# Corrected MD4 paper path: W2 accepted

The general corrected-paper collision theorem is now kernel checked for
**exactly 124 conditions**: Wang's 122 printed conditions and Naito's two
corrections. The two extra a5 shielding conditions from the implementation
are absent. This closes W2 of R10.4b.4; W3-W5 remain open.

`Cryptopals.MD4Paper124Collision55.corrected_paper_collision` proves, for
every 16-word input satisfying those conditions, that the manually encoded
messages are distinct and their ordinary padded MD4 digests agree. Its
premise is the corrected condition list itself. The path is also proved
inhabited, and the two source-only shields are proved absent from the list.
The existing 126-condition implementation route is preserved unchanged.

The [receipt](benchmarks/md4-paper124-source-checkpoint.json) checks 27 new
source modules and all 239 new exact public theorem names. The dependency
closure has 54 unchanged prerequisites; their previous exact-hash source
checks are reused. The new sources take 313.974 compiler seconds. The
239-name standard-axiom query takes 9.243 seconds. No custom axioms or
placeholders occur in this accepted component.

The foundation uses a 2048 MiB OS cap. The remaining sources and query use
3072 MiB, reusing the retained memory-failure baseline for their unchanged
`MD4ModificationCore` import. This does not claim a new 2048 MiB attempt for
each target. The query peaks at 2371.789 MiB; the Lean internal limit remains
2048 MiB. Failed development checks remain labelled and retained.

Only path-dependent proofs and reachable private support are copied from
the old differential family, with original-source hashes and a reproducible
generator. Existing public word algebra is imported and reused. The
receipt verifies both the generated sources and the unchanged originals.

The 239 names are disjoint from the preceding 2064-name MD4 query. This is
a **2303-name receipt union**, not a fresh combined query or the R11 source
build. The published overall baseline remains 8691. The complete work
wrapper and primary-version scope acceptance remain separate obligations.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_paper124.py verify
```
