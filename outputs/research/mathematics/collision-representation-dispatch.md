# Resume the P16-P18 representation/composition repair

The 51-name component is checked and committed in `82c2f173`. Its authority
is `docs/benchmarks/collision-search-source-checkpoint.json`; verify it
before adding theory. R10.4b remains open at R10.4b.1. No compiler is live.
The previous goal turn is progress, not a blocked/wait turn.

Do not edit the five checked sources or their pinned compiler helpers just
to add another module. Add a small separate source/axiom package and copy
the existing source/OS-cap wrapper under new names with a narrow allowlist.
Use the same isolated artifact tree and existing exact-hash prerequisites.
One compiler at a time; 2048 MiB OS cap first, retained failures before retries.

## Next exact mathematical statements

1. Counter representation: reuse `RSA.encodeFixed`,
   `RSA.encode_fixed_value` and `SRP.decode_encode_integer`. A list
   `domain :: encodeFixed 15 value` has an injective value field. Prove the
   width premise from `value < 256^15`; the one/two-byte manual state
   spaces have all enumerated counters, including S, below this bound.
   Mapping `List.range (S+1)` through the counter encoding is duplicate
   free and has S+1 entries. Apply `FiniteCollisionSearch.pigeonhole_completion`
   on the explicit finite output domain. Do not claim the Python reference
   permits an arbitrary 16-byte state pigeonhole scan in its 120-bit counter
   domain: the manual search is explicitly limited to two state bytes.
2. Cache representation: prove that a left-to-right keep-first table fold
   equals `FiniteCrossSearch.lookup` on the original observation list.
   A useful general invariant is `fold table entries key =
   (table key).orElse (fun _ => lookup key entries)`. For same-state search,
   the distinct counter history excludes the equal-input branch; under
   no earlier collision the history outputs are duplicate free. This
   connects the dense/dictionary lookup observation, without an AST claim.
   Byte-state indexing uses the explicit base-256 fold; on fixed one/two
   byte states its injection follows from byte bounds, not from arbitrary
   variable-length integer decoding.
3. R10.4b.2 has checked complete geometric/construction/storage cap lemmas.
   Finish their representation/loop correspondence and label native work
   telemetry accurately. Cross-state `2*lastBatch` can undercount retries;
   the Boolean-map 16/32-batch counterexample is exact and kernel checked.
   The sparse diamond has 2(2^depth-1) stored edges; the manual code actually
   allocates depth*S dense slots. These are different units from byte RAM.
4. R10.4b.3 must compose existing Joux/expandable/herding algebra with the
   search results and exact domains. Include missing cross intersections,
   bridge exhaustion, duplicate-parent rejection and final validity checks.
   The actual counter scan is deterministic; the new finite-uniform hazard
   theorem is not a newly proved AES output law. Keep paper random-function
   estimates explicitly conditional. A successful fixed fixture does not
   become a uniform success theorem. Avoid an expensive full literal replay
   merely to replace the agreed algorithm-level correctness route.
5. Only after those obligations pass, complete P16-P18's manifest rows,
   then Wang/Naito at R10.4b.4, conditional RC4 at .5 and full nine-ID
   acceptance at .6. Reuse MD4_HOST_REFINEMENT and RC4_HOST_REFINEMENT.
   Do not restart RC4 sampling or try to prove its open exact population law.

The registered plan remains ten acceptance rounds / 34 work units /
8.5-18.5 provisional focused hours plus build waits. No allowance retired
at this component checkpoint. Preserve all six delegated paths; no native
challenge execution, global runner, unapproved export or sub-agent work.
