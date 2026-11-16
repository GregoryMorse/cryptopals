# P41 arithmetic and finite-completion component

This checked component audits **233 literal declarations in twenty existing
modules**. Four previously unpinned sources were freshly compiled; the other
sources reuse exact accepted pins. The selected import closure has 31 files,
including the fresh audit. This is a component, not acceptance of P41 or of
challenge 66's historical extension. The published combined count stays 8,691.

| Checked mathematics | Exact scope and boundary |
| --- | --- |
| Binary coefficient and operation traces | `FaultOracle` relates its recursive oracle, coefficient trace and group trace, proves exclusion from a clear observation, and resolves the final bit by the public group value. This is the artificial binary model. |
| Classifier and indexed search | Every accepted classifier response gives the actual bit on its stated clear-oracle domain. First-match and cursor theorems retain the inclusive finite coordinate cap. Successful scheduled recovery is conditional on the supplied schedule; it is not a point-density theorem. |
| Partial and empty prefixes | `Fault66OfflineCompletion.recovered_prefix_sound` handles exhaustion at every stage. `partial_scan_32bit_offline_total` derives a bounded suffix from that actual partial result. It does not require a successful complete indexed scan or the existence of any useful point. |
| Actual manual tables and fallback | Functional, array and masked/split table routes preserve first insertion and arbitrary hash collisions. `Fault66ConcreteMaskedCompletion.partial_scan_masked_completion_total` returns the exact scalar on both masked source routes for every encoded leading-one 32-bit secret and sound accepted observations. The unknown suffix is at most 31 bits; the configured capacity also covers 32. Larger advertised scalar widths require the explicit remaining-width guard. |
| Carry and selector arithmetic | The four-word chain equals the aggregate faulty subtraction, including equality and threshold cases. A noncanonical result initially retains the same field residue. Inline doubling and the fixed call-870 arithmetic establish a later residue change under their exact guards; runtime ordering is not inferred. |
| Signed recoding | Every 256-bit input has its exact 52-window signed reconstruction and group interpretation. This proves representation, not adaptive recovery of those signed windows. |
| Adaptive counting | `Fault66HazardTree` counts complete history-dependent failure paths under an explicit uniform-choice/per-history hazard law. The 30-stage and 123-stage finite allocations meet their conditional union bounds. No theorem here establishes that law for a deterministic coordinate walk or historical point operands. |

The separate seventeen-name [primitive-pair count](P256_UNIFORM_PAIR_COUNT_WORK.md)
is reused. It does not establish an observation or candidate-separation law.

All final compiler invocations use Lean 4.35.0-rc3 with `-M2048`.
The measured OS job envelope is 6144 MiB, justified by the accepted identical
full-Mathlib import baseline. The maximum measured job use is 4239.926 MiB.
Four source checks take 239.186 compiler seconds; the 233-name standard-axiom
query takes 18.980 seconds. Source checks have zero diagnostics. The larger
first check is retained as measured evidence, not represented as a cheap
constant-time check. No native protocol/challenge code was executed or changed.

Verification:

```text
python -X utf8 outputs/research/mathematics/checkpoint_p41_legacy_scope.py verify
```

The [receipt](benchmarks/p41-legacy-math-proofs.json) pins all sources,
compiler records, literal queries, standard-axiom dependencies and this map.
Required historical observation, signed-prefix and whole-failure composition
remain in the [P41 worksheet](P41_PAPER_SCOPE_WORK.md). They must not be
relabelled as native-only work merely because these component checks pass.
