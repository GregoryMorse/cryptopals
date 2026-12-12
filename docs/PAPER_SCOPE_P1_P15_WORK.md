# P1-P15: accepted mathematical scope and result audit

**R10.4a passes.** The [result manifest](benchmarks/paper-scope-p1-p15.json)
maps all fifteen required paper scopes to **62 result bundles and 187 exact
Lean names**, including complete declarations and explicit domains. It pins
61 selected mathematical files, their **245-source project closure**, five
checked component receipts and 59 native source references. The native
review is algorithm-level correspondence by source inspection. No native
challenge code was changed or executed, and no AST/runtime verification is
claimed. The protected challenge-57 sources remain excluded.

All 187 names pass fresh standard-axiom queries, partitioned by paper to
avoid loading the entire proof graph at once. Their total compiler time is
**89.634 seconds**. Eight partitions pass an OS-enforced 2048 MiB cap, four
need 3072 MiB and three need 4096 MiB after retained smaller-cap failures.
The largest successful peak is 4063.340 MiB in the timing-law query. Lean's
separate internal flag stays 2048 MiB. The unsuccessful combined query is
retained as resource evidence and is not an acceptance result. Only
`propext`, `Classical.choice` and `Quot.sound` occur in accepted reports.

Exact-hash source checks from the component packages are reused. This is
not R11's fresh combined source build, and the published baseline remains
8,691. The complete 1-66 goal, A6e.2 and whole-challenge probability/host
composition remain open.

## Required subsets and their boundaries

The manifest carries exact paper sections, verified primary URLs, native
file/symbol/line references, result bundles, complete theorem declarations,
receipt ownership, domain/probability conditions and errata disposition for
every row. The [research inventory](RESEARCH_PAPERS.md) defines the subsets;
this audit does not claim to formalize every result in every paper.

| ID | Accepted mathematical subset | Essential boundary |
| --- | --- | --- |
| P1 | CBC byte/block/message recovery, deterministic padding disambiguation and conservative 4352-query-per-block bound. | Stable exact PKCS#7 predicate and known IV; no accidental-padding likelihood assumption. |
| P2 | Reused-pad XOR cancellation, crib transport, transposition and complete byte-scoring optimum. | Language recovery additionally needs the displayed unique-best specification. |
| P3 | Published scalar initializer and recurrence, inverse tempering, actual 624-output clone/prediction and finite seed/token scans. | The hosts use the 2002 revision. Matching seeds are retained; period, primitivity, array seeding and floating output are outside scope. |
| P4 | Iterated compression, actual strengthening encodings and general SHA-1/MD4 continuation, including finite key-length-guess inclusion. | Acceptance need not identify a unique key length; fixed-width native length fields have representation bounds. |
| P5 | Early-exit comparator, median/sorting transport and complete bad-score-or-sampler-rejection union. | The precise measurable IID uniform source-word law is a hypothesis; arbitrary HTTP scheduling and fixed-seed PRG independence are not proved. |
| P6 | General modular agreement and all chosen zero/one/modulus/minus-one cases. | Positive exponents and parity remain explicit; no hardness claim. |
| P7 | Exact-order construction, complete residue scans, Euclidean inverse, generalized CRT and validation countermeasure. | Tag separation or the ideal-tag law is explicit. Protected native interpretation stays delegated. |
| P8 | Honest SRP secret/proof equality, exact encodings, zero-key rejection/acceptance and simplified dictionary completeness. | The dictionary must contain the password; collisions remain. The challenge protocol is not advertised as SRP-6a verbatim. |
| P9 | Two-prime RSA for all residues including nonunits, computed inverse, byte envelopes, multiplicativity and unblinding. | Distinct primes and exponent conditions remain premises; native prime-generation reliability is separate. |
| P10 | The introduction's exponent-three same-message broadcast special case, reduced CRT and the actual integer-Newton root. | General related-message/small-root machinery and an optimal Newton rate are not credited. |
| P11 | General cube-window construction and the actual computed candidate, digest/block bytes, lax acceptance and strict rejection. | Exact displayed predicates and concrete message; the source is Finney's firsthand 2006 report. |
| P12 | The two challenge bad-generator cases, magic-signature congruences, range/inverse conditions and validation. | Zero-exponent exception is necessary for `g=0`; no prescribed-hash SHA-1 preimage is claimed. |
| P13 | Initial blinding, source Steps 2a/2b/2c, exact interval/union refinement and final unblinding; both full RSA fixture certificates. | General finite-execution soundness has an execution premise. The 81474/124074-query certificates describe the original controller; the current 48 host's public check exits after 124069 queries. All three counts are fixture-specific, not a universal two-million-query law. |
| P14 | Actual-AES CBC-MAC chaining, IV compensation, fixed-IV splice, chosen-state bridge and concrete JavaScript/tag bytes. | Parser/browser acceptance is a separate interpretation. The fixed-length PRF reduction is outside the required subset. |
| P15 | Actual greedy LZSS, overlap/serialization round trip, full score/first-eight semantics and source-derived full-certificate recovery in both channels. | Generic ties/rejections remain; unconditional recovery is on the explicit teaching domain. zlib is a separate reference model. |

## Probability and errata findings

The timing theorem allocates less than `2^-129` to score error and less than
`2^-129` to finite-sampler rejection under its stated source law. The final
wrong-or-none inclusion is explicit. Subgroup tag bounds retain the ideal
tag law or deterministic separation premise. Language scoring, seed scans
and password dictionaries retain identifiability/inclusion conditions.
These distinctions remain obligations in the complete R10.4e probability
and 66-challenge reconciliation; this receipt does not turn a conditional
law into an unconditional guarantee.

Bleichenbacher's §3.2 performance discussion explicitly uses heuristic
assumptions. It does not justify every host cap. The certified challenge
47/48 domains complete within their checked budgets; extending that domain
requires its own completion/budget theorem or explicit quantitative law.
The general refinement theorem itself covers every finite execution with
the displayed arithmetic conditions, rather than only those fixtures.

The [existing challenge-45 correction](CRYPTOPALS_ERRATA.md#challenge-45-the-g0-acceptance-has-a-zero-exponent-exception)
also qualifies the unqualified `g=0` sentence in Vaudenay §3.3. The verified
counterexample is at exponent zero in the mathematical verifier model.
The research ledger now distinguishes the author-published 2002 MT revision
and replaces the broken Kelsey PDF link with its verified publisher copy.
The existing challenge-17 padding, challenge-28 tamper-test, challenge-40
CRT reduction and challenge-41 invertibility corrections are retained.
No additional paper error is asserted from OCR or differing conventions.

## Verification and next round

```text
python -X utf8 outputs/research/mathematics/checkpoint_paper_scope_p1_p15.py verify
```

The checker verifies exact fifteen-ID coverage, all 62 bundle memberships,
all 187 declaration/name/axiom reports, transitive source hashes, component
ownership, native reference hashes, protected hashes and successful query
memory records. Failed lower-cap attempts remain separate evidence.

Next is **R10.4b.1**, P16-P18 in the remaining nine-paper round, followed by
Wang/Naito and the accepted conditional RC4 analysis. Keep the original
ordered cards and all explicit assumptions. Ten rounds / 32 work units
remain, with **6.5-14.5 provisional focused hours plus build waits**.
