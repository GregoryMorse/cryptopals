# R10.4b.4: Wang/Naito mathematical acceptance

**Open parent gate; W1 and W2 accepted. Next: W3.** The corrected paper
collision now uses only the 124 required conditions. Complete work
accounting, primary-version reconciliation and the P19-P20 result matrix
remain. No acceptance manifest for the whole paper scope is issued yet.
Native implementation/global challenge runners stay outside this workstream.

| Step | Status and exact work | Acceptance evidence |
| --- | --- | --- |
| W1 | Checked: existing differential, correction, selector, verifier and deterministic-completion closure. | [151-source checkpoint](MD4_PAPER_SOURCE_CHECKPOINT.md): 144 rebuilt, seven shared exact-hash sources reused; 2041 existing names, standard axioms only. |
| W2 | Checked: corrected paper path without the two source-only a5 shields. | [27-source/239-name checkpoint](MD4_PAPER124_WORK.md), committed in `84c49018`. Every 16-word block satisfying the 122 printed conditions plus Naito's two fixes yields distinct manually encoded messages with equal ordinary padded MD4 digests. |
| W3 | Pending: couple actual reset-based selection and capped outer completion to complete finite work. | Source-equivalent reports charge preparation, every candidate/edit, failed attempt, independent verifier and zero-input fallback. Distinguish full API-call prices, primitive/step schedule bounds and the conditional paper average. |
| W4 | Pending: reconcile every required primary version, correction and trial law. | Exact version/page/table mapping, confirmed algebraic errata, worked examples and explicit unproved fair-bit/related-trial laws. Classify cached website printouts separately from actual papers. |
| W5 | Pending: publish the exact P19-P20 result matrix and acceptance. | Every required result has domain, exact names, source/receipt hashes, cost units, trial law and errata. W1-W4 must pass; only then advance to R10.4b.5. |

## Accepted corrected-paper domain

Visual inspection of Wang's Table 6 gives 122 conditions. The independent
transcription in `outputs/research/mathematics/p19-table6-transcription.json`
matches those conditions in the implementation. The four source additions
are Naito's b4,32=c4,32 and a6,30=0 corrections, plus the two modifier-only
shields a5,20=b4,20 and a5,22=b4,22.

`MD4Paper124Collision55.corrected_paper_collision` now proves the ordinary
padded collision from exactly the corrected 124-condition list. The
foundation checks that both shields are absent and that the path is
inhabited. Public word algebra is reused; only path-dependent results and
reachable private support are copied, with original-source provenance.
The 239 names are disjoint from the previous 2064-name query. This is a
2303-name receipt union, not a fresh combined query or global publication.

The old 126-condition source theorem and deterministic completion remain
unchanged. No fixture or stronger-domain theorem substitutes for the
accepted corrected-paper implication.

## W3: ordered complete-work repair

The pinned full candidate is
`outputs/research/mathematics/drafts/MD4CompleteWork55-full.lean`.
Its first concrete raw-result refinement exhausted compiler memory; the
definition-only isolation passed. Retained OS 3072/4096 failures and
internal -M2048 exhaustion are diagnostic evidence, not an accepted proof.
Do not edit the pinned draft or repeat the same expensive unfolding.

1. Copy the candidate into a fresh working source. Parameterize selector,
   encoder and verifier callbacks so generic accounting does not unfold
   the concrete MD4 circuit. Prove raw-result projection abstractly.
2. Use `MD4SearchWork55.select_result` and the host selector equivalence
   in a thin concrete adapter. Preserve reset semantics, selected candidate
   order, full failed-test count and incremental-edit count.
3. Prove independent-verifier projection and capped outer-scan induction,
   including every failed outer attempt and the final zero-input attempt.
   Join result equality with the already checked complete source.
4. Prove the complete weighted finite-work bound. Attach concrete finite
   preparation and verifier schedule bounds where available. If a necessary
   primitive/step inequality is missing, state and price that exact repair
   before claiming full primitive work. An opaque API weight alone does not
   prove an elementary instruction bound.
5. Compile the changed closure, check all new literal names/standard axioms
   and issue an exact-source component receipt. Label units explicitly;
   never infer the paper's average three-hash claim from a weighted API bound.

The [23-name selector checkpoint](MD4_PAPER_EXTENSIONS_WORK.md) is reusable:
it counts actual indexed trials, all tail tests and selected edits. Its
selection-only schedule price deliberately excludes preparation, full
verification and non-step work. The existing source's deterministic
zero-input completion makes wrong/no-answer events empty for every finite
random prefix; that is separate from the papers' average-work model.

## W4: primary-version and probability review

Existing primary evidence retains the Wang Table 2 rotation typo, Table 6
transcription and English Naito b2/b1 selector-guard counterexample. The
paper ledger is 48+26+13+24=111 before unspecified overhead; strictly less
than three 48-step evaluations requires overhead<33. Neither the omitted
term nor the empirical/fair-bit law may disappear from the final mapping.

The repository cache now provides the actual scanned eight-page Japanese
report, `tmp/pdfs/naito-md4-technical-report.pdf`, SHA-256
`7f4876cb00892ab9494a622f8cdb71d8b10be89ccc8013f4e8dfa93e065948f4`.
Pages 1-3 have been visually inspected. Review pages 4-8 next: modification
and free-bit tables, corrections, examples and work/probability claims.
The suspected printed third-round additive constant on page 3 needs an
explicit comparison with the manual MD4 definition before classification.

The cached 18-page Wang PDF has SHA-256
`0503deca6781d3d4d5e8bb4e958737c70b1036b676e9b4a3e5bf4f524a6a59d4`;
its bytes differ from the already retained publisher-mirror version.
Record each version independently. The cached files named English eprint
and ICISC are website printouts, not the complete short/long papers.
Existing parsed primary-text evidence and raw/visual availability remain
separately labelled. Preserve preexisting cache files and renders.

For each paper law record the event, sampling/dependence premise, exact
constant, finite trial count, exhaustion and whole union allocation.
Keep the finite fair-bit 21/1024 calculation and conditional 309-trial bound
separate from actual source completion. A distribution hypothesis is
visible in theorem signatures and the final ledger.

## W5: exact scope acceptance and continuation

Produce `docs/benchmarks/paper-scope-p19-p20.json` only after all required
rows pass. Include versions/sections/tables, corrected formulas, general
collision/modification endpoints, complete supported work, explicit trial
laws and confirmed/suspected errata. Check every source/name/receipt pin.
Commit acceptance and continue immediately to conditional RC4, then the
nine-paper join. Do not reopen accepted components without exact contrary
evidence or mark the parent complete at a helper checkpoint.

The .4 gate retains its 2-5-hour open-gate allowance until acceptance,
including the completed bounded W2 repair. The full ten-round/31-unit plan
retains 8.5-18.5 focused hours plus separately forecast build waits, with
low confidence. These are allowances, not measured effort or a deadline.
New required mathematics gets an explicit statement and estimate revision.
Keep one owned compiler and preserve frozen imports while it runs.
