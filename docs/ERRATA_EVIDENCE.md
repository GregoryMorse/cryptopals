# Local errata evidence

> **Live verdict (2026-12-12; checked proof cutoff 13904e8b):** 63/66 scoped Lean challenge results are accepted on stated domains and source laws; 47, 48, and 66 have no accepted full result; none is deferred. The complete 1-66 release is OPEN: 16 identified exit tests in 11 gates. F07-B/C and F21-A/B cover the three result claims; F22/F23/F27 still require substantive paper, curve/source, and host review; F24-F26/F28 freeze, audit, build, and reconcile. 56 is conditional on unproved `H_RC4`; its empirical sample does not prove the true population law. [Live status](CURRENT_STATUS.md#snapshot-what-remains) | [machine ledger](LIVE_CLOSURE_LEDGER.json).
> **This ledger:** F22: the primary-edition, mathematical-statement, and challenge-text match is not yet a final accepted audit. Earlier dated progress and queue statements below are historical evidence, not current gate dispositions.

**Current status, 2026-12-11:** [Exact open F22 gate](CURRENT_STATUS.md#read-this-first-exact-remaining-work) · [machine ledger](LIVE_CLOSURE_LEDGER.json). This is local evidence, not F22 acceptance. Naito English/ICISC and P18 raw editions, `P20-T1`–`P20-T4`, and the challenge-text mathematical/public-edition matches identified below remain to be reconciled. The 43-paper/256-clause inventory is not a substitute for those checks.

**F22 exit checklist:** [Live work unit](CURRENT_STATUS.md#work-units-inside-the-open-gates). A paper or challenge correction is accepted only when the cited primary edition, exact mathematical statement, corresponding Lean domain/premises and final disposition agree; otherwise retain the claim as unverified. This errata file is evidence input, not a completed final audit.

The edition checks and mathematical evidence below use the local research record. The [reconciliation receipt](benchmarks/errata-evidence-reconciliation.json) pins the editions, disposition records, and exact Lean declarations used here.

## Paper editions and mathematical dispositions

| Edition | Local evidence |
| --- | --- |
| Wang, earlier EUROCRYPT mirror | The retained raw PDF matches its recorded SHA-256. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Wang, current EUROCRYPT cache | The retained raw PDF matches its distinct SHA-256. The visual comparison covers pages 9, 15, and 16. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Naito, Japanese technical report | The retained raw PDF matches its recorded SHA-256. The prior visual review covers all eight pages. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Naito, five-page English ePrint | Retained indexed primary text and a local website printout. Raw primary PDF and visual verification remain open. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Naito, published ICISC chapter | Retained indexed primary text through Table 21 and a local website printout. Raw primary PDF and visual verification remain open. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Kelsey–Schneier, author-hosted P17 edition | The retained raw PDF matches the visual-review SHA-256. The reviewed indexing and storage corrections have exact Lean counterexamples and corrected identities. [Hash-construction errata](HASH_CONSTRUCTION_ERRATA.md) |
| Kelsey–Kohno, P18 qualification | The reviewed edition is identified in the scope record. Raw edition verification remains open. The duplicate-parent example and whole-event result apply on their stated finite domains and laws. [P16–P18 scope receipt](benchmarks/paper-scope-p16-p18.json) |

The Wang and Naito scope verifier passed for 29 result bundles and 109 mapped declarations. The 14 recorded dispositions retain their individual edition references and mathematical bundles. The four layout or transcription observations `P20-T1` through `P20-T4` remain unresolved. The paper’s distribution and optimized-average claims retain their model boundaries. [Wang and Naito scope receipt](benchmarks/paper-scope-p19-p20.json)

The P17 evidence distinguishes the two checked mathematical corrections `P17-E1` and `P17-E2` from the interpretation of the intended indexing convention. The P18 duplicate-parent item is a reliability qualification. [P17 exact-name audit](benchmarks/collision-paper-errata-source-checkpoint.json) · [P16–P18 scope receipt](benchmarks/paper-scope-p16-p18.json)

## Challenge-text errata

The [challenge errata ledger](CRYPTOPALS_ERRATA.md) identifies the public edition links. It supplies no pinned local snapshots of those pages, so the original wording, prose corrections, and publication history remain open for edition verification. The table records the separate mathematical evidence available for the nine substantive entries.

| Challenge | Mathematical evidence |
| --- | --- |
| 17 | The cited challenge entry proof covers the completed mathematical controller. The exact first-guess ambiguity claim still needs its own matched counterexample or declaration. [Entry receipt](benchmarks/challenge-set3-entry-math-proofs.json) |
| 28 | The local entry receipt checks padding identities. A direct match to the specific continuation claim in the erratum remains open. [Entry receipt](benchmarks/challenge-set4-entry-math-proofs.json) |
| 40 | Lean checks a counterexample in which taking the cube root on the unreduced value would give a different integer. [Arithmetic checks](../lean/ErrataArithmeticChecks.lean) |
| 41 | The canonical fixed-width multiplication proof identifies the scope on which the unit route agrees with residue multiplication. The complete challenge-text match remains open. [Residue arithmetic receipt](benchmarks/fixed-width-residue-arithmetic-proofs.json) |
| 45 | The local zero-case theorem gives an exact result on its stated verifier domain. [Entry receipt](benchmarks/challenge-set6-signature-entry-math-proofs.json) |
| 46 | Lean checks that the product of two odd integers greater than one is odd and composite. [Arithmetic checks](../lean/ErrataArithmeticChecks.lean) |
| 59 | Lean checks the denominator identity for a nonzero denominator and a rational point whose incorrectly parenthesized doubling leaves the curve. [Arithmetic checks](../lean/ErrataArithmeticChecks.lean) |
| 60 | The signed-fiber result covers the reduced Montgomery domain. Matching the broader sign claim to the two stated groups remains open. [Reduced fiber receipt](benchmarks/montgomery-reduced-fibers-proofs.json) |
| 61 | The exact positive-power period is the local base’s order, with a separate constant zero-base case. The erratum now distinguishes the full-group generator case. Lean checks a small counterexample to using the full-group order as the exact period. [Power periods](benchmarks/fixed-width-power-periods-proofs.json) · [Arithmetic checks](../lean/ErrataArithmeticChecks.lean) |

The mathematical notation entries for challenges 16 and 23, the wording entries for 57, 61, and 66, and the historical numbering note for 65 and 66 remain indexed in the challenge ledger. Their public-edition attribution remains open. [Prose and numbering entries](CRYPTOPALS_ERRATA.md#prose-and-notation-issues)
