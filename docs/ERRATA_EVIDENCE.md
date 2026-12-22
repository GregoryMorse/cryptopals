# Local errata evidence

> **Live verdict (2026-12-15)** · 64/66 scoped Lean results accepted. **F07-B1 accepted** for the [mathematical resource model](PADDING_47_48_SOURCE_MAP.md#arithmetic-interruptions-and-returns). **F07-B2 accepted** for the [47 and 48 Python experiments](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) at 95% simultaneous confidence. Host correspondence and separate receipts remain open. The full release is OPEN with 9 work units in 8 gates, none deferred. F22/F23/F27 cover papers, curves and hosts. Challenge 56 assumes `H_RC4`. Challenge 66 assumes uniform raw words and an ideal fault-output function. [Live status](CURRENT_STATUS.md#snapshot-what-remains) · [machine ledger](LIVE_CLOSURE_LEDGER.json) · registered proof cutoff `e03362f7`.
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

**Current status, 2026-12-13.** [F22](CURRENT_STATUS.md#read-this-first-exact-remaining-work) remains open for the Naito English/ICISC and P18 primary editions, `P20-T1` through `P20-T4`, the public challenge wording and a final comparison against the [individual scope notes](PAPER_DOMAIN_REVIEW.md). The [archival comparison](benchmarks/paper-source-updates.json) reconciles the 14 historical inputs, 14 Wang/Naito dispositions and 67 distinct linked names. Four cached edition hashes passed the optional offline check. A byte match does not establish a reading of a table.

**F22 exit checklist:** [Live work unit](CURRENT_STATUS.md#work-units-inside-the-open-gates). A paper or challenge correction is accepted only when the cited primary edition, exact mathematical statement, corresponding Lean domain/premises and final disposition agree; otherwise retain the claim as unverified. This errata file is evidence input, not a completed final audit.

The edition checks and mathematical evidence below use the local research record. The [reconciliation receipt](benchmarks/errata-evidence-reconciliation.json) pins the editions, disposition records, and exact Lean declarations used here.

## Local edition files

On 2026-12-22, six files in the two local paper caches had a `.pdf` suffix. **Four were PDFs and two were HTML.** The [file inventory](benchmarks/edition-file-inventory.json) records the exact sizes, hashes, formats and page counts. None of the six files is tracked by Git.

| Record | Current local file | Evidence |
| --- | --- | --- |
| Wang, earlier and later copies | Two separate 18-page PDFs | Each matches its own previously recorded SHA-256. |
| Naito, Japanese report | Eight-page PDF | Matches the recorded SHA-256. |
| P17, author copy | 17-page PDF | Matches the recorded SHA-256. |
| Naito, English ePrint | 14,137 bytes of HTML | No PDF page count. The HTML hash identifies this local file only. |
| Naito, ICISC chapter | 247,087 bytes of HTML | No PDF page count. The HTML hash identifies this local file only. |
| P18 | No matching PDF in either inspected cache | Raw edition remains unverified. |

The three-page and 13-page descriptions in the [historical review](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) refer to earlier website printouts. Neither page count applies to the present HTML files. Both PDF readers agreed on the four page counts above. No pages were visually reviewed and no publication was fetched. This inventory changes no edition attribution or mathematical disposition.

## Paper editions and mathematical dispositions

| Edition | Local evidence |
| --- | --- |
| Wang, earlier EUROCRYPT mirror | The retained raw PDF matches its recorded SHA-256. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Wang, current EUROCRYPT cache | The retained raw PDF matches its distinct SHA-256. The visual comparison covers pages 9, 15, and 16. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Naito, Japanese technical report | The retained raw PDF matches its recorded SHA-256. The prior visual review covers all eight pages. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Naito, five-page English ePrint | Earlier review used indexed primary text. The [current local file](#local-edition-files) contains HTML. Raw primary PDF and visual verification remain open. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Naito, published ICISC chapter | Earlier review used indexed primary text through Table 21. The [current local file](#local-edition-files) contains HTML. Raw primary PDF and visual verification remain open. [Version comparison](MD4_PRIMARY_VERSION_REVIEW.md#version-identities-and-review-limits) |
| Kelsey–Schneier, author-hosted P17 edition | The retained raw PDF matches the visual-review SHA-256. The reviewed indexing and storage corrections have exact Lean counterexamples and corrected identities. [Hash-construction errata](HASH_CONSTRUCTION_ERRATA.md) |
| Kelsey–Kohno, P18 qualification | The reviewed edition is identified in the scope record. Raw edition verification remains open. The duplicate-parent example and whole-event result apply on their stated finite domains and laws. [P16–P18 scope receipt](benchmarks/paper-scope-p16-p18.json) |

The Wang and Naito scope verifier passed for 29 result bundles and 109 mapped declarations. The 14 recorded dispositions retain their individual edition references and mathematical bundles. The four layout or transcription observations `P20-T1` through `P20-T4` remain unresolved. The paper’s distribution and optimized-average claims retain their model boundaries. [Wang and Naito scope receipt](benchmarks/paper-scope-p19-p20.json)

The P17 evidence distinguishes the two checked mathematical corrections `P17-E1` and `P17-E2` from the interpretation of the intended indexing convention. The P18 duplicate-parent item is a reliability qualification. [P17 exact-name audit](benchmarks/collision-paper-errata-source-checkpoint.json) · [P16–P18 scope receipt](benchmarks/paper-scope-p16-p18.json)

## Challenge-text errata

The [eight new results](../lean/ErrataDomainChecks.lean) and [five supporting queries](benchmarks/errata-domain-proofs.json) address the four local questions left in the original reconciliation receipt. The proof checker replayed all 13 declarations together, including the five earlier supporting results.

The [challenge errata ledger](CRYPTOPALS_ERRATA.md) identifies the public edition links. It supplies no pinned local snapshots of those pages, so the original wording, prose corrections, and publication history remain open for edition verification. The table records the separate mathematical evidence available for the nine substantive entries.

| Challenge | Mathematical evidence |
| --- | --- |
| 17 | A length-two suffix satisfies the predicate. The existing `confirmation_iff_one` theorem gives the stronger two-test equivalence. [Predicate and theorem](../lean/Solution3_17.lean) |
| 28 | [`actual_prefix_mac_extension`](../lean/Solution4_29.lean) proves the continuation equality for the actual SHA-1 functions at the correct length. `padded_word_strict` proves that the new word is strictly longer even for an empty suffix. This does not establish a probability for guessing an unknown length. |
| 40 | Lean checks a counterexample in which taking the cube root on the unreduced value would give a different integer. [Arithmetic checks](../lean/ErrataArithmeticChecks.lean) |
| 41 | A residue has a multiplicative inverse exactly when the representative is coprime to the modulus. The prime factor of a product gives a counterexample to mere nonzero selection when the other factor exceeds one. [Unit criterion](../lean/ErrataDomainChecks.lean) |
| 45 | The local zero-case theorem gives an exact result on its stated verifier domain. [Entry receipt](benchmarks/challenge-set6-signature-entry-math-proofs.json) |
| 46 | Lean checks that the product of two odd integers greater than one is odd and composite. [Arithmetic checks](../lean/ErrataArithmeticChecks.lean) |
| 59 | Lean checks the denominator identity for a nonzero denominator and a rational point whose incorrectly parenthesized doubling leaves the curve. [Arithmetic checks](../lean/ErrataArithmeticChecks.lean) |
| 60 | For a positive period `m` and `0 <= d <= n`, reflection from `d` to `n - d` preserves the sign class modulo `m` exactly when `m` divides `n` or `2*d = n (mod m)`. This includes the equal-period case. Two examples show why different periods alone do not decide the result. The [specific sign lemmas](../lean/Solution8_60.lean) supply the concrete instance and selection conditions. |
| 61 | The exact positive-power period is the local base’s order, with a separate constant zero-base case. The erratum now distinguishes the full-group generator case. Lean checks a small counterexample to using the full-group order as the exact period. [Power periods](benchmarks/fixed-width-power-periods-proofs.json) · [Arithmetic checks](../lean/ErrataArithmeticChecks.lean) |

The mathematical notation entries for challenges 16 and 23, the wording entries for 57, 61, and 66, and the historical numbering note for 65 and 66 remain indexed in the challenge ledger. Their public-edition attribution remains open. [Prose and numbering entries](CRYPTOPALS_ERRATA.md#prose-and-notation-issues)
