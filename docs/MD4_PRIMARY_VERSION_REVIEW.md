# Wang/Naito primary-version comparison

**W4/W5 are accepted on the stated mathematical domains** in the
[P19-P20 scope receipt](benchmarks/paper-scope-p19-p20.json).
The [scope map](PAPER_SCOPE_P19_P20_WORK.md) joins 29 result bundles,
109 selected exact endpoints and twelve component receipts whose checked
name union is 2,817. The primary evidence below retains its original
review modes and limits. No fresh joined query or full build is claimed.

## Version identities and review limits

| Version | Identity and evidence | Required mathematical content |
| --- | --- | --- |
| Wang, EUROCRYPT 2005, earlier mirror copy | 18 pages; historical raw SHA-256 `351741d8a4f46a4779b7c46b6a10788ffe3cc1d8ecc42f7aa814c86dfa98dbbb`. The retained review and Table 6 transcription are in `md4-primary-review-evidence.json`; this is historical evidence, not a new download. | MD4 definition, differential notation, single-/multistep modification, differential and sufficient-condition tables; RIPEMD and weak-message second preimages are outside the adopted challenge scope. |
| Wang, current cached copy | 18 pages; `tmp/pdfs/wang-md4-eurocrypt2005.pdf`, SHA-256 `0503deca6781d3d4d5e8bb4e958737c70b1036b676e9b4a3e5bf4f524a6a59d4`. Pages 9, 15 and 16 are newly visually compared with the earlier review. | Table 2 retains the erroneous d3/m9 shift 11, Table 5 has the correct 7, and Table 6 agrees with the retained 122-condition transcription, including a3,22=1. The byte-distinct PDFs are not silently treated as one hash. |
| Naito, five-page English ePrint 2005/151 | [Primary text](https://eprint.iacr.org/2005/151.pdf), all five pages available as indexed PDF text. Raw download returns 403 and screenshots are unavailable. The old three-page local file is a website printout. | Sections 2.1-2.3, Tables 1-5: two missing conditions, interference/fallback analysis, round-three summary and example words. It does not contain the detailed shortcut table. |
| Naito, Japanese technical report | [Primary record](https://ipsj.ixsq.nii.ac.jp/records/44758), printed pp. 357-364; eight-page cached PDF SHA-256 `7f4876cb00892ab9494a622f8cdb71d8b10be89ccc8013f4e8dfa93e065948f4`. All pages were visually reviewed in the retained cached-primary evidence. | Sections 2-6, combined modifier Table 1, correction Tables 2-6, shortcut Table 7 and worked Table 8. |
| Naito, ICISC 2005 chapter, published 2006 | [Publisher identity](https://doi.org/10.1007/11734727_12), LNCS 3935, pp. 129-145. The complete chapter text is available in the indexed primary proceedings copy; fresh raw bytes and visual pages are unavailable. The old 13-page local file is a website printout. | Sections 2-7 and **Tables 1-21**, including the final c6,32 recipe. Do not omit Table 21 or treat the five-page summary as the full chapter. |

The indexed primary proceedings copy is the complete published work,
not commentary about it. Its retrieval URL is recorded in the working
evidence JSON. Neither an indexed text comparison nor a website printout
supplies a nonexistent raw-PDF hash or a visual review.

## Cross-version mathematical checklist

| Mathematical content | English summary | Japanese report | Published chapter |
| --- | --- | --- | --- |
| Missing a6,30=0 and b4,32=c4,32 | 2.1, Tables 1-2 | 4.2, Tables 5-6 | 4.2, Tables 5-6 |
| d5,19 / c5,26 interference, inverse-m6 fallback, 7/8 model | 2.2, Tables 3-4 | 4.1, Table 2 and combined Table 1 | 4.1, Tables 1-2 and appendix Table 12 |
| c5,32 / c6,32 interference, 3/4 model and carry-based replacement | 2.2 | 4.1, Table 3 | 4.1, Table 3 and appendix Tables 15, 21 |
| c5,29 breaks d2,20=a2,20; replace through m14 | 2.2 | 4.1, Table 4 | 4.1, Table 4 and appendix Table 13 |
| Historical 21/1024 fair-bit calculation | 3 | 4.3 | 4.3 |
| Shortcut masks and preservation guards | 2.3 summary only | 5, Table 7 | 5, Table 7 |
| Initial candidate plus related 19-bit search | 2.3 summary only | 5.2 | 5.2, pp. 139-140 |
| Three expected additional modifications | Headline average only | 5.2 / work analysis | 5.2; initial candidate is separate |
| Nominal 48+26+13+24 plus unspecified overhead | Headline bound only | 6, p. 364 | 6, pp. 140-141 |
| Worked starting words and collision pair | Table 5 | Table 8 | Table 8 |
| Complete modifier recipes | Summary and two examples | Combined Table 1 plus replacements | Appendix Tables 9-21 |

The appendix must map every recipe group separately: a5; special d5,19;
the other d5 positions; c5,26/27; c5,29; c5,30; c5,31 and carry into c5,32;
b5,29/32; b5,30; a6,29/30/32; d6,29; low c6,29/30; and high c6,32.
The implementation's added a5 shields are modification preconditions,
separate from the corrected 124-condition collision implication.

One-hot symbols and bit indices must be interpreted using each paper's
notation. In particular, the chapter's `1_i` denotes a word whose ith bit
is set; a text extractor may display its subscript as an exponent. Such
rendering is not evidence of an arithmetic error. Paper positions and
zero-based machine masks must be compared after translation.

## Confirmed mathematics and unresolved transcription questions

The current Wang copy confirms the already proved rotation error.
The Japanese third-round constant error is visually confirmed. The
published chapter's indexed primary text also gives `0x10325476` for
round three in section 2, printed page 131; the same checked constant
counterexamples apply, while a fresh visual check remains unavailable.
The short English summary does not give that MD4 constant. Its section
2.2 b2/b1 prose conflict remains separately demonstrated by the Boolean
selector theorem; the corresponding published discussion uses b1.

Some chapter extraction details need conservative treatment: Table 7's
last shield loses an index component, Table 11's displayed target list
looks inconsistent with the path, the section 4.1 discussion repeatedly
extracts d6,26, and the displayed Table 8 state has reversed per-word
hexadecimal nibbles plus an apparent heading digit. These are **pending
source-layout/transcription questions**, not newly confirmed print errors.
The source proofs use the actual choice-function shield, correct target
positions and checked compression/full-digest words.

The published section 5.2 explicitly presents the quarter-success rate
as an experimental assumption and then extends it to multi-bit changes.
The [conditional law proofs](MD4_PAPER_LAWS_WORK.md) state the stronger
history-wise contraction needed for the displayed repetition bound. They
do not infer it from marginal quarter-success observations.

## Checked W4/W5 acceptance

1. The scope receipt attaches exact declaration blocks and checked receipt
   references to every recipe family, correction, example and law, with
   its guard/domain. Its published-chapter map covers Tables 1-21.
2. Fourteen dispositions separate confirmed local errors, author-reported
   corrections, four unresolved extraction questions and two explicit model
   limitations. Unavailable English visual checks remain unavailable.
3. The corrected 124-condition theorem, complete source/cost receipt and
   conditional trial/expectation laws pass. W4/W5 close this scoped unit;
   actual sampling laws and optimized averages are not promoted to theorems.

The receipt's input/output correspondence uses the explicit
`sourceProgram initial = some prepared` result. Unlinked existential
stage-witness statements alone are not counted as source reachability.
Every selected declaration is recorded with its entire type and proof
block, preventing a `let :=` inside a type from truncating the statement.

The new Wang review renders are removed after inspection. Their hashes,
reviewed pages and observations remain in the working evidence; the
preexisting PDFs, text caches and earlier review evidence are preserved.
