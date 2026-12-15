# Complete 43-paper mathematical scope ledger

> **Live verdict (2026-12-15)** · 64/66 scoped Lean results accepted. **F07-B2 accepted** for the [47 and 48 Python experiments](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) at 95% simultaneous confidence. The [workspace proof](PADDING_47_48_SOURCE_MAP.md#simultaneous-storage-at-each-controller-prefix) covers every controller prefix in a fixed layout. Intermediate evaluation coverage, host proofs and final receipts remain open. The full release is OPEN with 10 work units in 9 gates, none deferred. F22/F23/F27 cover papers, curves and hosts. Challenge 56 assumes `H_RC4`. Challenge 66 assumes uniform raw words and an ideal fault-output function. [Live status](CURRENT_STATUS.md#snapshot-what-remains) · [machine ledger](LIVE_CLOSURE_LEDGER.json) · registered proof cutoff `e03362f7`.
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

## Current source comparison

The [comparison with the historical map](benchmarks/paper-source-updates.json) verifies all 3,749 source identities at the historical revision, including mixed line endings. Six project files changed. Across 728 directly cited files the checker reconciles 5,737 references to 5,507 distinct names. Five mapped proofs changed while retaining their statement text. Lean checked three shared-expression rewrites against their original definitions by reflexivity. The older conditional 1/512 premise for Challenge 66 remains a separate statement. The [accepted numeric theorem](benchmarks/fault66-scalar-domain-proofs.json) uses the explicit finite source model.

The 30 affected clauses reference 1,019 distinct names. All 94 affected modules compiled with prebuilt dependencies. All 1,234 public names passed the axiom audit with no warnings. The largest measured compiler working set was 1,992,003,584 bytes. No compiler required a retry above `-M 2048`. All 26 curve clauses and their 423 mapped names were outside that affected group. This comparison checks the mapping and its modified inputs. The [individual scope review](PAPER_DOMAIN_REVIEW.md) replaces the inherited summaries for interpretation. The [review receipt](benchmarks/paper-domain-review.json) binds all 256 notes to the current source, including every dependency in the 3,749-file comparison. F22 still requires [edition evidence](ERRATA_EVIDENCE.md) and reconciliation on the frozen sources.

Run `python scripts/check_paper_source_updates.py verify` for the recorded comparison. Add `--local-editions` to compare the four cached documents by SHA-256 without fetching them. Use `replay` instead of `verify` to repeat the affected Lean build and audits.

## Historical scope partitions

R10.4e.1 joins exactly the four accepted scope partitions: **15+9+13+6=43**.
Its **256 result bundles** directly map **5507 distinct names**.
The complete accepted result/supporting corpus has **8421 checked names** over **3749 pinned sources**.
This is a checked receipt union, not a fresh combined source/name build.
The published baseline remains 8691 until R11.

| Paper | Required accepted subset | Bundles | Partition |
| --- | --- | ---: | --- |
| P1 | Vaudenay: CBC padding oracle | 1 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P2 | Shannon: reuse of a secret pad | 2 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P3 | Matsumoto–Nishimura: MT19937 | 5 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P4 | Merkle and Damgård: iterated hashing | 3 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P5 | Kocher: timing leakage | 4 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P6 | Diffie–Hellman | 3 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P7 | Lim–Lee: subgroup confinement | 5 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P8 | Wu: SRP | 3 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P9 | Rivest–Shamir–Adleman: RSA | 3 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P10 | Håstad: low-exponent broadcast | 3 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P11 | Bleichenbacher's 2006 signature forgery | 4 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P12 | Vaudenay: DSA/ECDSA parameter validation | 2 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P13 | Bleichenbacher 1998: complete PKCS#1 oracle | 9 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P14 | Bellare–Kilian–Rogaway: CBC-MAC | 3 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P15 | Kelsey and CRIME: compression leakage | 12 | [paper-scope-p1-p15](benchmarks/paper-scope-p1-p15.json) |
| P16 | Joux: multicollisions and cascading | 5 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P17 | Kelsey–Schneier: expandable messages | 6 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P18 | Kelsey–Kohno: herding | 8 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P19 | Wang et al.: MD4, with unrelated parts separated | 6 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P20 | Naito et al.: corrected and improved MD4 | 23 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P21 | AlFardan et al.: single-byte RC4 recovery | 15 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P22 | Sen Gupta et al.: key-length bias | 2 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P23 | Sarkar et al.: extended key-length biases | 2 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P24 | Maitra–Paul–Sen Gupta: broadcast RC4 | 1 | [paper-scope-p16-p24](benchmarks/paper-scope-p16-p24.json) |
| P25 | Pollard: kangaroos | 5 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P26 | Shanks and Pohlig–Hellman | 5 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P27 | Antipa et al.: invalid-curve validation | 5 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P28 | Schoof 1985: deterministic point counting | 7 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P29 | Schoof 1995: precise SEA source scope | 7 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P30 | Elkies: modular curves and isogenies | 8 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P30a | Newman eta-quotient modularity, with Savitt's elementary proof | 4 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P31 | Montgomery: ladders, twists and signs | 9 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P32 | Duplicate-signature key selection | 7 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P33 | Boneh–Venkatesan: hidden-number background | 1 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P34 | Howgrave-Graham–Smart: lattice signature attacks | 6 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P35 | Nguyen–Shparlinski: provable partial-nonce recovery | 1 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P36 | Lenstra–Lenstra–Lovász: basis reduction | 14 | [paper-scope-p25-p36](benchmarks/paper-scope-p25-p36.json) |
| P37 | McGrew–Viega: the GCM construction | 5 | [paper-scope-p37-p41](benchmarks/paper-scope-p37-p41.json) |
| P38 | Joux: GCM authentication failures | 5 | [paper-scope-p37-p41](benchmarks/paper-scope-p37-p41.json) |
| P39 | Ferguson: truncated GCM | 11 | [paper-scope-p37-p41](benchmarks/paper-scope-p37-p41.json) |
| P40 | Cantor–Zassenhaus and finite-field factorization | 8 | [paper-scope-p37-p41](benchmarks/paper-scope-p37-p41.json) |
| P40a | Rabin’s finite-field irreducibility criterion | 3 | [paper-scope-p37-p41](benchmarks/paper-scope-p37-p41.json) |
| P41 | Devlin–Valsorda: PARIS256 | 15 | [paper-scope-p37-p41](benchmarks/paper-scope-p37-p41.json) |

The [machine-readable ledger](benchmarks/paper-scope-all-43.json) retains each original
accepted row, exact declaration, source/hash, domain, law, cost model and interpretation boundary.
An accepted subset does not claim the entire original paper, every security reduction,
or every unrelated algorithm. In particular context/transfer rows P33/P35 retain
their original theorem-transfer limitations.

Wang/Naito condition corrections and source modifications, conditional RC4 population
laws, complete Schoof/SEA domains and supported cost exponents, sign/LLL separation,
complete GCM/factorization controllers and conditional signed-fault recovery retain
their accepted qualifications. No sampling experiment or paper mean is promoted to
an unconditional probability theorem. No required mathematical proof is delegated
as native protocol interpretation.

This gate covers paper subsets only. The exactly 66 challenge-domain/whole-failure
rows, cross-ledger errata reconciliation, A6e.2 and the fresh combined publication
remain separate required exits. The full 1-66 goal remains active.

```text
python -X utf8 outputs/research/mathematics/checkpoint_all_paper_scopes.py verify
```
