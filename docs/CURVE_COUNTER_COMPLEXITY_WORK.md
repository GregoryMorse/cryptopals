# Original-entry complexity of Schoof and SEA

**Live F23 status, 2026-12-11:** [Exact remaining curve-order gate](CURRENT_STATUS.md#read-this-first-exact-remaining-work) · [machine ledger](LIVE_CLOSURE_LEDGER.json). The finite and asymptotic bounds below are checked on their displayed certified domains. F23 still needs the supported A6e.2 paper/domain join, edge-input disposition, host entropy and native-counter correspondence, plus the deduplicated final-build forecast. Challenge 59's scoped result is accepted; this project-wide gate is open.

**Live closure index (2026-12-11):** [Canonical verdict and 17-unit exit table](CURRENT_STATUS.md#read-this-first-exact-remaining-work) | [machine ledger](LIVE_CLOSURE_LEDGER.json). **63 scoped Lean results accepted; 47, 48 and 66 open; 11 gates remain.** F22/F23/F27 still require substantive paper, curve and native-source work; F24-F26/F28 are inventory, premise, build and final checks. Challenge 56 assumes unproved `H_RC4`; empirical support does not remove it. Dated next/current/deferred statements below are historical checkpoints, and uncommitted drafts are not accepted evidence.

**Paired original-entry update, 2026-12-11:** [Six exact-name/standard-axiom Lean checks](benchmarks/curve-counter-paired-original-complexity-proofs.json) compose the two reports for one matching admitted prime-field curve. They prove equal exact cardinality, an explicit finite bound on the **sum** of full work and retention charges, canonical default `O(n^58)`, and supplied matching `O(n^(29d))` under stated family assumptions. This closes the missing algebraic composition of the two existing bound families. F23 remains open for its paper/domain/edge/native-source and build-forecast joins. The check used Lean `-M 4096`; physical peak was not measured, and the 2 GiB preference was exceeded.

**Same-source contract update, 2026-12-11:** [Five further audited names](benchmarks/curve-entry-paired-complexity-family-proofs.json) attach canonical default `O(n^58)` work and the finite joint bad-report `≤ 2^-128` count to the **same** original paired Schoof/SEA input-and-draw family. The default matching allowance is proved nonnegative from its definition. This is a finite independent-draw result under explicit prime, admission, width and budget premises; it is not a physical OS-entropy, native-counter, edge-domain or paper-attribution theorem. F23 remains open.

F23-T1 uses the checked arithmetic-cost theorems for the original signed-input computations. The two source verifiers passed for 28 Schoof and 24 SEA exact names. The quantities bounded below are the sum of each report’s work and retained-state charges. [Schoof source receipt](benchmarks/schoof-complexity-source-checkpoint.json) · [SEA source receipt](benchmarks/sea-complexity-source-checkpoint.json)

## Finite work on the original inputs

Let `n = p.size` and `h = max(n, a.natAbs.size, b.natAbs.size) + 4`. The coefficients `C_S` and `C_E` are the integer coefficients of the checked source-price certificates.

| Counter | Original radius | Checked bound |
| --- | --- | --- |
| Classical Schoof | `R_S = n + h + rounds + cap + 1` | `C_S * (R_S + 1)^14` |
| SEA | `R_E = n + h + verification + matching + rawWidth + rounds + cap + 1` | `C_E * (R_E + 1)^29` |

SEA uses `matching = raw.getD(n*n).toNat`. The separate `rawWidth` term is the signed magnitude bit width of the supplied matching limit, and is zero for the default. The effective matching allowance is a numeric value. Its bit width is tracked separately, including for negative inputs that the original entry rejects. [Exact size definitions](../lean/SEAComplexityInputSizes.lean)

- **Schoof.** `CurveOriginalSignedInputs.compute` charges admission, auxiliary generation, torsion and sign attempts, split and retry work, original guards, and CRT. Its bound applies to every report on the stated input domain, including rejected and exhausted inputs. [Original finite bound](../lean/SchoofOriginalComplexity.lean) · [Schoof proof map](SCHOOF_COMPLEXITY_WORK.md)
- **SEA.** `SEAOriginalGeneratedEntry.compute` charges admission, the generated auxiliary selector, relation and eta construction, kernel routes, observations and signs, matching, discarded fast work, and exact completion. The proof covers both relation layouts, both kernel routes, and both observation-verification policies. The bound applies even when every fast attempt defers. [Original finite bound](../lean/SEAOriginalComplexity.lean) · [SEA proof map](SEA_COMPLEXITY_WORK.md)

The original work theorems require a prime modulus, the stated sampler table-word shape, and the profile’s supported-input domain. Schoof’s C# width limit is `33,550,335` bits. SEA’s C# domain additionally has a `46,340`-bit limit for the default matching allowance and a `2,147,483,647` upper bound on a supplied allowance. The cardinality theorems add actual admission acceptance and describe the same report as the work theorems. Admission probability remains a separate claim. [Entry domain](../lean/CurveCounterEntryDomains.lean) · [Counter results](benchmarks/curve-count59-completion-proofs.json)

## Asymptotic specializations

| Counter and input family | Premises | Checked asymptotic bound |
| --- | --- | --- |
| Schoof, signed inputs | Family of original reports on the stated domain | `O(R_S^14)` |
| Schoof, canonical coefficients | Coefficient widths at most `n`, with uniform bounds on rounds and sampler cap | `O(n^14)` |
| SEA, signed inputs | Family of original reports on the stated domain | `O(R_E^29)` |
| SEA, canonical coefficients and default matching | Coefficient widths at most `n`, with uniform bounds on verification, rounds, and sampler cap | `O(n^58)` |
| SEA, canonical coefficients and supplied matching | Coefficient widths at most `n`. Effective matching, raw bit width, and the sum of the settings are each bounded by a specified constant times `(n+1)^d`, for `d >= 1` | `O(n^(29*d))` |

These are upper bounds in the checked arithmetic and retention model. The primary-paper comparisons retain their own arithmetic, auxiliary-prime, kernel-availability, and precomputation premises. The pending tighter implementation bounds and the full A6e.2 acceptance have separate entries. [Schoof family theorems](../lean/SchoofComplexityFamilies.lean) · [SEA family theorems](../lean/SEAComplexityFamilies.lean) · [Paper scope map](PAPER_SCOPE_ALL_43.md)

The [joint complexity receipt](benchmarks/curve-counter-complexity-source-checkpoint.json) pins both source receipts, the exact finite and asymptotic endpoints, and the completed paper map. F23-T2 tracks the full A6e.2 reconciliation. F23-T3 tracks the deduplicated final-build forecast.
