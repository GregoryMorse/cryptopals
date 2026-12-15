# Original-entry complexity of Schoof and SEA

> **Live verdict (2026-12-15)** · 64/66 scoped Lean results accepted. **F07-B2 accepted** for the [47 and 48 Python experiments](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) at 95% simultaneous confidence. The [workspace proof](PADDING_47_48_SOURCE_MAP.md#simultaneous-storage-at-each-controller-prefix) covers every controller prefix in a fixed layout. Intermediate evaluation coverage, host proofs and final receipts remain open. The full release is OPEN with 10 work units in 9 gates, none deferred. F22/F23/F27 cover papers, curves and hosts. Challenge 56 assumes `H_RC4`. Challenge 66 assumes uniform raw words and an ideal fault-output function. [Live status](CURRENT_STATUS.md#snapshot-what-remains) · [machine ledger](LIVE_CLOSURE_LEDGER.json) · registered proof cutoff `e03362f7`.
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

**Paired original-entry update, 2026-12-11:** [Six exact-name/standard-axiom Lean checks](benchmarks/curve-counter-paired-original-complexity-proofs.json) compose the two reports for one matching admitted prime-field curve. They prove equal exact cardinality, an explicit finite bound on the **sum** of full work and retention charges, canonical default `O(n^58)`, and supplied matching `O(n^(29d))` under stated family assumptions. This closes the missing algebraic composition of the two existing bound families. F23 remains open for its paper/domain/edge/native-source and build-forecast joins. The check used Lean `-M 4096`; physical peak was not measured, and the 2 GiB preference was exceeded.

**Edge cases.** The [eight proved orders](benchmarks/curve-edge-orders-proofs.json)
give independent expected results for 144 paired executions. The
[calculation and route matrix](CURVE_COUNTER_SOURCE_MAPPING.md#independent-cardinalities)
include the 31-bit field and the smaller period needed on the curve over
101 elements. These checks cover a finite set of inputs. The general
work bounds and the paper's conditional estimates have separate scopes.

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

## Primary-paper boundary for A6e.2

The paper exponents and the checked implementation exponents describe different
algorithms and accounting models. This attribution has been checked against the
primary texts; it does not transfer a paper's tight exponent to our source.

| Source claim | Scope in the primary text | Claim justified for this repository |
| --- | --- | --- |
| [Schoof 1985, introduction and Section 3](https://cr.yp.to/bib/1985/schoof.pdf) | Deterministic `O((log q)^9)` elementary operations for a nonsingular Weierstrass curve over a finite field of characteristic other than 2 or 3. The analysis assumes a supplied representation of the finite field and separately accounts for auxiliary primes and polynomial work. | The original Schoof source-price theorem proves the more conservative `O(n^14)` on its displayed prime-field, canonical-coefficient and bounded-setting family. It does not claim the 1985 exponent for the host. |
| [Schoof 1995, Section 5, printed pp. 233-235](https://www.numdam.org/item/JTNB_1995__7_1_219_0.pdf) | A later division-polynomial analysis gives deterministic `O((log p)^8)` for the abstract prime-field algorithm. Its auxiliary-prime argument and quadratic multiplication cost are part of that analysis. | The checked `O(n^14)` is an upper bound for the actual charged original-input route; it is neither the sharper paper bound nor evidence of an error in the paper. |
| [Schoof 1995, Sections 6-8, printed pp. 241-244](https://www.numdam.org/item/JTNB_1995__7_1_219_0.pdf) | Atkin's modular-polynomial step is polynomial but its final baby-step-giant-step search is explicitly not polynomial. The displayed `O((log p)^5)` Elkies calculation is local to a suitable split auxiliary prime with the required isogeny kernel. Sections 7-8 assume an ordinary curve with `j` different from 0 and 1728. | Neither an unconditional fast-SEA `O(n^5)` bound nor a universal useful-prime supply follows. The checked complete SEA route charges construction, failed fast attempts, candidate matching and its exact Schoof fallback; its canonical default bound is `O(n^58)` under the stated settings. |

The [small-field and auxiliary-boundary theorem](../lean/CurveCounterBoundaryCases.lean)
shows that rejected fast-kernel attempts use the paid exact observation route.
This is a route fact, separate from the primary paper's fast-case analysis.
The [paired original-entry proof](benchmarks/curve-counter-paired-original-complexity-proofs.json)
and [same-source failure proof](benchmarks/curve-entry-paired-complexity-family-proofs.json)
give the repository's supported joint `O(n^58)` and finite `2^-128`
conditional-source statements on matching admitted curves. F23 still requires
the native edge-domain/counter and physical-source review, plus a deduplicated
build forecast. No faster SEA expectation is promoted to a worst-case theorem.

**Fresh host edge check, 2026-12-12:** The [Schoof paired receipt](benchmarks/schoof-host-routes.json)
repeats default and odd-prime counting in Python and C# on five prime-field
curves, including fields 5 and 7; both hosts return identical orders and
residue traces. The [SEA paired receipt](benchmarks/sea-host-routes.json)
repeats 18 cases in each host across both relation layouts, including fields
5 and 7, a 31-bit field and zero matching budget; order and control metadata
agree. Both receipts pin the source hashes they executed. These runtime
checks support the displayed edge routes, but they do not prove source-level
equivalence to Lean counters or a physical entropy law. F23 remains open.

The [default-route edge receipt](benchmarks/sea-certified-default-edge-check.json)
also checks that both hosts reject fields 2 and 3, composite characteristic,
singular curves and negative matching budgets. On a certified field-1009 run,
both hosts reject three tampered transcripts and agree across four CLI modes.
The host's `matching_work` counts only matching operations; the Lean
`SEAOriginalComplexity.work` is a broader charged work-and-retention model.
The [source mapping](CURVE_COUNTER_SOURCE_MAPPING.md) now records both hosts'
different Schoof and SEA admission order, exact native counter scopes, C#
width limits and the prime-field/byte-source assumptions. It does not equate
diagnostic native counters with the full Lean charge. F23 still needs the
deduplicated final-build forecast and frozen-source reconciliation before its
gate can pass.

The [one-call capacity check](benchmarks/curve-native-matching-counter59-proofs.json)
and [cumulative bound](benchmarks/sea-cumulative-matching59-proofs.json)
now cover the generated matching diagnostic through collection, refinement
and the final certified pass. The [counting argument](CURVE_COUNTER_SOURCE_MAPPING.md#cumulative-matching-work)
bounds the total by 64 times the prepared point count times the limit.
The full work and retained-state bounds have separate proofs. The five new
modules passed 21 exact-name checks at Lean `-M 3072` with prebuilt dependencies.
Peak process working set was 2,496,143,360 bytes. The paired checks cover 432
host cases and all 130 SEA tests passed.

`python scripts/check_lean_components.py --memory-mib 3072 docs/benchmarks/sea-cumulative-matching59-proofs.json`

The [raw-domain proof](benchmarks/curve-paired-admission59-proofs.json)
removes separate guard hypotheses for the probability statement. It covers
the same two original-entry reports and combined work bound. The
[fixed-field argument](CURVE_COUNTER_SOURCE_MAPPING.md#simultaneous-reliability-on-a-fixed-field)
covers the default probability parameters and arbitrary supported matching
choices. Lean checked 17 exact names at `-M 4096` after a 2 GiB memory
failure. Peak process working set was 2,590,720,000 bytes.

The [joint complexity receipt](benchmarks/curve-counter-complexity-source-checkpoint.json) pins both source receipts, the exact finite and asymptotic endpoints, and the completed paper map. F23-T2 tracks the full A6e.2 reconciliation. The [tracked-source forecast](PROOF_COVERAGE.md#tracked-lean-inventory) counts 2,790 distinct modules for the paired, shared-source family, admission and cumulative-capacity audit roots. F23-T3 requires a final rerun on frozen sources.
