# What the Lean results guarantee

The [current ledger](CURRENT_STATUS.md#snapshot-what-remains) counts **64 scoped results**. Their [registered upper bounds](benchmarks/scoped-challenge-inventory.json) break down as follows.

| Bound on the specified bad event | Count | Interpretation |
| --- | ---: | --- |
| Zero | 53 | The bad event is empty on the stated domain or for the fixed instance. |
| Positive, strictly below `2^-128` | 3 | Challenges 24, 39 and 56 have explicit smaller upper bounds. |
| `2^-128` | 8 | The registered upper bound meets the target. Equality of the actual probability is not asserted. |
| Open | 2 | Challenges 47 and 48 have accepted statistical validation. The registered full results await resource and host proofs. |

**How to read the table.** Each row describes the mathematical experiment. In particular, zero for a ranking theorem can require a strict separation hypothesis. The theorem supplies no probability that a new input will have that separation. A guarantee that a list contains every match allows ties. A theorem about a fixed instance makes no distributional claim about another draw.

The probability target is per challenge. There is no single experiment in which all 64 results share one `2^-128` budget. A bound on a mathematical model does not itself establish a physical input distribution, a property of the operating system, or correctness of an interpreter. See [proof coverage](PROOF_COVERAGE.md#current-claim-and-theorem-inventory) for the distinction between historical evidence, checked queries and the full release build.

**F07-B2 accepted for 47 and 48, 2026-12-14.** The [fixed-message validation](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) observed zero wrong or missing messages in 128 and 64 fresh-padding trials of the Python reference exercises. The upper confidence limits on failure are **2.8409% for 47** and **5.6010% for 48**. The 95% figure describes simultaneous coverage of both limits. Stronger population guarantees are optional research. Changes to the tested sources or trial law require revalidation.

The [secondary 19-in-20 calculation](PADDING_47_48_SOURCE_MAP.md#the-19-in-20-benchmark) uses those same observations. If either exercise succeeds at most 95% of the time, the probability of zero failures in both samples is at most `(19/20)^64`, about 3.7524%. The threshold was considered after observing the results. The original confidence limits remain in force.

## Per-challenge boundaries

The middle column is the upper bound registered for the whole bad event within the row's scope. The right column highlights assumptions that change the meaning of success. Full hypotheses and source hashes are available from the inventory command below.

| ID | Bound | Domain and interpretation |
| ---: | --- | --- |
| 1 | `0` | Strict, even-length hexadecimal input. The conversion preserves all decoded bytes. |
| 2 | `0` | Both compact hexadecimal strings are valid and decode to equal lengths. |
| 3 | `0` | The byte search maximizes the score. Identifying the original key requires a strict score advantage. |
| 4 | `0` | Nonempty decoded rows. The intended line and key must strictly lead the mean-score ranking. |
| 5 | `0` | Nonempty finite key, finite data and nonnegative stream offset. |
| 6 | `0` | The retained lengths include the true one. Column winners and the final normalized candidate have the required strict score margins. |
| 7 | `0` | AES-128 key and state vectors with a finite list of complete blocks. |
| 8 | `0` | Complete blocks and valid hexadecimal. The result detects repetitions and ranks them, with no universal inference about mode. |
| 9 | `0` | Block size from 1 through 255 and any finite byte sequence, including the empty sequence. |
| 10 | `0` | AES-128, a complete IV and whole blocks. Padding is a separate operation. |
| 11 | `0` | The stipulated two-run observation law, with prefix length from 5 through 10. |
| 12 | `0` | Fixed deterministic suffix model, arbitrary suffix including the empty case, and the declared length bound on observations. |
| 13 | `0` | The stated profile grammar, sanitization and block layouts. |
| 14 | `0` | Fixed prefix and suffix with the stipulated marker and block-count observations. The alignment is derived. |
| 15 | `0` | Exact aligned padding predicate for every byte input and block size from 1 through 255. |
| 16 | `0` | Known aligned block, editable predecessor, valid framing and the specified block positions. |
| 17 | `0` | A correct Boolean validity observation, fixed key and strict padded representation. |
| 18 | `0` | Nonnegative offset and a data range within the 64-bit counter capacity. |
| 19 | `0` | Shared stream over ragged rows, correct supplied plaintext facts and strict score separation on uncovered columns. |
| 20 | `0` | Strict score separation on the common prefix. Longer tails have their own ragged-row conditions. |
| 21 | `0` | The rolling recurrence and scalar initialization agree for finite output lengths. Period and primitivity are separate questions. |
| 22 | `0` | Complete matching list on the admitted timestamp interval. A unique seed requires a unique match. |
| 23 | `0` | Exactly 624 consecutive outputs of the admitted rolling recurrence and an arbitrary finite prediction length. |
| 24 | `2001/2^256` | Complete seed list. The separate token bound uses 32 bytes, at most 2,001 possible times and uniform negative tokens conditional on the window. It does not cover the 16-byte reference profile. |
| 25 | `0` | Positive chunk cap and a complete response for each in-bounds edit under the same stream. |
| 26 | `0` | Equal-length substitutions at the same stream position with the specified surrounding bytes. |
| 27 | `0` | The specified IV relation, valid retained padding and the stated observation contract. |
| 28 | `0` | Functional byte and length framing for the prefix digest. No security property follows from functional correctness alone. |
| 29 | `0` | Observed SHA-1 state, exact verifier and true length in the finite range. Acceptable lengths may tie. |
| 30 | `0` | Corresponding MD4 observation law and little-endian framing, including an empty suffix and ties. |
| 31 | `0` | Exact positive timing increment, common baseline and exact verifier for the modeled tag length. |
| 32 | `2^-128` | The finite noise words are measurable, jointly independent and uniform. Rejection by the source sampler counts as failure. |
| 33 | `0` | Positive modulus and natural exponents. Agreement does not require prime modulus or uniform exponents. |
| 34 | `0` | Positive exponents for the zero-secret conclusion. The boundary at exponent zero has a separate result. |
| 35 | `0` | Specified congruence classes with a common generator for both observations. Candidate-set completeness and unique identification are distinct. |
| 36 | `0` | Correctly constructed parameters and honest transcript under the stated one-use verifier semantics. |
| 37 | `0` | Admitted algebraic input relation and positive exponent. The proof covers the stated mathematical transcript. |
| 38 | `0` | The finite list contains the true word and the transcript follows the model. The output retains all ties. |
| 39 | `(2^88+2^62+2^39+1)/2^222` | Certified inputs have a deterministic route. The default generated route assumes independent uniform bytes, the explicit prime-distribution estimate `PublishedThetaBound`, the specified step budget and valid input size. |
| 40 | `0` | Pairwise coprime moduli, common in-range integer and consistent widths. |
| 41 | `0` | Admitted odd primes, exponent and message ranges, and the specified public observation law. |
| 42 | `0` | The admitted prefix interval inequalities. The 1,024-bit specialization proves the required inequalities for the specified header family. |
| 43 | `0` | Canonical scalar range, signing relation, bounded positive nonce, invertibility and the stated order and observation conditions. |
| 44 | `0` | An admitted pair of records exists. The difference and scalar guards, exact group order and matching observations hold. |
| 45 | `0` | Public arithmetic guards and the stipulated generator models. Each branch has its own conclusion. |
| 46 | `0` | Admitted odd modulus and exponent, canonical message range and a correct Boolean parity observation. |
| 47 | Open | [F07-B1](PADDING_47_48_SOURCE_MAP.md#arithmetic-interruptions-and-returns) and F07-B2 accepted. Host mapping and a separate receipt remain open. [Fixed-message validation](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) gives a 2.8409% upper confidence limit for Python. On the certified key, uniform failure exceeds `2^-85`. The [success count](PADDING_47_48_SOURCE_MAP.md#what-failure-rate-follows-from-partial-outcomes) gives a ceiling just below 1 when correct nonunit results are preserved. |
| 48 | Open | [F07-B1](PADDING_47_48_SOURCE_MAP.md#arithmetic-interruptions-and-returns) and F07-B2 accepted. Host mapping and a separate receipt remain open. [Fixed-message validation](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) gives a 5.6010% upper confidence limit for Python. At the default budget with `B >= 2^72`, failure exceeds `1/294912049153`. The [ceilings](PADDING_47_48_SOURCE_MAP.md#what-failure-rate-follows-from-partial-outcomes) distinguish all residues, positive residues and units. |
| 49 | `0` | Exact block and padding views under the specified tagging laws. Application parsing and authorization are outside the algebraic claim. |
| 50 | `0` | Aligned block views and known key, with the supplied byte example checked separately. No assumption about a script runtime follows. |
| 51 | `0` | The length score satisfies `UniqueNext`, or a checked minimum/rank trace ends in a singleton. The retained 44-byte instance discharges its signal premises. |
| 52 | `0` | Finite state spaces and injective encodings. The concrete sizes yield a deterministic counting bound, including earlier levels. |
| 53 | `2^-128` | Stated finite uniform law and conditional factorization at reached contexts. The input length is a power of two in the admitted range. |
| 54 | `2^-128` | Stated finite uniform law, conditional factorization, bounded depth, valid alignment and bit length, and the specified commitment order. |
| 55 | `0` | The complete finite schedule includes a computed fallback and full verification. The separate Wang and Naito trial-rate estimates do not supply this zero. |
| 56 | `3/2^130` | Explicit unproved `H_RC4` and the product sampling law. The bound includes operational calibration rejection. An additional validation pass has a separate joint-event guarantee. |
| 57 | `2^-128` | Certified group parameters and scalar range, finite uniform input law and the stipulated per-pair bound on complete tags. |
| 58 | `2^-128` | Admitted prime-order group, certified factor orders and finite uniform law with a complete derived-tag pair bound. Comparisons may be dependent. |
| 59 | `2^-128` | Finite sample law and stated per-pair bounds for derived values and tags. The two curve-order algorithms also have separate field and resource hypotheses. |
| 60 | `2^-128` | Finite uniform laws for derived values and tags. Applying this bound to a fixed hash implementation requires an independent justification. |
| 61 | `0` | The fixed inputs and work caps of the checked example. No generated-prime population guarantee is implied. |
| 62 | `0` | The deterministic twenty-equation instance. The result gives no success rate for an arbitrary new sample. |
| 63 | `0` | The admitted finite byte domain and the exact operation-count model for the deterministic result. |
| 64 | `0` | Empty failure event in the specified observation and selector model on admitted inputs. |
| 65 | `0` | Empty modeled failure events for both observation branches, with the stated bit-work measure. |
| 66 | `2^-128` | Scalar in `[2^124, challenge60Order)` with its corresponding public point. The proof assumes independent uniform 125-bit words and the finite ideal output law. It counts sampler exhaustion, stage exhaustion and terminal failure. |

## Three bounds below the target

- **24.** There are at most 2,001 possible times. Even if outputs repeat, their union contains at most 2,001 of the `2^256` possible negative tokens. No distribution on the generator outputs is required.
- **39.** The four terms are `2^-134 + 2^-160 + 2^-183 + 2^-222`. Multiplying by `2^222` gives the numerator in the table. The sum is below `4 × 2^-134 = 2^-132`.
- **56.** The registered operational bound uses three quarters of the target under its population hypothesis. The [validation theorem](RC4_REMEDIATION.md#what-a-successful-validation-establishes) distinguishes a small probability of passing and failing jointly from a small conditional probability after a pass.

## Checking a particular row

Run `python scripts/forecast_tracked_lean.py verify --emit-plan` once for the current checkout. Then `python scripts/check_challenge_inventory.py show 39` prints the declared events, exact theorem names, axiom lists and evidence for 39. Substitute any number from 1 through 66. The [two open results](CURRENT_STATUS.md#snapshot-what-remains) intentionally lack a positive guarantee.

The comparison against the [registered inventory](benchmarks/scoped-challenge-inventory.json) checks the order, dispositions and exact rational values of these rows. Reading the right-hand column still requires mathematical review. A passing comparison does not certify external source laws or supersede the individual theorem statements.
