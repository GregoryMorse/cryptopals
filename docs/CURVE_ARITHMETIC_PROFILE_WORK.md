# Original-input arithmetic size profile: partial R10.1 checkpoint

The [receipt](benchmarks/curve-arithmetic-profile-source-checkpoint.json)
passes **44 exact theorem names in four modules**, with a fresh
standard-axiom query. The definition-only expression engine also passes
source compilation. This completes the size-profile checkpoint E1, not
complete primitive coverage, R10.1, either complete-price bound or A6e.2.

| Source module | Checked mathematical contract |
| --- | --- |
| `CurveArithmeticExpressionRules` | Majorant transport, remainder/minimum/square-root bounds, product/sum/power bit widths, division/subtraction/remainder widths and dependent branches. |
| `CurveArithmeticSizeProfile` | Seven original size coordinates, a positive uniform radius, every coordinate bounded by that radius, signed coefficient widths, raw/default matching policy and canonical specialization. |
| `CurveArithmeticBitRelations` | Minimum/maximum/successor/predecessor and conditional widths; signed negation, product, sum and difference widths. |
| `CurveArithmeticOriginalSizeProfile` | Identities with the actual original-entry height, matching value and effective limit; original-entry and canonical profile bounds. |

The radius retains field bits, signed coefficient height, verification
terms, effective matching limit, raw matching-input width, admission rounds
and sampler cap. In particular, a rejected negative supplied limit still
has its raw signed width. No field value is replaced by its bit length,
and no observed successful run supplies a parameter.

For coefficients whose absolute-value bit widths are at most the field
width `n`, with default matching, the radius is exactly
`n^2 + 2*n + verification + rounds + cap + 5`. It is bounded by
`(verification + rounds + cap + 5)*(n+1)^2`. These statements retain the
configuration variables; they do not hide arbitrary growing limits in an
asymptotic claim depending on `n` alone.

All five retained source compilations have zero diagnostics. They total
85.796 compiler seconds: 37 theorem endpoints and the definition-only
engine at 2048 MiB; seven original-entry bridge endpoints at 3072 MiB
after the retained exact-source 2048 MiB memory failure. The fresh 44-name
query passes at 3072 MiB in 95.284 seconds with standard axioms only.
Active development time was not measured. The query starts above 2048
using the pinned unchanged import baseline and closure-containment
evidence; this is **baseline reuse**, not an exact-target 2048 MiB attempt.
All prerequisite source hashes match the earlier control and complete R9
receipts. No fresh combined source rebuild is claimed.

The expression engine emits ordinary kernel-checked proof terms with
closed numeral majorant constants. Its successful compilation establishes
that the definition is accepted; it does not certify an application that
failed to compile. `CurveArithmeticClassicalEnvelope` remains an excluded
draft after a recursion-limit failure and contributes no accepted theorem
names. E2 must establish the complete classical bound; E3 the complete SEA
bound; E4 the semantic primitive/producer mapping. F then audits the full
R10.1 model. See the [ordered work cards](PURE_MATH_ROUNDS.md).

No Python/C# source changed or native challenge code ran. The six delegated
file hashes remain pinned and unchanged. The published combined baseline
stays 8,691; R11 owns the fresh combined build. The complete 1-66 goal
remains active.

Verify this component without importing challenge code:

```text
python -X utf8 outputs/research/mathematics/checkpoint_arithmetic_profile.py verify
```
