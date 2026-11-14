# Original-input arithmetic profiles and classical bound: partial R10.1 checkpoint

The [receipt](benchmarks/curve-arithmetic-profile-source-checkpoint.json)
passes **48 exact theorem names in seven modules**, with a fresh
standard-axiom query. The definition-only expression engine also passes
source compilation. This completes the size-profile checkpoint E1, not
complete four-price coverage, R10.1 or A6e.2. The complete uniform classical
and signed-entry price bounds now pass; the SEA-price application remains open.

| Source module | Checked mathematical contract |
| --- | --- |
| `CurveArithmeticExpressionRules` | Majorant transport, remainder/minimum/square-root bounds, product/sum/power bit widths, division/subtraction/remainder widths and dependent branches. |
| `CurveArithmeticSizeProfile` | Seven original size coordinates, a positive uniform radius, every coordinate bounded by that radius, signed coefficient widths, raw/default matching policy and canonical specialization. |
| `CurveArithmeticBitRelations` | Minimum/maximum/successor/predecessor and conditional widths; signed negation, product, sum and difference widths. |
| `CurveArithmeticOriginalSizeProfile` | Identities with the actual original-entry height, matching value and effective limit; original-entry and canonical profile bounds. |
| `CurveArithmeticLinearBridge` | Explicit propositional transport of a linear source bound into the degree-one majorant. `Nat.pow_one` must not be assumed definitional. |
| `CurveArithmeticRegisterModel` | Uniform old/written register-width envelope for every pair of lookup indices. |
| `CurveArithmeticClassicalEnvelope` | Uniform complete classical price for every host/elementary/odd policy, and its actual original signed-input price wrapper. |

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

All eight retained source compilations have zero diagnostics. They total
405.231 compiler seconds: 39 theorem endpoints and the definition-only
engine at 2048 MiB; nine endpoints at 3072 MiB. The original-entry bridge
has its retained exact-source 2048 MiB memory failure. The complete classical
source uses the pinned failed import baseline for its larger initial cap.
The fresh 48-name query passes at 3072 MiB in 11.043 seconds with standard axioms only.
Active development time was not measured. The query starts above 2048
using the pinned unchanged import baseline and closure-containment
evidence; this is **baseline reuse**, not an exact-target 2048 MiB attempt.
All prerequisite source hashes match the earlier control and complete R9
receipts. No fresh combined source rebuild is claimed.

The expression engine emits ordinary kernel-checked proof terms with
closed numeral majorant constants. The classical certificate has degree
14 and coefficient
`141833868333170326800595796773813542387041339749024956467548253125936`.
Both values are checked by `rfl` examples in the fresh audit source, in
addition to querying the two exported bound theorems. They are chosen
before all input quantifiers and are independent of observed executions.
The proof-construction trace records 1,326 nodes, 54 existing conversion
rules and 149 unfolded source definitions; those counts corroborate the
checked theorem and do not replace it.

This remains the E1-E2 component receipt. The [complete R10.1 model](CURVE_ARITHMETIC_MODEL_WORK.md)
now supersedes its unfinished-round notice: all four original-input prices,
full semantic coverage and a fresh 304-name query pass. The earlier SEA
heartbeat, signed/structural reduction and depth-limit failures are resolved;
its complete source passes at 4096 MiB after the retained 3072 MiB memory
failure. The full model receipt, rather than this partial component, closes
R10.1. End-to-end asymptotic/cardinality exports remain R10.2-R10.3.

No Python/C# source changed or native challenge code ran. The six delegated
file hashes remain pinned and unchanged. The published combined baseline
stays 8,691; R11 owns the fresh combined build. The complete 1-66 goal
remains active.

Verify this component without importing challenge code:

```text
python -X utf8 outputs/research/mathematics/checkpoint_arithmetic_profile.py verify
```
