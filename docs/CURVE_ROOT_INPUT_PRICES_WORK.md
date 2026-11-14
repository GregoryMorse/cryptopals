# Complete original-input root-prefix prices

Checkpoint: 2026-11-14. **35 endpoints in three modules pass**, including
a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-root-input-prices-source-checkpoint.json).
This closes the generated-specialization/root-prefix component of
**R9.2b, which remains open** in the [execution plan](PURE_MATH_ROUNDS.md).

## Contract

For original field `p`, raw signed coefficients `a,b`, verification and
host/order settings, and an auxiliary envelope `0<ell<=L`,
`CurveRootPrefixInputPrices.complete_cost` bounds the actual
`SEAElkiesRootPrefixWork.compute` by `rootPrefixPrice` in those inputs.
There is no relation object, measured coefficient height, successful
root, favorable auxiliary type or caller-supplied price premise.

The complete price includes original guard/discriminant/j preparation,
fresh relation generation, all specialization rows and controls, the
field-power computation, negation/addition/normalization, gcd and root
extraction. Argument failure, ordinary deferral and failed extraction
retain their paid prefixes. Both coefficient contexts, Newton orders
and host policies are covered. The successful specializer theorem
retains its prime-level and `ell<p` premises; the all-outcome root-prefix
budget does not require a successful generator or root.

Actual returned fixed polynomials have their length and coefficient-bit
envelopes derived from the executed prefix. `returned_fixed_operands`
exports length at most `L+2` and coefficient height at most `p.size`.
The earlier sharper-selector component supplies the actual selected
level envelope; this component does not repeat that analytic proof.

## Raw operands and nonmonotone division

Horner pricing uses the proved integer relation coefficient cap, saved
accumulator product and j operand before modular reduction. Increasing
the public row/count/bit envelopes increases the static source price;
each such comparison is proved rather than inferred from output size.

The long-division budget contains `count-degree`. It is **not** treated
as monotone in modulus degree. `division_bound` instead bounds the actual
iteration count by the input-width envelope and bounds the per-row degree
separately. This supplies the complete convolution/division/binary-power
price, including manual inversion and the executed final discarded square.
No new finite maximum over executions is used.

## Evidence

| Module | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurveSpecializationInputPrices` | 12 | Reduction/control/Horner/row monotonicity, actual relation width/height producers and complete generated specialization. |
| `CurveResiduePolynomialPrices` | 12 | Manual inverse, polynomial multiplication/trimming, actual division count, binary powering, fixed add/gcd and extraction. |
| `CurveRootPrefixInputPrices` | 11 | Complete original prelude, relation/fixed/root prefix prices and actual returned fixed operands. |
| **Total** | **35** | Full root-prefix component; other R9.2b branches remain open. |

Lean 4.35.0-rc3 source checks have zero diagnostics: 24 endpoints at
2048 MiB and 11 at 3072 MiB, with that source's exact-hash 2048 MiB memory
failure retained. The fresh full 35-name query passed at 2048 MiB in
17.591 seconds. Passing source checks total 55.964 compiler seconds;
development failures are separate. The receipt pins 1,905 reused
prerequisite sources and all six unchanged delegated files.

```text
python -X utf8 outputs/research/mathematics/checkpoint_root_inputs.py verify
```

No native algorithm changed. Earlier hash-matched native evidence and
the sharper selected-generator native-domain theorem retain their own
domains. This receipt is neither a whole-controller allocation proof nor
the R11 fresh combined source build. Published baseline stays 8,691.

Continue R9.2b with regular target/kernel/ODE, quotient/Frobenius/sign,
retry and remaining complete per-auxiliary prices. Global retained state
belongs to R9.3; R9.4–5 must compose both final original-input budgets.
