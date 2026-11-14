# Complete Atkin parent and fast-observation input prices

Checkpoint: 2026-11-14. **22 endpoints in two modules pass**, with a fresh
full exact-name standard-axiom query. The
[receipt](benchmarks/curve-atkin-parent-prices-source-checkpoint.json)
closes the complete Atkin-parent and actual fast-observation input prices
within **R9.2b, which remains open**.

## Whole-quotient arithmetic and the actual eta scale

The target envelope bounds the manual quotient constant/add/subtract/
multiply/divide/power operations. It retains inverse failure and every
raw intermediate. Sparse partials include the raw falling-factor product,
both powers, coefficient embedding, products, additions and traversal
control; coefficient, row, column and exponent caps are supplied by the
checked relation producer. The same source register list is priced through
the componentwise program comparison.

The generic target uses both `s` and `12/s` as exponents. Increasing `s`
does not increase both costs, so no scale-monotonicity assumption is used.
`layoutPrice` sums the prices of the **fixed thirteen source layouts**
`s=0,...,12` at the public level cap. The existing theorem `s<=12` selects
one of these terms. This is a finite static program-template envelope,
independent of runtime values or success; it is not a maximum over curve
executions and does not execute thirteen target programs. The real `12/s`
and every repeated partial/division stay in the selected source layout.
For each layout only the auxiliary's constant payload changes with `ell`;
its bit-price monotonicity proves the level substitution.

## Complete actual parents

`CurveAtkinParentInputPrices.wholePrice` pays the independent whole-fiber
header and specialization, shape checks, fresh quotient construction,
fresh scalar inverse/constants and the entire generic target. It consumes
the relation coefficient/width bounds and the finite-layout target bound.
No selected root, supplied unit or successful target is a pricing premise.

`parentPrice` then bounds every summand of the actual
`SEAAtkinParentProgram.budget`: original curve prelude, generated relation
and specialization, complete equal-degree/cache scan, whole-fiber target,
complete signed candidate traversal and finish. Candidate order is bounded
by `L+1` and its determinant remains the original `p`. Raw signed `a,b`
remain inputs to the prelude. Rejecting boundaries and discarded work
are included.

`fastPrice` combines this result with the complete
[Elkies parent](CURVE_CHECKED_ATTEMPT_INPUT_PRICES_WORK.md) and actual
parent-boundary work. Its complete-cost theorem bounds the actual
`SEAObservationFastProgram.compute` for either host and either observation
verification/ordinary-curve policy. Its selected-auxiliary theorem consumes
the checked selector envelope and keeps the selection/native-domain premise.
The price contains only original `p,a,b` and public level/verification
settings. Fresh classical residues/exact certification are separate paid
work still required by the complete observation-step theorem.

| Module | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurveQuotientTargetInputPrices` | 13 | Full quotient sparse partials, all source registers and finite eta-scale layout bound. |
| `CurveAtkinParentInputPrices` | 9 | Complete whole target, actual Atkin parent, complete fast-observation prefix and selected join. |
| **Total** | **22** | Complete Atkin parent and fast-prefix input-price component. |

All source checks have zero diagnostics under Lean 4.35.0-rc3. All 22
endpoints passed at 3072 MiB after retained exact-source 2048 MiB memory
failures. Final source passes total 43.229 compiler seconds. The fresh
full query passed at 3072 MiB in 19.386 seconds after its 8.622-second
2048 MiB failure. Development errors and their memory evidence are
retained separately; active development time was not measured. The
receipt pins 2,674 unchanged prerequisite sources and the prior chain.

```text
python -X utf8 outputs/research/mathematics/checkpoint_atkin_parent_inputs.py verify
```

No native code changed; all six delegated files remain unchanged and
unexecuted. Earlier native/allocation evidence keeps its domains. Next are
fresh classical residue, exact certification and complete per-auxiliary
composition. Global retained state remains R9.3. A6e.1/A6e.2, R11's fresh
combined build and the complete 1-66 goal remain open. The published
combined baseline stays 8,691; this is a separate 22-name audit.
