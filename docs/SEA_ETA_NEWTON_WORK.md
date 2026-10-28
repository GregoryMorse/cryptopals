# Newton source-order arithmetic work

This is **A6d.2e.2c.2a**, a pure-mathematics kernel substep of the two
complete Newton loops. The parent **2c.2**, actual-input composition
**2c.3**, whole eta generator and complete SEA cost gates remain open.

## Checkpoint in progress

`SEAEtaNewtonSum` and `SEAEtaNewtonHeights` compile directly with zero
diagnostics at 2048 MiB on Lean 4.35.0-rc3. The eager division and two
array-accumulation modules are still being validated. None of this
extension is registered in the published 6,809-endpoint combined audit yet.

| Source | Intended contract |
| --- | --- |
| `SEAEtaNewtonSum` | Literal left-to-right additions, including zeros; every raw prefix, exact counts, append order and full scalar costs. |
| `SEAEtaNewtonHeights` | Original-input linear coefficient heights, product headroom for all raw totals, precision clipping and integer/composite-modulus division output heights. |
| `SEAEtaNewtonDivision` | Eager ascending divisions, actual accepted values, first failure, all prior work and no subsequent processing; integer exactness and composite-ring unit contracts. |
| `SEAEtaNewtonWrite` | Every `total[k+shift] += value` in ascending k, native-index costs, final failed test and untouched cells. |
| `SEAEtaNewtonProducts` | Increasing product order and increasing cell order, complete prepared-product accumulation costs and every complete/partial row prefix. Product generation remains a caller component. |

If positive source row j has height at most j*C, let
`K=C+precision.size+stages.size+1`. Previous coefficient row i has envelope
`1+i*K`. A j-th product has height at most
`j*C+1+(i-j)*K+precision.size`, leaving `stages.size` bits of headroom
under `i*K`. A mass bound therefore covers every unreduced sum prefix.
No intermediate or returned height is an oracle.

For a modular context, products are canonical but totals are not reduced
after every addition. The total envelope includes `modulus.size+stages.size`.
Every coefficient division pays its actual manual inverse again. Its unit
acceptance theorem supports composite rings and does not assume primality.

## Remaining ordered obligations

1. Finish and register the kernel proofs and literal native checks.
2. **2c.2b:** compose generated products, allocation, stage controls and
   eager division into both complete Newton loops. Derive integer
   acceptance from a valid norm recurrence rather than assuming a full
   accepted transcript. Preserve the different actual array lengths.
3. **2c.3:** instantiate with computed weighted sums and j basis; prove
   both returned orders and all retained positive residuals.
4. **2d:** whole-generator validation/rejection, trimming, reversal and
   metadata, then the remaining Elkies/Atkin/controller and asymptotic gates.
