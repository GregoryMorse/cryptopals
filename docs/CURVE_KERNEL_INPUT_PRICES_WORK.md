# Original-input coefficient, kernel and Vélu prices

Checkpoint: 2026-11-14. **70 endpoints in five modules pass**, including
a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-kernel-input-prices-source-checkpoint.json).
This closes the kernel/ODE/Vélu component within **R9.2b, which remains
open** in the [execution plan](PURE_MATH_ROUNDS.md).

## Original parameters and actual callers

Put `n=p.size`, `H=max(n,max(a.natAbs.size,b.natAbs.size))+1` and let `B`
be the checked envelope on the actually selected auxiliary. The complete
constructor price is

`SEAKernelConstructionPrograms.budget(p,H,B)`.

It contains the actual header and degree computation, both checked
coefficient calls, direct and ODE streams and their comparison,
logarithm/exponential composition, retained power buffers, descending
residual extraction, zero/degree checks and copies. All size arguments
are original inputs or proved auxiliary/degree envelopes. There is no
measured coefficient height, supplied kernel, successful trial or free
callback in this price.

`CurveKernelOriginalInputBounds` derives the raw `a,b` bounds from `H`.
The target-coordinate bounds follow from source canonicality, and
`proposal_supplies_cost` supplies that canonicality from the actual
returned regular proposal. Selected-controller joins use the actual
generated list and the sharper bound `B=16384+16*p.size`. Returned
kernels have length at most `degree(B)+1` and coefficient height at
most `p.size`, derived from the actual constructor return.

The complete constructor price covers failed prefixes and does not
assume a valid kernel is returned. The regular-proposal supplier retains
its original prime-level and `ell<p` domain. Neither a successful kernel
nor a favorable auxiliary type is assumed to bound the constructor cost.
The original signed curve coefficients are not assumed canonical.

## Raw arithmetic and separate Vélu work

The coefficient program proof propagates every saved register's height
and price through the source's literal arithmetic schedule. Both input
slots are compared before each primitive. This is stronger than replacing
an unreduced operand by the bit size of its later canonical output.
Those comparisons feed the direct/ODE, log/exp and kernel construction
prices, including allocation, counters and comparison/rejection work.

Vélu is a separate executed helper. Its price is

`SEAVeluTargetCheck.budget(p,H,n,n,degree(B)+1)`.

The actual constructor supplies its kernel length/coefficient envelopes;
the regular target supplies coordinate canonicality. The 39-instruction
Newton/Vélu schedule has proved raw-register propagation and complete
price comparison. Header rejection, normalized coefficient reads,
preparation and target comparison remain paid. No constructor/Vélu cache
sharing is invented.

## Source and evidence inventory

| Module | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurveCoefficientProgramPrices` | 11 | Saved-register update/propagation and literal scalar coefficient programs, including manual inverse input prices. |
| `CurveCoefficientInputPrices` | 20 | Raw pair/triple sums, direct and ODE rows, buffers/comparison, both complete coefficient routes and kernel coefficient inputs. |
| `CurveKernelSeriesInputPrices` | 18 | Complete log/exp, multiply, retained power, residual/extraction/check and constructor prices, with monotone derived degree/precision. |
| `CurveKernelOriginalInputBounds` | 8 | Original raw-height and actual target/constructor/selected-controller joins. |
| `CurveVeluInputPrices` | 13 | Every saved Vélu register, preparation/header/validation/comparison and the separately executed original-input complete cost. |
| **Total** | **70** | Kernel/ODE/Vélu component; R9.2b remains open. |

Lean 4.35.0-rc3 source checks cover 49 endpoints at 2048 MiB and 21 at
3072 MiB, each larger-cap source retaining its exact-hash 2048 MiB memory
failure. Passing source checks total 147.429 compiler seconds;
development failures and compiler waits are recorded separately from
unmeasured historical active development. No native algorithm changed.
Protected delegated sources have not been compiled/imported or edited.
The fresh full 70-name query passed at 3072 MiB in 26.265 seconds after
its retained exact-hash 42.926-second 2048 MiB memory failure. The receipt
pins 2,645 prerequisite sources reused by hash and the prior receipt chain;
these prerequisites are not claimed as a fresh source rebuild.

Verify the component with:

```text
python -X utf8 outputs/research/mathematics/checkpoint_kernel_inputs.py verify
```

The [preceding root-prefix component](CURVE_ROOT_INPUT_PRICES_WORK.md)
has its own 35-name receipt. These component queries are not a fresh
combined source build; R11 owns that gate. The published combined
baseline remains 8,691. The earlier generator native allocation domain
retains its explicit premises; this is not a proof that every complete
controller allocation fits.

Next in R9.2b: regular scalar/jet target prices, quotient/Frobenius/sign,
recursive retry envelopes, complete per-auxiliary attempt/residue sums
and the final named global-state leaves exported to R9.3. Whole SEA,
A6e.1/A6e.2 and the 1–66 goal remain open.
