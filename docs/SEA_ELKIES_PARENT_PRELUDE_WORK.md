# Parent Elkies prelude: guards, discriminant inverse and j

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Subgate
**A6d.2e.3e.1 is source-closed in 41 endpoints across five modules**.
Each source compiles with zero diagnostics at **2048 MiB**; one aggregate
query checks every exact theorem name and permits only `propext`,
`Quot.sound` and `Classical.choice`. The
[self-contained receipt](benchmarks/sea-elkies-parent-prelude-source-checkpoint.json)
retains source hashes, individual compiler evidence, prerequisite pins,
the exact axiom sets and the aggregate query hash. The temporary query
was removed after hash/name/axiom verification; individual audit sources
remain. This is a source checkpoint, not combined Lake registration.

The parent attempt validates the auxiliary input, computes and checks the
curve discriminant, defers small characteristics, computes a manual
inverse and j, then excludes the two special j values before relation
generation. The model distinguishes argument/singular failure, ordinary
deferral, and a ready j using `Option (Option Int)`. All costs use the
established signed bit-operation charge and conservative explicit control
charges, not measured wall time or compiler/library behavior.

| Module | Endpoints | Mathematical coverage |
| --- | --- | --- |
| `SEAElkiesParentBoundaryWork` | 9 | Python's eager max comparison and C#'s short-circuit comparisons accept exactly `7<p` and `ell<p`. Complete original-input costs, exact small-characteristic prefix, nonzero precision denominators and products of such denominators. |
| `SEAElkiesParentJRawWork` | 9 | The two unreduced numerator multiplication schedules equal `6912*a^3*inverse`. Actual raw operand heights, five conservative multiplication charges, normalization, canonical output, field meaning and host agreement. |
| `SEAElkiesParentJInverseWork` | 5 | The manual inverse is executed and priced before j arithmetic. Every outcome has an original-input cost bound; nonzero prime-field input succeeds, and a returned j has the canonical field formula. No supplied inverse witness. |
| `SEAElkiesParentSpecialJWork` | 7 | Python eagerly computes the tuple's `1728%p`; C# skips it when j is zero. Exact zero prefixes, all-outcome costs, equal accepted values and canonical-field exclusion of 0 and 1728. |
| `SEAElkiesParentPreludeWork` | 11 | Complete once-only composition, all failed/deferral prefixes and total original-input bound. Curve acceptance proves the reached inverse exists. A ready result derives auxiliary primality, strict characteristic domain, field j, ellipticity and nonzero a and b. |

The composition reuses the proved field-first auxiliary validation and
actual discriminant schedule. The discriminant is normalized once and
shared with the inverse; it is not charged as a second execution. The
manual extended-Euclid inverse has its own complete cost theorem,
including rejection. Raw j operand heights are bounded before reduction,
from the original signed coefficient size and the computed inverse's
canonical size. The special-j comparison is then priced at the derived
field-size bound.

The principal statements are:

- `complete_cost`: for prime p and arbitrary ell, a and b, the complete
  prelude work is bounded solely by p, ell and the original coefficient
  bit sizes, including rejected branches.
- `returned_field`: any ready returned value equals
  `6912*a^3/(4*a^3+27*b^2)` in `ZMod p`.
- `returned_domain`: readiness derives `max(7,ell)<p`, auxiliary primality
  and exclusion of both special field j values.
- `returned_elliptic` and `returned_coefficients_nonzero`: the downstream
  regular-isogeny domain follows from the executed guards, rather than
  being supplied as independent success assumptions.

The characteristic bound makes every positive local precision index up
to `max(7,ell)` nonzero in the field, as well as any finite product of such
indices. This supports subsequent recurrence denominators; it does not
assert that arbitrary relation/derivative denominators are nonzero.
Those can fail and must be charged on the later fallback branches.

## Remaining parent mathematics

1. **3e.2:** relation generation in both integer/field routes,
   specialization, fixed-root power/gcd, linear/quadratic extraction,
   bounded manual square root, both signed roots and repeated inverse of
   two, deduplication/sorting and every rejection/fallback.
2. **3e.3:** each regular proposal, constructed kernel, separate Vélu
   tuple check, checked eigenvalue, manual inverse modulo ell and trace
   return, including failed and discarded candidates.
3. **3e.4:** the complete first-return root loop, exceptions/deferrals,
   original-input cost and actual-trace meaning for the parent attempt.

The already source-closed checked wrapper supplies the signed eigenvalue
and actual-trace theorem; its combined publication remains pending.
Neither that source result nor this prelude closes the complete parent,
Atkin, SEA controller/fallback, prime bounds or final asymptotics. There
are still five coarse mathematical gates; no additional probabilistic
assumption or protocol/recovery change is introduced here.
