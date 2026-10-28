# Generic quotient-adapter arithmetic

This is the pure-mathematics continuation **A6d.2e.3b.2a** of
[Elkies target construction](SEA_ELKIES_COST_WORK.md). It is in progress;
these new modules are not yet included in the published 7,436-endpoint
combined audit. The scalar-partial and scalar/tangent gates remain closed
as documented in their existing receipts.

The new boundary is the actual generic quotient arithmetic. Python uses
the monic quotient's schoolbook/degree-96 cached Newton dispatch. CSharp's
generic adapter uses ordinary polynomial division at every degree.
The common model preserves those source differences rather than silently
substituting the torsion ring's cached CSharp reducer.

The ten modules cover reduction, signed convolution/product, padded
sum, negate-then-add subtraction, constant embedding, monic construction,
checked polynomial inverse, binary powers and inverse-then-product
division. All ten have clean direct **2048 MiB** compilations, with
**95 endpoints**. Registered builds and the combined audit are the
publication gate; source compilation alone does not close this boundary.

| Module | Endpoints |
| --- | ---: |
| [Reduction](../lean/SEAQuotientReductionWork.lean) | 12 |
| [Product](../lean/SEAQuotientProductWork.lean) | 10 |
| [Sum and subtraction](../lean/SEAQuotientSumWork.lean) | 11 |
| [Constants](../lean/SEAQuotientConstantWork.lean) | 8 |
| [Construction](../lean/SEAQuotientConstructionWork.lean) | 9 |
| [Checked inverse](../lean/SEAQuotientInverseWork.lean) | 11 |
| [Exact inverse agreement](../lean/SEAQuotientInverseAgreement.lean) | 4 |
| [Binary powers](../lean/SEAQuotientPowerWork.lean) | 13 |
| [Division](../lean/SEAQuotientDivisionWork.lean) | 9 |
| [Whole operation contract](../lean/SEAQuotientArithmeticWork.lean) | 8 |

The inverse uses the existing generated Euclidean algorithm and both
literal final checks. All nonunit rejection work is retained. The loop
derives every canonical prefix and degree bound from the original monic
modulus and normalized input. Successful inverses have a polynomial
identity, which gives the correct inverse at every root in every field
extension. No irreducibility or squarefree assumption is required.
Exact inverse-array agreement is proved inside the entire quotient ring,
using the two polynomial certificates and uniqueness of reduced canonical
representatives. Equality at field-valued roots alone would be insufficient
when the quotient contains nilpotents. Both successful and rejected host
results agree.

The cache seed must be derived from the original monic input. Every
operation must preserve its reciprocal meaning and original degree/height
bounds; a successful trace or measured output is not a premise. Binary
powers must retain exponent zero's literal `[1]`, the unreduced initial
base and the unused last square.

CSharp has no reciprocal cache in this adapter. Its shared mathematical
state is unchanged ghost state, with no native cache allocation or Newton
work charged. Python's actual retained reciprocal has both its algebraic
meaning and its original degree bounds preserved. The inverse uses
ordinary polynomial Euclid independently of that reciprocal cache.

Prices use the established Schoof arithmetic/control model. They are
complete within that model, rather than native instruction counts or
wall-clock predictions. The native matrix compares actual factory values
and retained Python cache arrays against compositional schedules and an
independent polynomial reference. Existing source-pinned component receipts
check the internal arithmetic schedules. This distinction is explicit in
the new receipt; a numerical replay is not a proof of the theorem.

Before publication, finish all source modules, exact cross-language and
independent numerical checks, registered builds, the combined freshness
and axiom audit, then update all focused receipts and current gap maps.
Complete sparse tangent/quotient partials and all classic, generic and
regular target-program compositions remain the following 3b.2 tasks.
The whole target, Elkies and SEA gates remain open. This workstream makes
no protocol or cryptographic-distribution claim.
