# Generic quotient-adapter arithmetic

This is the pure-mathematics continuation **A6d.2e.3b.2a** of
[Elkies target construction](SEA_ELKIES_COST_WORK.md). This boundary is
closed in **95 endpoints across ten modules**. The combined audit passes
**7,598 exact endpoints**, standard axioms only, retaining every preceding
name. All new source/audit/query modules pass at **2048 MiB**. There are
**3,029 local source/audit modules**, **3,036 main pins** and **76 current
focused receipts**. See [the proof receipt](benchmarks/sea-quotient-arithmetic-proofs.json).
The scalar-partial and scalar/tangent gates remain closed.

The new boundary is the actual generic quotient arithmetic. Python uses
the monic quotient's schoolbook/degree-96 cached Newton dispatch. CSharp's
generic adapter uses ordinary polynomial division at every degree.
The common model preserves those source differences rather than silently
substituting the torsion ring's cached CSharp reducer.

The ten modules cover reduction, signed convolution/product, padded
sum, negate-then-add subtraction, constant embedding, monic construction,
checked polynomial inverse, binary powers and inverse-then-product
division. All ten have clean direct **2048 MiB** compilations, with
**95 endpoints**. Registered builds, combined freshness and axiom queries,
all 12 audit-configuration tests and owned lint/format checks pass.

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

The universal operation contract assumes a prime field, a positive-degree
monic modulus with canonical coefficients, and canonical operands of
degree below that modulus. Constant arguments are arbitrary signed
integers; power exponents are nonnegative. The constructor and preceding
operations establish and preserve these domains. Cache correctness is
derived from the original seed and preserved by each operation.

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

The [native receipt](benchmarks/sea-quotient-arithmetic-checks.json) passes
102 scenarios and 2,928 calls per host, including 410 rejected calls.
Each host constructs 102 adapters and models 2,566 products, 1,302 power
rounds, 1,140 inverse attempts and 9,824 Euclidean rows. Generated work is
13,818,980,046 for Python and 13,165,973,141 for CSharp, below respective
original-input allowances 2,916,888,356,801,652 and 1,051,037,132,438,280.
These include constructor and failed-call costs; they use mathematical
arithmetic/control units. Receipt bytes are stable on replay.
The matrix covers characteristics 2/101/257, selected degrees from 1 to
128 with explicit 63/64 and 95/96/97 boundaries, dense and repeated-factor
inputs, positive 502-bit and negative 1001-bit constants, zero exponents,
nonunits and post-failure reuse. The full checker now invokes this matrix.
Complete sparse tangent/quotient partials **3b.2b** are now closed in
[67 endpoints](SEA_SPARSE_PARTIAL_WORK.md). All classic, generic and regular
target-program compositions are next **3b.2c**.
The whole target, Elkies and SEA gates remain open. This workstream makes
no protocol or cryptographic-distribution claim.
