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

The working modules cover reduction, signed convolution/product, padded
sum, negate-then-add subtraction, constant embedding, monic construction,
checked polynomial inverse, binary powers and inverse-then-product
division. Reduction, product, constant and inverse modules currently have
clean direct 2048 MiB compilations. The remaining source modules are being
compiled and reviewed; source compilation alone does not close this gate.

The inverse uses the existing generated Euclidean algorithm and both
literal final checks. All nonunit rejection work is retained. The loop
derives every canonical prefix and degree bound from the original monic
modulus and normalized input. Successful inverses have a polynomial
identity, which gives the correct inverse at every root in every field
extension. No irreducibility or squarefree assumption is required.

The cache seed must be derived from the original monic input. Every
operation must preserve its reciprocal meaning and original degree/height
bounds; a successful trace or measured output is not a premise. Binary
powers must retain exponent zero's literal `[1]`, the unreduced initial
base and the unused last square.

Before publication, finish all source modules, exact cross-language and
independent numerical checks, registered builds, the combined freshness
and axiom audit, then update all focused receipts and current gap maps.
Complete sparse tangent/quotient partials and all classic, generic and
regular target-program compositions remain the following 3b.2 tasks.
The whole target, Elkies and SEA gates remain open. This workstream makes
no protocol or cryptographic-distribution claim.
