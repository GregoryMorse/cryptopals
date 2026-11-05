# The whole-fiber inverse domain for fast Atkin

The finite-field eta/kernel theorem is proved when the compiled proposal's
denominator norm is nonzero. A squarefree eta fiber and an accepted
equal-factor-degree scan do not themselves supply that condition. Both
hosts now enforce the missing condition with a manual quotient-ring unit
check before returning an Atkin restriction.

Let `phi(X)` be the actual generated eta fiber at the curve's `j`, and set
`Q = F_p[X]/(phi)`. Run the literal generic eta proposal on the canonical
source curve in `Q`, with `g` equal to the quotient's `X`. Every division
uses the existing manual polynomial extended-Euclid routine. That routine
returns a reduced inverse only after checking its multiplication/division
and Bezout certificate. A nonunit rejects the whole fiber and the counting
controller takes its existing exact Schoof fallback. No root factorization,
proposed curve order or Schoof observation is used by this guard.

The source implementation is shared between field and quotient arithmetic:
[Python](../Python/Set8/sea_proposal.py) and
[C#](../CSharp/Set8/SeaProposal.cs). Their arithmetic records implement the
same finite derivative and generic-proposal circuit used by the Lean source
model. The original specialized field program remains an independent
reference, checked against the shared program before the Atkin integration.

The Lean connection is as follows:

1. [Checked expression evaluation](../lean/SEAUnitCheckedExpression59.lean)
   proves that successful unit-checked evaluation supplies every original
   inverse guard after any map to a field, and gives the original field
   value. Its checked inverse equals any inverse satisfying the product
   certificate; no particular extended-Euclid coefficient choice is assumed.
2. [The eta quotient](../lean/SEAQuotientDomain59.lean) proves that an element
   represented by `a(X)` is a unit exactly when `a` and `phi` are coprime.
   Evaluation at any geometric root of `phi` is a genuine ring map from
   `Q`, so success checks every extension-field root, including nonsplit
   factors and repeated-root fibers.
3. [The norm-domain bridge](../lean/SEAQuotientNormDomain59.lean) constructs
   the complete splitting with multiplicity. Every root passes the generic
   branch guards and hence the full recovery guards; their resultant
   product is nonzero. A zero denominator norm therefore cannot pass this
   quotient program. No supplied root labeling or symbolic norm evaluation
   is needed by the runtime check.
4. [The guarded source return](../lean/SEAUnitGuardedAtkin59.lean) combines
   this program with the actual generated rows and cached degree scan.
   `guarded_degree_retains_actual_trace` retains the original curve's trace
   from that single guarded return. It inherits the proved original/canonical
   square-or-nonsquare sign handoff and complete companion/suborder scan.

The mathematical implementation scope is algorithmic correspondence, not
Python/C# AST, compiler or machine verification. Polynomial coefficient
generation, retained residuals, field/integer row parity and serialization
are already proved separately. The quotient adapter uses the same proved
manual modular arithmetic and checked polynomial inverse operations.

The [focused source receipt](benchmarks/sea-quotient-domain-source-audit.json)
checks 13 endpoints in four pairs. Two pure ring/quotient pairs use 2 GiB;
two composed geometry pairs use 3 GiB after actual 2 GiB memory-limit exits.
The [host receipt](benchmarks/sea-quotient-domain-host-routes.json) compares
1,350 field programs and 96 quotient domains, including six fully split
accept/reject cases. The native Atkin entry points enforce the check.
Fresh [complete-count](benchmarks/sea-host-routes.json) and
[kernel-scaling](benchmarks/sea-kernel-scale-parity.json) receipts cover
36 complete fast executions and 364 scaling cases respectively.

This closes the guarded fast Atkin acceptance domain and return gate.
Exceptional finite-field Elkies target identities and the complete
counting-controller/cache/matching/CRT theorem remain separate obligations
in [the queue](REMAINING_GAPS.md).

## Complete executed parent source handoff

The [R2 source checkpoint](SEA_ATKIN_PARENT_WORK.md) now derives the
checked branch witness from the actual two constant embeddings, literal X
and 122-instruction quotient interpreter. It proves the generated stored
relation equals the integral/localized norm polynomial, identifies the
actual second specialization's modulus with the universal fiber, and
transfers executed success to the norm domain above. The original-input
parent price and accepted-return theorem include this independently
executed guard; a checked witness is not a public premise. All 155 new
endpoints pass exact-name standard-axiom checks. Controller cost and
combined publication remain separate.
