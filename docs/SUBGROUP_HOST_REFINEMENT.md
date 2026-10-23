# Challenge 57: queued host refinement

Status, 2026-10-24: row 11 remains open. This source inspection prepares
the next ordered round while Challenge 56's fresh audit runs.

The existing `Solution8_57.lean` proves exact orders for the twelve selected
elements, their CRT product, bounded-secret recovery and a numerical ideal
256-bit-tag budget. The following connections are still required.

1. **Wire the manual protocol route completely.** Python's `manual=True`
   currently chooses modular exponentiation, while `exchange`,
   `tag_matches` and integer encoding still use their reference defaults.
   C#'s candidate-side MAC/encoding and comparisons also need explicit
   manual routes. Reuse the handwritten SHA-256/HMAC and unsigned encoding;
   retain the efficient implementations and check both routes.
2. **Certify the actual finite selection.** Connect trial division and the
   product stopping test to the selected factor prefix. The accepted
   candidate is two except at order three, where candidates two, three
   and four reject before five succeeds. The existing exact-order
   certificates provide finite completion witnesses for these source scans.
3. **Refine the incremental shared-value and MAC scan.** Prove the
   accumulator after `i` multiplications is the encoded subgroup power,
   with the actual first-match return and rejection branch. The existing
   scan theorem assumes tag injectivity for every pair in a subgroup.
   The stated 268,057-comparison budget instead concerns each wrong
   candidate versus the fixed true shared value. Use that weaker, precise
   no-false-match event when composing the probability bound.
4. **Compose the source CRT and final check.** Refine extended Euclid and
   the generalized CRT update to the canonical pairwise-coprime result.
   Include the scalar range/public-key verification and every reject path;
   the current `Solve` functions return the CRT candidate without that
   final public check. A rejecting verification counts as no answer.
5. **State the ideal-tag model at the correct boundary.** The source tag
   is `HMAC-SHA256(SHA256(encode(shared)), message)`. An ideal-HMAC claim
   only for distinct derived keys does not itself exclude collisions in
   the SHA-256 key derivation. Either name an ideal model for the complete
   derived-tag service, or explicitly budget the KDF and MAC collision
   events. Proving the hash implementation computes SHA-256 does not prove
   cryptographic collision resistance.

Exit evidence: complete Python/C# manual/reference recovery and boundary
checks, deliberate tie/collision/rejection controls, a finite scan/query
budget, and a focused Lean build with exact foundational-axiom audit.
The result must count wrong output and no output together under the named
ideal cryptographic model. It is algorithmic correspondence, with no
literal AST/compiler or physical entropy claim.
