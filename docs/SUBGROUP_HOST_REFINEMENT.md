# Challenge 57: host refinement and remaining composition

Status, 2026-10-24: row 11 remains **open**. The earlier 32-endpoint source
audit is supplemented by audited mathematical proofs of the actual manual
generalized CRT update/fold and its complete solution-set semantics.
The protocol's final-return composition and end-to-end ideal-tag probability
composition remain open; this checkpoint does not claim the whole
challenge's `2^-128` guarantee. See the
[mathematics-only checkpoint](MATHEMATICAL_GAPS.md).

## Completed source work

Both languages now use handwritten modular powers, unsigned encoding,
SHA-256, HMAC and byte comparison on the manual route. Manual CRT uses
an explicit Euclidean gcd; the efficient reference routes remain. The
result must pass its scalar range and Bob's public-key check. Generation
uses a finite candidate range. Current hosts recover the official secret,
one and `Q-1` through both routes, with identical moduli, residues and
comparison counts. See [the complete host receipt](benchmarks/subgroup57-host-routes.json).

Fourteen focused tests cover platform-crypto exclusion on the manual path,
binary encodings/tags, malformed tag exhaustion, forged-residue public
rejection and gcd parity. Two generalized CRT controls also pass through
both gcd routes, including compatible shared factors and conflicts.

| Lean source | Verified correspondence |
|---|---|
| `SubgroupSource57` — 12 endpoints | XOR/OR byte comparison equals list equality; unsigned encoding is injective; incremental multiplication visits the exact subgroup powers; the finite scan returns the first match with exact comparison count; no wrong-vs-true tag match gives the true residue; canonical modular multiplication/powers agree with the unit-group model. |
| `SubgroupPlan57` — 15 endpoints | The actual trial-divisor program computes the selected twelve-factor prefix from the published cofactor. Its 32,768-step candidate budget and counter range are proved. Product stopping is certified. The seed program accepts the first candidate within four tests, and instantiates the existing exact-order certificates. Twelve oracle queries and at most 268,069 tag comparisons suffice. |
| `SubgroupArithmetic57` — 5 endpoints | Manual Euclid computes gcd; the signed inverse loop preserves its modular invariant and computes gcd; every coprime admissible inverse returns correctly; non-coprime input rejects. No library gcd/inverse is called by the program definitions. |
| `SubgroupCrt57` — 17 endpoints | Actual manual gcd/inverse CRT update, compatible shared factors, conflict rejection, signed division/remainder agreement, canonical residues and the sequential fold's reconstruction of every common integer solution. |
| `GeneralizedCrtCorrectness` — 8 endpoints | Complete fold soundness; rejection exactly for unsatisfiable systems with positive moduli; every solution characterized modulo the computed LCM; uniqueness of the canonical representative. |

The [focused proof receipt](benchmarks/subgroup57-source-proofs.json)
checks all 32 exact endpoints with only standard foundational axioms,
after a 16-module Lake freshness check. The three new source/audit pairs
and combined query use `-M 2048`; inherited dependency caps are unchanged.

```console
python scripts/check_subgroup57_routes.py
python -m pytest tests/test_subgroup57_host.py -q
python scripts/check_subgroup57_proofs.py --refresh
```

## Exact remaining work

1. **Final source result.** The generalized CRT mathematical update and
   complete fold are now proved, including negative differences, compatible
   shared-factor branches and conflict rejection. Compose the selected coprime
   prefix, incremental residue scans, scalar range and public-key check
   into the complete host return. The preserved `SubgroupHost57.lean` draft
   remains unregistered and has not passed compilation; it is not a proof
   receipt. The [mathematical audit](benchmarks/mathematics-first-proofs.json)
   covers the manual CRT components, not this protocol composition.
2. **Total ideal-tag bound.** Use the exact wrong-vs-true candidate event,
   rather than full subgroup tag injectivity. There are 268,057 possible
   wrong comparisons. State the ideal law at the complete service
   `HMAC-SHA256(SHA256(encode(shared)), message)`, or separately account for
   KDF collisions. Distinct HMAC keys alone do not rule out a collision
   in that SHA-256 derivation. Prove actual wrong output OR no output is
   covered by this union, including a rejected final public check; then
   derive the engineering bound. No independence between comparison
   events is needed for the union bound.

These are two subgates of existing row 11, not additional queue rows.
The proof scope remains algorithmic correspondence, with no literal
AST/compiler or physical-randomness claim. Implementation correctness of
SHA-256/HMAC does not prove their cryptographic collision resistance.
