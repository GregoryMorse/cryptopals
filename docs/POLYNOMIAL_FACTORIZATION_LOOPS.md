# Polynomial-factorization loop refinement

This is pure mathematical task M07 in [the ordered queue](MATHEMATICAL_GAPS.md).
Existing `GF128WordSquareFree`, `GF128WordFrobenius`, `GF128WordEDF` and
`GF128WordFullFactorization` already prove the finite factorization theory.
The remaining work identifies the optimized coefficient-list loops with
those programs; protocol, authentication and recovery behavior are separate.

| Subgate | Endpoint | State |
|---|---|---|
| M07.1 | Unique canonical coefficient lists, unit guards, congruent gcds and cached Frobenius arithmetic. | Eighteen source endpoints compile with zero diagnostics at `-M 2048`; expanded audit pending. |
| M07.2 | Actual cached DDF branches, early stopping, classified nonunit buckets and finite completion. | Next. |
| M07.3 | Fast-prefix EDF splits, complete first-match trace fallback, recursive product/irreducibility and finite work. | Open. |
| M07.4 | Yun word guards, inseparable recursion, multiplicity/order preservation and full pipeline composition. | Open. |

`PolynomialWordCanonical` proves that canonical coefficient lists have
unique polynomial meaning, including exact zero/unit tests. Modulus
congruence gives identical monic gcd lists. Division by the unit preserves
the canonical input list.

`DdfCachedArithmetic63` proves initial cache correctness, modular powering,
the complete squaring update and reduction after a modulus change. The
cached gcd equals the freshly recomputed degree bucket as a coefficient
list. The arithmetic lemma is proved for a symbolic field width and then
instantiated at 128, avoiding evaluation of a concrete squaring loop in
the proof's type-conversion work. No supplied cache correctness is assumed
for initialization; later states must derive it from these update lemmas.

These arithmetic results do not yet establish the complete optimized
controller. Generated artifacts or prior abstract factorization theorems
are not substitutes for the remaining branch and recursion proofs.
