# P32-P36 signature and lattice scope worksheet

Current unit: **R10.4c.3/L1-L3**. This worksheet is a work record, not an
accepted five-paper receipt. The full-parameter LLL repair is already
checked in [its 78-name receipt](benchmarks/lll-parameter-full-proofs.json).
Do not rebuild its unchanged source merely to repeat that conclusion.

## Bounded domain completion P32-D1

The existing changed-domain theorem preserves the verification point;
its concrete consumer also checks the signature coordinate and that both
new points differ. Exact order of the new generator/public point must
still appear at the actual endpoint. This is a small composition of the
existing exact base-order proof and the coprime-scalar order theorem,
not a new curve-order algorithm or an assumption about random generation.

1. Prove `unit_multiple_exact_order` for any additive commutative group,
   exact point order and coprime scalar.
2. Instantiate it for the actual forged base, forged public point,
   original public point and verification point, using kernel-checked
   scalar coprimality. Derive nonidentity and the actual signature domain.
3. Source-check the new module, refresh the four previously unregistered
   signature/readout source files, and query every selected older literal
   name that lacks a previous exact-name receipt.

The bounded composition allowance is **0.15-0.3 focused hours inside the
existing R10.4c.3 allowance of 0.25-1 hour**: point-order completion was
already an explicit required statement of that card. If that dependency
route fails or reveals new mathematics, register a separate repair and
reforecast before accepting the scope. Source existence alone is not
source/name evidence. No gate closes until the final checks pass.

## Bounded all-residue completion P32-D2

The old replacement-private-exponent theorem proves a roundtrip for the
copied message on its local nonzero-period premises. To certify a valid
private key, complete the general all-residue statement, including zero
divisors. Reuse `RSAProductPrime.prime_period`, which already proves the
prime-field result for zero as well as nonzero residues. Transfer it to
any common multiple of the two predecessor orders, combine the two
congruences, and use the computed inverse modulo their lcm. Instantiate
the complete manual modular-power roundtrip at the actual replacement key.

This is another **0.15-0.3-hour bounded composition inside the existing
0.25-1-hour point-order/private-key/readout card**. Its five exact names
need source and axiom checking before the P32 validity row can close.
No suitable-prime search law follows from the deterministic key theorem.

## Required scope and boundaries

| Paper | Required mathematical subset | Exact boundary to preserve |
| --- | --- | --- |
| P32 | Changed-domain verification and exact point orders; local RSA exponent transfer, valid private exponent, complete smooth-order/CRT mathematics and checked concrete arithmetic. | Parameter search requires its own admitted finite domain/law; a verifying key is not a bound on random suitable-prime discovery. |
| P33 | Hidden-number equations as context for the actual nonce relation. | The original Diffie-Hellman MSB oracle theorem is not transferred to this nonce experiment. |
| P34 | Actual nonce equation, scaled host basis and witness signs; total reduction and checked oriented readout. | Fixed numerical execution, a sufficient separated domain and a fresh-data recovery claim are different results. |
| P35 | Audit the hypotheses and algorithm of the theoretical partial-nonce success result before transfer. | Its independent sampling, hash condition, asymptotic parameters and alternative CVP oracle do not give our twenty-signature finite guarantee. No new theorem from that paper is currently transferred. |
| P36 | Exact rational arithmetic, Gram-Schmidt, integer lattice updates, reduction control, total execution, parameter-dependent quality and supported complexity. | Full parameter theory uses 1/4 < delta < 1. Complete degree-eleven bit work is the existing default-parameter model. Rational-polynomial factorization is a separate application. |

## Immediate evidence work

Primary copies are read only in a dedicated temporary PDF directory.
Retain URLs, hashes, reviewed pages/formulas, version distinctions and
interpretation in the primary-review JSON, then remove those temporary
PDF/text/render copies after the review. Keep all proof checks and final
mapping evidence. No native protocol runner or protected draft is used.

The fixed first-vector direction gap is already disproved by the shorter
nuisance vector. Reuse that obstruction; do not assume it away. The actual
fixture uses its checked row-one result and a canonical prime-order public
check. Wider-domain readout retains its explicit finite separation certificate.
