# Remaining pure mathematics

Checkpoint: 2026-10-29. This is the short execution view of
[MATHEMATICAL_GAPS.md](MATHEMATICAL_GAPS.md). The existing M01–M16 and
A1–A5 correctness results are closed for their stated domains. The
remaining work here is deterministic algebra and complete complexity
bounds. This workstream leaves the separately delegated files untouched.

| Order | Mathematical gap | Required exit |
| --- | --- | --- |
| 1 | Complete Elkies arithmetic, A6d.2e.3 | Publish the classic target/sign package; then coefficient/ODE recurrences and kernel construction; validation and signed eigenvalues; finally the complete attempt. Include every rejected branch and all discarded work. |
| 2 | Atkin arithmetic, A6d.2e.4 | Bound composition, Frobenius/gcd factor degrees, retained powers, divisor enumeration, projective matrix orders and candidate sets from original inputs. |
| 3 | SEA controller and deterministic fallback, A6d.2e.5 | Compose observation costs, balanced CRT, signs, tables, point search/matching, retries and final Schoof completion. A successful transcript is not a cost premise. |
| 4 | Auxiliary-prime and degree bounds, A6e.1 | Bound every tested candidate, division, selected prime, accumulated modulus and polynomial degree in field bit size. Account for excluded primes, skipped characteristic and both stopping policies. |
| 5 | Supported asymptotic, A6e.2 | Substitute the proved parameter bounds into complete budgets. State the classical and deterministic-fallback bounds precisely, with any faster heuristic explicit. |

The immediate work is **classic target/sign composition**, not a new
curve-cardinality correctness theorem. The published combined audit has
**7,849 endpoints**. A further **135 public endpoints in 21 modules** pass
direct source checks: sixteen core modules at 2048 MiB and five paper
bridges at 3072 MiB after measured 2048 MiB exhaustion. Registered builds
and combined axiom checks are pending. See [the current proof boundary](SEA_CLASSIC_CONTROL_WORK.md).

The complete classic control-cost theorem, exact branch witnesses,
accepted-input bounds, manual pair ordering, checked bit-length conversion,
post-root totality, and exceptional discriminant/j/sign identities pass.
Exact whole-schedule equality with both paper formulas and the actual
returned-root/sign composition also pass direct checks. The registered
build and axiom audit publish this package; they do not replace its proof.
Existing pinned native evidence covers 408 whole-source and 1,167 root
scenarios and is reused because the native sources are unchanged.

No open row is discharged merely by a numerical example, a supplied
successful run, an assumed cost callback or a favorable auxiliary-prime
type. The 2 GB cap is the default; a measured exception can be documented
when necessary.
