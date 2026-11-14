# Complete Atkin degree and signed-candidate input prices

Checkpoint: 2026-11-14. **45 endpoints in three modules pass**, with a
fresh full exact-name standard-axiom query. The
[receipt](benchmarks/curve-atkin-scan-prices-source-checkpoint.json)
closes these input-price components of **R9.2b, which remains open**.

The quotient price treats C# manual long division and Python's actual
fast/long dispatch separately. It bounds each from source dimensions
before combining them. Increasing the modulus degree is not treated as
increasing a count-minus-degree loop length. Raw convolution and modular
sum heights precede reduction; construction and complete binary powers
are included. C# composition reduces after its combined product/sum,
whereas Python retains its separate modular product and modular sum.
The shared price bounds both actual schedules.

`CurveAtkinDegreeInputPrices.degreePrice(p,L,count)` bounds the entire
guarded equal-factor-degree computation. The input array count is an
explicit producer interface; the actual parent supplies `ell+2<=L+2`.
Shape and squarefree rejection, seed construction, fresh fixed-point gcd,
cache selection, every rejected order, proper-suborder checks, shrinking
trial division and terminal work remain paid. The source cap
`(ell+1).size` is bounded by `(L+1).size`. Its once-only extension count is
preserved; the bound does not rebuild the cache for every lookup or assume
a successful factorization/order. All host-dependent fees are discharged
by proved quotient-price envelopes.

The candidate price bounds the complete public traversal from `ell<=L`
and `order<=orderCap`, with the determinant unchanged. It includes raw
discriminant arithmetic, Legendre/Euler powers, companion construction,
matrix products/powers, proper-order guards, header rejection and every
copied candidate. The short binary-power loop's separate control budget
is explicitly paid. The actual parent can instantiate `orderCap=L+1`;
no successful degree/candidate or favorable sign is a price premise.

| Module | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurveAtkinQuotientInputPrices` | 8 | Both reducer policies, complete quotient powers and composition, fresh construction/seed. |
| `CurveAtkinDegreeInputPrices` | 21 | Complete guarded scan, actual cache growth, all order/proper/divisor work and parent count substitution. |
| `CurveAtkinCandidateInputPrices` | 16 | Complete signed candidate traversal, raw discriminants, Legendre/companion/matrix/proper-order work. |
| **Total** | **45** | Degree and candidate input-price components; full Atkin parent still requires its whole-target join. |

Lean 4.35.0-rc3 source checks have zero diagnostics. All 45 endpoints
passed at 3072 MiB after retained exact-source 2048 MiB memory failures.
Final source passes total 63.062 compiler seconds; the fresh full query
passed at 3072 MiB in 25.856 seconds after its 241.540-second 2048 MiB
memory failure. Development failures and their memory evidence are
retained separately. Active development time was not measured. The
receipt pins 2,671 unchanged prerequisite sources and the prior receipt
chain. All six delegated files remain unchanged and unexecuted.

```text
python -X utf8 outputs/research/mathematics/checkpoint_atkin_scan_inputs.py verify
```

No native code changed. Earlier native/allocation receipts keep their
domains. Next are whole-quotient generic target and actual Atkin parent,
then fresh exact/classical residue prices and complete per-auxiliary
composition. Global retained state remains R9.3; A6e.1/A6e.2, the R11
combined build and the full 1-66 goal remain open. This component is a
separate query, not a new combined published audit.
