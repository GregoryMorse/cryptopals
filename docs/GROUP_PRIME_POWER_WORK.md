# P26 repair: general prime-power digit lifting

Status: **D1-D3 checked; D4 open** inside **R10.4c.1/C1**.
The existing square-free helper and general projected-search/LCM route
remain valid. They do not implement the digit-lifting optimization in
Pohlig–Hellman sections III–IV. This repair supplements both routes.

For a commutative group element `g` of exact positive order `N`, radix
`q>=2` and `q^e | N`, compute `x mod q^e` from `h=g^x`. The unknown `x`
is a correctness witness only; it must not be an input to the program.
At step `k`, the computed prefix is `x mod q^k`. Prove

```text
(h / g^prefix)^(N/q^(k+1)) = (g^(N/q))^((x/q^k) mod q).
```

The same order-`q` base is used for every digit. A complete finite baby-step/
giant-step search computes the digit, and the program updates
`prefix += digit*q^k`. Existing exact-order projection, first-insert BSGS
and manual generalized CRT proofs are reused. The result covers every
exponent and includes exponent-zero/trivial-order and rejection branches.
The theorem works for any radix at least two; prime factors give the
paper's specialization. A valid factorization is an explicit mathematical
input, independently certifiable by the existing primality/order machinery.

Execute these bounded repair packages in order:

1. **D1, digit invariant.** Prove the natural-number digit/remainder and
   quotient identities, group cancellation, projected order and exact
   order-`q` digit equation. Kernel-check general theorems, not fixtures.
2. **D2, bounded lifting loop.** Define the actual finite loop using only
   `g,h,N,q,e` and its computed prefix. Prove every reached digit, complete
   return, range/projected-power guard and finite work. Distinguish BSGS
   iteration/table units from exponentiation/inversion and physical time.
3. **D3, reconstruction and matching arithmetic routes.** Collect computed
   prime-power residues, compose the manual generalized CRT with its exact
   LCM/range/final-power guards, and prove the complete result. Preserve
   old square-free/reference routes; provide matching manual Python/C#
   arithmetic variants and isolated mathematical parity checks. Protocol,
   oracle, global challenge runners and protected drafts remain excluded.
4. **D4, scope acceptance.** Join the new source/name/standard-axiom evidence
   with P25/P27/P31 interval, coordinate and sign results before accepting
   the four-paper unit. Do not close the gate by restating this omission.

## Checked component

Three source modules and an exact 21-name standard-axiom query pass in
Lean 4.35.0-rc3: `GroupPrimePowerDigits`, `GroupPrimePowerLifting` and
`GroupPrimePowerReconstruction`. The general loop computes every digit
from the target; the unknown exponent is only a theorem witness. CRT
reconstruction covers overlapping factors, exponent zero and the trivial
order. Accepted returns are sound even without the completeness promises.
On the exact-order/factor-coverage domain the complete computation always
returns the unique canonical exponent, so its whole failure event is empty.

The source counts at most `sum(e * 2 * ceilingWidth(q))` BSGS table/probe
iterations on admitted inputs, or `sum(e * (2 * ceilingWidth(q) + 1))`
on all attempts. These are not bounds on every modular multiplication,
exponentiation, inverse, CRT operation, physical CPU time or native AST.

Matching Python/C# arithmetic has both manual and efficient reference
routes. Independently enumerated finite groups check 12,560 full
reconstructions and 24,912 local residues per language over 6,280 cases;
invalid controls, signed inputs, overlapping/composite factors and the
C# final-probe overflow boundary also pass. The manual Python check denies
the native `pow`, `gcd` and `isqrt` helpers. Existing square-free helpers
now propagate manual CRT selection; C# BSGS uses an unbounded candidate
integer at the final probe. The isolated harness compiled two arithmetic
sources only and was removed after verification. No global challenge or
protected draft was built.

The [proof component receipt](benchmarks/group-prime-power-proofs.json)
pins final sources, the exact axiom query, arithmetic evidence and retained
development failures. Preferential 2 GiB and 3 GiB attempts exhausted their
OS job caps; retained records justify 3 GiB for the digit core and 4 GiB for
the loop, reconstruction and audit. Internal Lean allocation remains 2 GiB.
Their final compiler times are 9.550, 18.047, 16.751 and 16.517 seconds;
these are compiler measurements, not a focused-work estimate.

Verify without rebuilding unchanged sources:

```text
python -X utf8 outputs/research/mathematics/checkpoint_group_prime_power.py verify
```

D4 still requires the complete P25/P26/P27/P31 result-to-theorem and
exceptional-domain map. This component does not accept that four-paper
unit, decrement the 28 pending units or change the published 8,691 baseline.

Additional focused-work allowance: **1–2 hours plus build waits**. This is
a low-confidence repair allowance, not measured effort or a deadline.
It raises the current unit from 0.25–0.75 to 1.25–2.75 hours and the
remaining schedule from 5.5–12 to **6.5–14 hours**, with no new round or
work unit. Retire the reserve only after this unit's full acceptance.
Reprice an evidenced additional obligation explicitly.

Use one compiler and Lean 4.35.0-rc3. Prefer a 2 GiB OS cap; retain exact
failures or contained-import evidence before larger caps. Never edit live
sources/imports. Commit coherent checked packages promptly and continue
the same frontier through context boundaries.
