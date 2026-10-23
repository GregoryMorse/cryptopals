# The Elkies zero-j-partial correction

This is a correction to our eta-proposal implementation, not a claimed
erratum in Schoof's paper. It affects both Python and C#.

Let `Phi(g,j)=0`, `dg=g*Phi_g`, `dj=j*Phi_j`, and let `D` be the
normalized derivative used in the eta construction. Write `s` for the
eta exponent and `h` for the weight-two difference. The implicit relation
gives

```
s * E4 * dg * h = -12 * E6 * dj.
```

On the accepted `dj=0` branch, the nonzero `s`, `E4`, and `dg` imply
`h=0` and `Dg=0`. Differentiating the displayed identity gives

```
s * E4 * dg * Dh = -12 * E6 * Ddj
Ddj = j * Dj * Phi_jj
Dj = -j * E6 / E4
Dh = 12 * Phi_jj * (Dj)^2 / (s * dg).
```

The Ramanujan difference then supplies the target fourth-weight value

```
E4L = (E4 + 12 * Dh) / ell^2.
```

The former `E4L=E4/ell^2` shortcut is valid when `Phi_jj=0`, as for a
relation linear in `j`. A zero first derivative alone does not justify it.
Both hosts now use the general formula. Both square-root signs for the
target sixth-weight coefficient remain candidates; the actual kernel,
torsion and signed Frobenius checks select the accepted target.

The regression uses `ell=11`, `p=103`, and `y^2=x^3+3*x+12`. Its source
`j=30` and eta root `g=90` satisfy `Phi=Phi_j=0`, while `Phi_jj=98`.
The old targets `(54,6)` and `(54,97)` are replaced by `(11,20)` and
`(11,83)`. The latter has the checked low-first kernel
`[66,8,0,61,0,1]`, coordinate sum zero, and signed eigenvalue `4` modulo
11. Independently enumerating the curve gives order `110` and trace
`-6=5 mod 11`, agreeing with `4+103/4 mod 11`.

`python scripts/check_sea_zero_difference.py` checks this exact branch in
both hosts, with integer and reduced-field eta generation. It checks the
target, entire kernel, independent Velu reconstruction, division-polynomial
divisibility, both-coordinate signed Frobenius and independent point count.
It builds an isolated C# harness and preserves the live Schoof benchmark
assembly. Its [receipt](benchmarks/sea-zero-difference-host-routes.json)
pins the regression's source files. The separate
[36-execution receipt](benchmarks/sea-host-routes.json) covers complete fast
SEA runs on small and 31-bit curves after the correction.

`SEAEtaZeroDifference59.lean` proves the weighted algebra, the actual
analytic implicit identity and its derivative, the zero-difference
formula, scale covariance and the actual generated quotient's fourth
coefficient. All eleven endpoints pass fresh `-M 2048` source compilation
and foundational-only transitive axiom audits; the
[scoped receipt](benchmarks/sea-zero-difference-source-audit.json) pins the
source and audit. The manual square-root and sign-enumeration subgate is
now proved separately: all Tonelli-Shanks initialization, squaring search,
updates, termination, Euler rejection, shortcut, bounded nonresidue scan
and canonical sign have a [39-endpoint receipt](benchmarks/sea-manual-square-root-audit.json).
The exact slow-path error is bounded nonresidue exhaustion, sent to fallback.
Both B signs cover the true sixth weight under its discriminant identity,
including zero/repeated signs. Both actual host programs pass 17,398
exhaustive root/budget checks, including 3,952 deliberate exhaustions
([receipt](benchmarks/sea-square-root-host-routes.json)).
This is not the full finite-characteristic exceptional branch theorem:
identifying that actual target/discriminant after eta-root specialization,
denominator guards and controller composition remain in rounds 16–19.

For the general modular-relation differentiation and quotient context,
see [Schoof, *Counting points on elliptic curves over finite fields*,
1995](https://www.numdam.org/article/JTNB_1995__7_1_219_0.pdf), Section 7.
The second-partial correction above is our explicitly derived and checked
eta-source identity.
