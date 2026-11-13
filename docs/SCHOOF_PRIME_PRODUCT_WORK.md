# Quantitative auxiliary-prime product in original bit size

Checkpoint: 2026-11-13. **R8.3a is source-closed in 19 endpoints across
three modules**, with zero-diagnostic source checks and a fresh exact-name
standard-axiom query at **2048 MiB**. See
[the source receipt](benchmarks/schoof-prime-product-source-checkpoint.json).
Next is **R8.3b**, connecting this finite product to the actual generated
selector, stopping/fuel, emitted/skipped primes and overshoot.

## Exact unconditional bounds

Let `n = p.size` and `L(p) = 65536 + 16*n`. The checked results are:

1. For every natural `x >= 65536`, `theta(x) >= x/4`.
2. For every natural `p >= 3`, the product of primes `q <= L(p)` with
   `q != 2` and `q != p` is **strictly greater than `8*p`**.
3. That product therefore exceeds both source stopping targets:
   `2*p` and `2*(2*p.sqrt+2)`.
4. More generally, for `scale >= p >= 3`, the permitted-prime product
   with cutoff `65536 + 16*scale.size` exceeds `8*scale`.
   Choosing `scale = max p (target+1)` covers every natural selector target.
5. If `p.size <= 33550335`, then `4*L(p) <= Int32.MaxValue`.
   This is an explicit numerical-domain corollary for R8's checked searches,
   not a claim that all other parent host/settings domains are discharged.

The field parameter need not itself be prime for this finite inequality;
the actual curve-order entry retains its prime/smooth-curve domain.
No density hypothesis, sampled prime table or challenge-answer constant
is assumed. The constants are conservative analytic-bound constants.
They do not alter the source selector or tell it which primes to return.

## Analytic proof with no small-range sweep

The pinned `Chebyshev.theta_ge` supplies

`theta(x) >= x*log(2) - log(x+1) - 2*sqrt(x)*log(x)`.

The proof first establishes `1/2 <= log(2) <= 1`. Mathlib's proved
monotonicity of `log(x)/sqrt(x)` above `exp(2)` transfers its value at
`65536 = 2^16` to every larger `x`. At that point the square root is 256,
so the ratio is `log(2)/16 <= 1/16`. Hence
`log(x) <= sqrt(x)/16`.

It also proves `log(x+1) <= x/8` above the same threshold. Multiplying the
first bound by `2*sqrt(x)` gives the other error term at most `x/8`.
Substitution yields `theta(x) >= x/2-x/8-x/8 = x/4`.
Every cast, square-root identity and strict/weak inequality is checked.

The cutoff is padded so its analytic argument is always at least 65536,
even for the smallest valid original fields. Thus there is no leftover
small analytic range requiring a large literal certificate or exhaustive
enumeration of field inputs. C1 was not activated.

## Excluded primes and strict product width

The permitted primes form an exact finite filtered set. Two and the
characteristic are proved absent, every retained factor is prime and
positive, and the full product is positive. A set-product comparison gives

`primorial(L) <= 2*p*permittedProduct(L,p)`.

This remains valid when `p > L`: inserting an unused positive factor only
enlarges the comparison. No assumption that the characteristic occurs
among tested primes is needed.

The checked identity `theta(L) = log(primorial(L))` then shows

`log(permittedProduct) >= theta(L) - log(2) - log(p)`.

Since `p < 2^n` and `log(2) <= 1`, `log(p) <= n`. At
`L = 65536+16*n`, the right side is at least `16383+3*n`, whereas
`log(8*p) <= n+3`. Their strict separation proves the product exceeds
`8*p`. For the generic scale theorem, `p <= scale` gives
`log(p) <= scale.size` and the same argument applies.

The elementary and Hasse targets follow from the integer square-root
bound. These are finite universal inequalities, not statistical estimates.

## Exact source map and evidence boundary

| Module | Endpoints | Contract |
| --- | ---: | --- |
| [SchoofPrimeProductAnalytic](../lean/SchoofPrimeProductAnalytic.lean) | 5 | Log-two bounds, exact threshold logarithm, logarithm/square-root error bounds and linear theta lower bound. |
| [SchoofPrimeProductFinite](../lean/SchoofPrimeProductFinite.lean) | 6 | Exact finite prime set, exclusions/positivity, primorial comparison and logarithmic transfer. |
| [SchoofPrimeProductBound](../lean/SchoofPrimeProductBound.lean) | 8 | Padded cutoff, original-input logarithms, strict fixed/generic product width, both stopping targets and explicit C# search domain. |

Lean is **4.35.0-rc3**. All three sources and the fresh literal 19-name
axiom query use the configured 2048 MiB cap. The receipt pins toolchain/
package configuration and the five key Mathlib Chebyshev/primorial/log/
square-root source files. No local prerequisite outside this three-module
package is imported. The audit permits standard axioms only.

Failed development logs are retained separately; they are not clean source
evidence. Compiler durations are distinguished from active proof-development,
setup and wait time. No larger memory retry was needed.

There is no changed native arithmetic to rerun. The complete current two-leaf
source/checker closure matches the existing 2,118 next-prime and 35 skip-selector
cases per host. That reused receipt corroborates the unchanged native route;
it is not evidence for these universal analytic inequalities. The general
proof is Lean. All six delegated file hashes match.

The finite product contains enough permitted primes. **R8.3b must still
prove the actual source selector reaches a sufficient prefix within this
cutoff**, derive its tested/emitted/skipped bounds and price stopping/
overshoot. R8.4 joins the selector and numerical domains to both complete
order algorithms; R8.5 audits the milestone. R9–R11 and delegated parent
reliability remain open. The published combined baseline stays **8,691**.
