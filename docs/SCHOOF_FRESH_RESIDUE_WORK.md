# Fresh-prime preparation, residue recovery and manual CRT

Checkpoint: 2026-10-27. **A6d.2d.3a closes 41 mathematical endpoints**
connecting the current counters' fresh polynomial factories to complete
odd-prime recovery and supplied-list CRT. The parent classical-counter
cost gate remains open for outer control, root policies and final order
arithmetic, now identified as **A6d.2d.3b**. The work is deterministic
algebra and arithmetic complexity.

Both native counters create a fresh division-polynomial factory inside
every odd-prime residue call. The budget therefore charges every fresh
constructor and preparation in both hosts. It does not substitute the
retained C# public-session allowance. Caches within one factor/sign retry
tree retain their established lifetime and potential accounting.

## Mathematical domain and computation

The inputs are a prime field `p > 3`, original signed coefficients `a,b`
of a smooth short Weierstrass curve, and supplied odd auxiliary primes
`ell > 2` distinct from the characteristic. A working height `h` bounds
`p` and the **original** signed coefficients. This matters: the native
torsion constructors receive the raw cubic `[b,a,0,1]` and raw `a`.
Replacing them silently with normalized small integers would change the
constructor's arithmetic work.

The manually generated coefficient array has exact length
`d + 1`, where `d = (ell^2 - 1)/2`, and canonical field coefficients.
Its nonzero leading cell supplies a computed manual inverse. Scaling
produces the exact monic native modulus, with degree `d`. The prepared
context has derived coefficient bounds, width and room for every later
child constructor. The complete cubic and `a` input bounds are derived.

Smoothness and the auxiliary prime derive squarefreeness and cubic
coprimality. These pass through the actual monic normalization. The
initial component divides the genuine division polynomial and has a
valid absent-sign domain. Frobenius geometry follows from the actual
curve group, not a successful-scan certificate. The program takes no
trace, order, correct residue, prepared component or geometry callback.
Its correctness theorem returns
`some ((actualTrace p a b % ell).toNat)`.

For each prime the complete allowance has the form

```text
fresh public preparation
+ computed monic construction
+ one eager/lazy initialization
+ once-only first-entry checks and trace allowance
+ (4*d - 2) * common descendant retry allowance
+ constructor administration
```

The cost theorem retains every saved cache potential as well as executed
work. All internal aborted visits, constructed siblings and discarded
prefixes remain charged by the existing retry composition. No per-attempt
cost is a caller premise.

The supplied-list program executes fresh recovery for each prime and
collects its computed residue. It derives exact values and ranges, erases
to the established source-value collection, and has a sum of the actual
fresh per-prime allowances. Pairwise-coprime prefixes supply the manual
CRT inverse domain. The CRT portion of the recovery allowance uses only
the selected moduli and stopping/check interval widths. The total adds
the fresh per-prime allowances for the known field, curve and working
height; no unknown residue or actual trace is an allowance input.
The actual trace appears only in the correctness theorem and its interval
hypotheses. Root construction and automatic prime selection are separate
outer-counter components.

## Exact proof map

All names below have prefix `Cryptopals.` and are included in the exact
aggregate axiom audit.

| Source family | Endpoints | Covered argument |
| --- | ---: | --- |
| [SchoofFreshDivisionWork](../lean/SchoofFreshDivisionWork.lean) | 10 | Complete fresh public cost including signed inputs and guards; equal host results; manual division-free alternative; computed arrays, classical meaning, canonicality, bounds, exact degree/length; summed fresh sessions. |
| [SchoofFreshPrimeContext](../lean/SchoofFreshPrimeContext.lean) | 12 | Auxiliary domain, raw cubic bound, actual prepared context, exact degree and room, polynomial meanings, normalized-modulus divisibility, derived input contracts, complete preparation and normalization costs. |
| [SchoofFreshOddResidueWork](../lean/SchoofFreshOddResidueWork.lean) | 11 | Derived original/normalized squarefreeness and coprimality, nonzero two, absent-sign contracts, initial component validity, complete fresh/retry cost and actual trace residue. |
| [SchoofFreshResidueCollection](../lean/SchoofFreshResidueCollection.lean) | 8 | Complete collection cost with potentials, exact computed values/moduli/ranges, derived valid CRT instructions, source erasure, moduli-only recovery cost and actual-trace recovery. |

The generated `Audit` companions print every one of these 41 theorem
names. The context's `parameters_isElliptic` instance is a derived proof,
not an additional assumption; it is audited transitively through the
endpoints that use it.

## Validation and memory

[The fresh-prime native checker](../scripts/check_schoof_fresh_prime_work.py)
uses one target per C# factory, including repeated out-of-order targets.
It compares both manual polynomial routes, all primitive/cache events,
exact canonical arrays, exact degrees/leading cells, and the actual
nonmonic quotient constructors. Original signed coefficients extend to
258 bits. It also exercises the existing complete constructor and
eager/lazy initialization work models. The established
[full retry matrix](SCHOOF_RETRY_VALIDATION.md) supplies the separate
source retry/state validation; this new matrix does not pretend to test
the entire outer counter or SEA controller.

The first two source/audit families use 2048 MiB. The combined
cardinality/retry-cost module exhausted the 2048 MiB cap; it and its
collection consumer use 4096 MiB. Their exact queries inherit the
cardinality family. Earlier dependency target caps are preserved. This
exception concerns the union of already established mathematics and is
not a new runtime resource claim.

The fresh [aggregate mathematical audit](benchmarks/mathematics-first-proofs.json) passes **6,028 exact endpoints** across **2,335 local source/audit modules**, with all **2,342 main pins** current and standard axioms only. All **60 focused receipts** and **2,457 distinct focused pins** are current. Eight audit-configuration tests and lint/format pass. Native replay is byte-stable. The two new preparation/context families retain 2048 MiB; the measured cardinality/cost union and its collection consumer use 4096 MiB. Source checkpoint: `f5cda5fc`.

## Remaining mathematical exits, in order

1. **A6d.2d.3b:** compose the actual outer controls, guard once, optional
   two-torsion entry, supplied-list stopping behavior, source-specific
   root calls and final order arithmetic. State progress-callback
   invocation counts and separately add arbitrary callback work. Keep
   field-validation/prime-search costs explicit. The Python odd route's
   fixed-degree `integer_root(field,2)` needs its own source-policy work
   bridge; the already proved manual Newton loop is its mathematical
   foundation, not an automatic implementation-cost theorem.
2. **A6d.2e:** full SEA controller/generation/observation/fallback
   coefficient-work composition, as specified in the
   [ordered cost-gap map](SCHOOF_COUNTER_COST_GAPS.md).
3. **A6e.1:** actual auxiliary search, excluded characteristic, selected
   degree and modulus-size bounds from the field/input bit size.
4. **A6e.2:** substitute those parameters into the complete supported
   classical/SEA bounds, retaining any heuristic expectation explicitly.

Primality soundness, cryptographic distributions, protocols, native
compiler/ABI verification and delegated challenge/recovery obligations
remain outside this mathematical claim. No reserved delegated file is
modified by this work.
