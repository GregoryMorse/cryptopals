# Checked Elkies wrapper: signed eigenvalue and actual trace

Source checkpoint: **2026-11-04**, Lean **4.35.0-rc3**. Subgate
**A6d.2e.3d.4b is source-closed in 26 endpoints across seven modules**,
with zero source diagnostics and exact-name standard-axiom audits. The
[self-contained receipt](benchmarks/sea-elkies-checked-trace-source-checkpoint.json)
pins all sources/audits, prerequisites, compiler results, names and axiom
sets. The preceding [wrapper arithmetic checkpoint](SEA_ELKIES_CHECKED_WRAPPER_WORK.md)
remains current. Combined registration is pending; the 8,691 published
endpoints remain unchanged and current.

## Constructor provenance reaches the actual leaf

General runtime correctness permits a missing cubic cache. That is enough
for operations which load a missing value, but not for Python's retained
image read of the cubic prepared by its constructor. The new `Ready`
predicate supplies exactly that missing presence invariant. Its correctness
already follows from the generated constructor's cache invariant.

The initial constructor and both computed children of every norm-factor,
y-coefficient-factor or sign split derive `Ready` from their actual
initialization bodies. The child constructors also retain the parent's
host policy and original cubic. None of these facts is assumed of a
successful split transcript.

The enriched well-founded leaf theorem follows the actual eager evaluator.
When it returns a scalar, each compatible original point reaches an actual
successful leaf with that same scalar, constructor provenance, preserved
host/cubic and bounded degree. Both children still execute; geometric
coverage selects a compatible mathematical branch without replacing the
program's eager behavior or costs.

## Retained coordinate meaning and signed scan

At the leaf, generated x/root representation laws, constructor cubic
presence, cache correctness and component compatibility give the actual
retained seed `(x,y,1)` and one Frobenius image `(x^p,y^p,1)`. The component
is not normalized or initialized again on the visit.

The leaf's valid frame and actual successful selection instantiate the
existing complete signed-scan field/group theorem. Fresh post-scan
membership supplies the original point's exact prime order. Both ordinate
signs are handled through the executed full-point comparisons; agreement
of x coordinates alone is not substituted for a signed eigenvalue.

The resulting public-wrapper theorem holds at **every** original kernel
point over an extension field. It derives its guards, initial component,
actual compatible leaf, retained image, membership and group equality from
the wrapper's actual accepted result. Its conclusion is the genuine signed
Frobenius eigenvalue equation on the curve point.

## A geometric point exists without a supplied generator

Accepted literal raw shape and manual monic normalization prove that the
original kernel is monic of degree `(ell-1)/2`, which is positive by the
executed auxiliary-prime guard. Its mapped polynomial has the same positive
degree in every algebraically closed extension, so it has a root x.

A square root of `x^3+a*x+b` supplies y. Ellipticity, derived from the actual
curve guard and transported through base change, makes this affine curve
point nonsingular. Thus the final trace theorem does not take a chosen
generator, favorable geometric point, point-finding callback or separate
kernel-root certificate as a premise. This existential point is part of
the mathematical proof; it is not an oracle used by either program.

## Nonzero eigenvalue and actual curve trace

The final `accepted_trace` theorem takes only the proved-prime field
parameter and the actual returned checked-wrapper result. Executed guards
derive auxiliary primality and characteristic distinction. The internally
chosen geometric kernel point has exact prime order by executed fresh
membership, and the actual recursive scan supplies its signed eigenvalue.

Frobenius's characteristic equation then gives

`lambda^2 + p - actualTrace*lambda = 0 (mod ell)`.

Since the auxiliary prime differs from the characteristic, p is nonzero
modulo ell. The equation therefore proves that lambda is nonzero before
the trace division is justified. The final conclusion is

`lambda != 0` and `actualTrace = lambda + p/lambda (mod ell)`.

`actualTrace` is the existing curve-cardinality defect, not a proposed
trace supplied to a validator. Auxiliary primality, extension ellipticity,
geometric point existence, exact order, leaf selection and retained image
meaning are all derived within the proof chain.

## Verification and scope

| Module | Endpoints | Source cap |
| --- | ---: | ---: |
| `SEAElkiesConstructorProvenance` | 10 | 2048 MiB |
| `SEAElkiesReadyRetryGeometry` | 2 | 2048 MiB |
| `SEAElkiesRetainedImageMeaning` | 5 | 2048 MiB |
| `SEAElkiesLeafTraceMeaning` | 3 | 3072 MiB |
| `SEAElkiesCheckedGeometricPoint` | 3 | 3072 MiB |
| `SEAElkiesCheckedPointMeaning` | 2 | 3072 MiB |
| `SEAElkiesCheckedTraceMeaning` | 1 | 3072 MiB |
| **Total** | **26** | **17 core endpoints at 2 GiB; 9 geometry endpoints at 3 GiB** |

The geometry group uses the existing 3 GiB allowance for the combined
field/group/torsion interfaces; no new 2 GiB success is claimed for that
group. Source/axiom checks use pinned Lean 4.35.0-rc3. Permanent individual
audits retain the exact endpoint names. The self-contained receipt
pins all source hashes, compiler results, exact names and standard axiom sets.

This is pure algorithmic mathematics. Protocol/recovery implementations,
literal AST/compiler/library correctness, allocator behavior and wall-clock
performance are outside this checkpoint. The preceding all-outcome cost
theorem does not acquire any successful membership or geometric-point
premise from these meaning proofs.

Combined freshness/axiom publication **3d.4c** remains a separate required
gate before declaring parent 3d published closed. The next mathematical
execution package is **3e**, the complete parent Elkies attempt, including
its separate Vélu check, root/target/kernel routes, discarded candidates,
final inverse and returned trace. Atkin arithmetic, SEA controller/fallback,
auxiliary-prime bounds and final asymptotics follow in order.

Temporary aggregate queries were removed after exact hash/name/axiom
verification; the receipt retains their evidence. All six delegated files
were checked unchanged.
