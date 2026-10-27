# Whole-norm coefficient/sign construction

This pure-mathematics component closes **A6d.2c.2b**, in **80 endpoints**.
Together with [the 92-endpoint proper-factor component](SCHOOF_PROPER_SPLIT_WORK.md),
it closes computed split/child construction **A6d.2c.2**. Complete generated
retry work remains **A6d.2c.3**; no whole-counter or SEA bit-cost closure is
claimed here.

## Exact source/audit map

| Source / audit | Endpoints | Derived mathematical result |
| --- | ---: | --- |
| [SchoofCoefficientGcdWork](../lean/SchoofCoefficientGcdWork.lean) / [audit](../lean/AuditSchoofCoefficientGcdWork.lean) | 8 | Generated second plain gcd, exact unit/proper/whole guards and complete cost, preserving parent arithmetic and unit snapshots. |
| [SchoofComputedSignInverse](../lean/SchoofComputedSignInverse.lean) / [audit](../lean/AuditSchoofComputedSignInverse.lean) | 7 | The actual unit-gcd branch computes its checked manual inverse. Canonicality, degree/bit bounds, the exact inverse equation, literal remainder-one check and full work follow. |
| [SchoofSelectedRootAlgebra](../lean/SchoofSelectedRootAlgebra.lean) / [audit](../lean/AuditSchoofSelectedRootAlgebra.lean) | 11 | Selected-root, annihilation, curve and distinctness identities in a general commutative quotient ring. A reducible modulus is allowed; no algebraic-closure or irreducibility premise is introduced. |
| [SchoofWholeNormRefinement](../lean/SchoofWholeNormRefinement.lean) / [audit](../lean/AuditSchoofWholeNormRefinement.lean) | 6 | An actual whole-norm prefix has empty reduced norm. Reached signed traces cannot enter this branch; squarefreeness excludes a whole y-coefficient gcd for the nonzero failed coordinate. Prefix/second-gcd work composes. |
| [SchoofSelectedRootArrays](../lean/SchoofSelectedRootArrays.lean) / [audit](../lean/AuditSchoofSelectedRootArrays.lean) | 9 | Exact selected/opposite integer arrays from the computed inverse, their canonical degree/bit bounds, both quotient curve equations and literal distinctness. |
| [SchoofSelectedRootWork](../lean/SchoofSelectedRootWork.lean) / [audit](../lean/AuditSchoofSelectedRootWork.lean) | 11 | Complete inverse, two negations, cached product and comparison work; exact source arrays, valid retained runtime, preserved unit snapshots and cubic potential. |
| [SchoofSignRootValidation](../lean/SchoofSignRootValidation.lean) / [audit](../lean/AuditSchoofSignRootValidation.lean) | 9 | Exact repeated-root and C# square-check branches, rejection prefixes, both runtime/cache effects and complete work. The mathematical domain derives actual acceptance. |
| [SchoofSignChildConstruction](../lean/SchoofSignChildConstruction.lean) / [audit](../lean/AuditSchoofSignChildConstruction.lean) | 10 | Both actual same-modulus constructors, generated width room, identical normalized parent coefficients, derived bounds/root laws, eager acceptance, initialized contracts and both full constructor costs. Signed child degree mass is conserved. |
| [SchoofWholeNormSplitWork](../lean/SchoofWholeNormSplitWork.lean) / [audit](../lean/AuditSchoofWholeNormSplitWork.lean) | 9 | A computed second-gcd decision returns the actual coefficient-factor or sign children on the mathematical domain. Original prefix, both validations, both constructors and parent/child potentials compose. All child contracts and guard acceptance are consequences. |

## Mathematical domain and source correspondence

The context is a positive-degree monic quotient over a prime field, with
explicit coefficient-bit and global input-width envelopes. The input is
the canonical, degree-bounded coordinate of a failed zero query, and the
actual first split report has whole-norm kind. Earlier reached-trace proofs
derive that coordinate invariant. Squarefreeness, a nonzero residue of 2,
and coprimality of the curve cubic with the parent modulus are the
established odd-torsion input laws.

For a reached trace, `SchoofWholeNormRefinement.root_none` uses the signed
coordinate invariant to force an unsigned parent. A squarefree quotient
has no nonzero square-zero residue, excluding the linear nilpotent branch.
If the y-coefficient gcd were the whole modulus, both coefficients would
vanish, contradicting the actual failed-query payload. The remaining
second-gcd cases therefore supply proper coefficient factors or an
invertible y coefficient.

The sign inverse is the output of the existing generated manual
extended-Euclid algorithm. Neither an inverse nor a successful certificate
is proposed by the caller. For its returned inverse `vInv`, the checked
equation `v*vInv = m*q+1` and zero norm give

```
selected = (-u * vInv) mod m
selected² mod m = F mod m
opposite = -selected
opposite² mod m = F mod m
```

The selected root and its opposite are distinct because 2 is nonzero and
the cubic is a unit in the quotient. This argument works over reducible
moduli and does not enumerate roots. Integer-array equality and both
literal guards follow from canonicality and the polynomial identities.

Python computes the inverse before negating the constant; C# evaluates
the negative constant before the inverse argument. These two pure calls
have no cache effect, and both complete costs are included. C# then checks
the selected square explicitly before construction. Python instead keeps
the curve check inside **each** eager child constructor. The proofs and
native arithmetic observations retain these differences.

## Complete local work

The original norm/gcd prefix is retained. The second plain gcd uses the
same proved degree envelope as that prefix, including its first
short-dividend division. The accepted coefficient-factor branch reuses
the complete quotient/product/remainder checks and both constructor
budgets from [proper-factor construction](SCHOOF_PROPER_SPLIT_WORK.md),
with the y coefficient as input. It does not recompute the original norm.

The sign-root budget sums the computed inverse, two native negations,
cached product and literal comparison. C#'s additional square/load/
comparison is charged on its actual reached state. Repeated-root and
square-rejection reports retain all preceding work. On the mathematical
domain those rejections are excluded, and both children are initialized
before either recursive continuation.

Each sign child uses a **separately executed** normalization of the same
raw modulus. Its result equals the parent monic coefficients, but its
scalar inverse, normalization/map and initialization are still charged.
The required width `degree+1 <= globalWidth` comes from the original raw
constructor bound; every factor/sign child retains it. The selected and
opposite arrays have derived degree and bit bounds. Both constructors
derive accepted eager guards and valid initialized runtimes, including
the C# lazy-cubic potential. Complete local work retains the parent and
both child potentials.

## Executable mathematical evidence

Run `python scripts/check_schoof_whole_norm_work.py`.
The [pinned arithmetic receipt](benchmarks/schoof-whole-norm-work-checks.json)
records **570 calls per language**:

- 260 norm-factor splits, 18 coefficient-factor splits and 30 sign splits.
- 616 actual child constructions per language and 182 second-gcd calls.
- 30 C# explicit square checks; Python retains the eager constructor checks.
- Unit, linear/quadratic nilpotent and repeated-root rejection prefixes.
- Cold/retained parents, signed roots, nonzero y coefficients, large
  selected-root polynomials and reciprocal precision 96.

All 42 whole-norm cases satisfying the stated sufficient mathematical
domain return accepted coefficient/sign children in each language.
Rejection fixtures deliberately lie outside that domain. Exact norm,
gcd, inverse, polynomial and constructor calls, literal output arrays and
parent/child state match independent manual reports. Fixture arithmetic
budgets supplement the universal Lean work proofs.

The [combined current-source audit](benchmarks/mathematics-first-proofs.json)
passes **5,763 exact endpoints** across **2,233 local source/audit modules**,
with **2,240 main source pins** current and standard axioms only. All nine
new source/audit pairs use **2048 MiB**. All **55 focused receipts** are
current; seven audit-configuration tests pass. The
[focused proof receipt](benchmarks/schoof-whole-norm-work-proofs.json)
lists every endpoint and its exact axiom dependencies.
Source checkpoint: `a21818a1`.

## Next pure mathematics

**A6d.2c.3:** generate the full reached retry tree using the already
constructed children. Charge each abandoned parent, earlier sibling and
constructed-but-unvisited child once; do not restart a constructor or
global precheck. Compose a common operand/query envelope with conserved
degree/sign weight and the established `4*d-1` bound. The common work
envelope must cover reducer-dispatch thresholds and fresh child query
caches as well as the retained global raw-root width.

Then continue with complete classical counter/CRT arithmetic (A6d.2d),
SEA controller/fallback arithmetic (A6d.2e), actual prime/degree parameters
(A6e.1) and supported asymptotic substitution (A6e.2). These remain the
same five wider pure-mathematics exits in
[the ordered cost queue](SCHOOF_COUNTER_COST_GAPS.md).
