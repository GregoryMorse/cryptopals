# Computed proper factors and child-construction work

This pure-mathematics component closes **A6d.2c.2a**, in **92 endpoints**.
It supplies the norm/gcd prefix and the complete proper-norm-factor branch
of both source implementations. The whole-norm coefficient/sign branch
remains **A6d.2c.2b**; the generated retry tree remains **A6d.2c.3**.
Those are parts of the existing five wider cost exits, not new parent rows.

## Universal proof map

| Source / exact audit | Endpoints | Mathematical result |
| --- | ---: | --- |
| [SchoofNormQuotientModel](../lean/SchoofNormQuotientModel.lean) / [audit](../lean/AuditSchoofNormQuotientModel.lean) | 11 | The actual source-order norm has polynomial meaning `(u²-v²F) mod m` over any monic quotient, including reducible moduli. Its canonical array equals both earlier source models. |
| [SchoofSignedTraceOperands](../lean/SchoofSignedTraceOperands.lean) / [audit](../lean/AuditSchoofSignedTraceOperands.lean) | 17 | Every reached coordinate of a signed component has zero y coefficient. This includes the exact failed payload, both initial-entry variants, and continuations on retained runtimes. |
| [SchoofSplitGcdPrefix](../lean/SchoofSplitGcdPrefix.lean) / [audit](../lean/AuditSchoofSplitGcdPrefix.lean) | 12 | Recompute the norm on the reached state, run the plain source gcd and both reached guards, and retain all work and parent caches. A whole gcd forces the canonical reduced norm to be empty. |
| [SchoofSignedSplitRefinement](../lean/SchoofSignedSplitRefinement.lean) / [audit](../lean/AuditSchoofSignedSplitRefinement.lean) | 7 | Squarefreeness rules out a nonzero signed square-zero residue, so an actual signed failure must take the proper-factor branch. The computed norm instantiates the existing full algebraic selection theorem. |
| [SchoofComputedFactor](../lean/SchoofComputedFactor.lean) / [audit](../lean/AuditSchoofComputedFactor.lean) | 16 | Compute the gcd, manual leading inverse, and actual quotient. Both remainders vanish and the literal arrays reconstruct the parent. Both child guards and exact degree conservation follow. |
| [SchoofFactorValidationWork](../lean/SchoofFactorValidationWork.lean) / [audit](../lean/AuditSchoofFactorValidationWork.lean) | 8 | Charge both ordinary divisions, their computed scalar inverses, normalized native multiplication, product comparison, leading modulo checks and length/remainder guards. All guards accept for a computed proper nonunit factor. |
| [SchoofFactorChildConstruction](../lean/SchoofFactorChildConstruction.lean) / [audit](../lean/AuditSchoofFactorChildConstruction.lean) | 13 | Construct and normalize both child contexts; derive bounds, inherited root laws, actual initialization acceptance and generated runtime contracts. Each constructor and its cubic potential is charged. |
| [SchoofProperSplitWork](../lean/SchoofProperSplitWork.lean) / [audit](../lean/AuditSchoofProperSplitWork.lean) | 8 | Compose prefix, all factor validation, and both constructors with the actual parent state and both child potentials. The proper branch is derived from the actual prefix result; signed failure implies it without a successful-split premise. |

The field characteristic is prime. Work bounds use explicit coefficient-bit
and global-width envelopes. Child degrees, canonicality, inverse success
and proper-factor acceptance are proved consequences. A retained optional
root has the parent curve equation; polynomial divisibility transports it
to both normalized children. The Python eager guard therefore accepts;
C# retains its original lazy constructor policy. Neither a supplied inverse
nor a prechecked child is an input to the proper-factor proof.

The signed square-zero argument assumes a squarefree parent modulus,
derived for the actual odd-torsion domain by the existing geometric proofs.
The general selection bridge retains its original algebraic-domain and
cubic-inverse hypotheses; the new norm model discharges its norm premise.

## Work composition

Let `h` be the coefficient-bit envelope, `d` the current degree, `w` the
global input width, `D(h,L)` the existing complete ordinary-division budget,
`M(h,L)` the complete normalized multiplication budget, `I(h)` the scalar
inverse budget and `E(h,L)` the literal comparison budget.

The generated gcd prefix is bounded by

```
G(h,d) = (d+1) * (D(h,d+1)+2) + I(h) + M(h,d+1) + 8
P(h,d,w) = normBudget(h,d,w) + G(h,d) + 2*E(h,d+1) + 12
```

This includes the gcd's initial short-dividend division. Plain gcd does
not execute the extended coefficient updates, and it has no invented
upfront normalization step. Each ordinary divider still pays its actual
input preparation and scalar inverse.

The accepted factor validation has budget

```
V(h,d) = 2*D(h,d+1) + M(h,d+1) + E(h,d+1)
           + 2*(2*h+1)^2 + 32
```

Each child pays its own existing complete modulus-normalization budget,
initialization budget, and 8 units of constructor bookkeeping. In particular,
a monic input does not make the executed constructor inverse/map free.
The composed theorem charges `P + V + childLeft + childRight + 4` and
retains the parent's final potential and both children's final potentials.

For factors with array lengths `L` and `R`, the exact invariant is
`L+R=d+2`; both lengths exceed one. Hence both normalized child degrees
are positive and strictly below `d`, and their sum is `d`. Optional roots
keep the **global** raw-width bound. A smaller modulus does not imply that
the C# stored root is shorter, and Python's already-reduced parent root can
still be longer than a child's reduced coordinate envelope.

## Executable arithmetic checks

Run [the isolated check](../scripts/check_schoof_proper_split_work.py) with
`python scripts/check_schoof_proper_split_work.py`.
The [pinned receipt](benchmarks/schoof-proper-split-work-checks.json) records:

- **522 calls per language**: 260 proper splits, 126 unit rejections,
  and 136 whole-norm prefixes.
- **520 actual child constructors per language**, including both siblings
  before either child trace is run.
- 261 retained-parent calls, 18 signed proper splits, and 36 child
  constructions inheriting a root wider than that child's degree.
- Nonzero y coefficients, original roots up to 103 cells, and degrees
  95/96/97 around the reducer dispatch boundary; maximum reached reciprocal
  precision is 96 cells.

Original and instrumented source prefixes agree with independent manual
reports on all norm/gcd/division/product calls, exact child outputs,
constructor arithmetic and final parent/child states. Arithmetic budgets
are checked on the fixtures. These finite checks supplement the universal
Lean results; they do not replace them or prove the remaining branches.

The [combined current-source audit](benchmarks/mathematics-first-proofs.json)
passes **5,630 exact endpoints** across **2,205 local source/audit modules**,
with **2,212 main source pins** current and standard axioms only. The eight
new source/audit pairs use **2048 MiB**. All **53 focused receipts** are
current. Seven audit-configuration tests pass. The
[focused proof receipt](benchmarks/schoof-proper-split-work-proofs.json)
lists every new endpoint and its exact axiom dependencies.
Source checkpoint: `daa144c8`.

## Remaining mathematics, in order

1. **A6d.2c.2b — whole-norm coefficient/sign children.** Compose the second
   gcd, its proper-factor branch, computed y inverse, reduced selected root,
   opposite root, distinctness, C#'s explicit root-square check and Python's
   eager child checks. Reuse the proper-factor construction above, with the
   original parent norm work retained and no duplicated global precheck.
2. **A6d.2c.3 — complete retry work.** Continue on the already constructed
   children, preserving abandoned parent work and constructed but unvisited
   siblings. Compose a generated partial tree with the degree/sign weight
   bound; a repeated component value must not identify different histories.
3. **A6d.2d — classical counter and CRT arithmetic.**
4. **A6d.2e — complete SEA controller and deterministic fallback arithmetic.**
5. **A6e.1 — actual auxiliary-prime search and selected-degree bounds.**
6. **A6e.2 — substitute those bounds into the supported end-to-end asymptotic.**

The last four entries and the parent retry exit remain the existing five
wider gaps in [the precise cost queue](SCHOOF_COUNTER_COST_GAPS.md).
Protocol execution, cryptographic distribution hypotheses and recovery
probability accounting are outside this pure-mathematics component.
