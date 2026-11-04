# Checked Elkies wrapper: arithmetic and accepted membership

Source checkpoint: **2026-11-04**, Lean **4.35.0-rc3**. Subgate
**A6d.2e.3d.4a** has **47 source/axiom-checked endpoints across six
modules**. The [self-contained receipt](benchmarks/sea-elkies-checked-wrapper-cost-source-checkpoint.json)
records exact names, axiom sets, current source/prerequisite hashes and
compiler results. Combined registration is pending; the published
8,691-endpoint audit remains current.

This closes the complete checked-wrapper **arithmetic cost**, initial
recursive domain and accepted membership consequences. The full recursive
[eigenvalue/actual-trace bridge](SEA_ELKIES_CHECKED_TRACE_WORK.md) is now
separately source-closed in 26 endpoints. Combined publication remains
pending before parent 3d is declared published closed. The
[ordered queue](PURE_MATH_NEXT.md) separates publication from the complete
parent attempt and later SEA bounds.

## Executed guards and initial geometry

The public helper first performs the field-first auxiliary-prime checks,
then the raw short-curve discriminant check, then its exact length and raw
monic checks. Length failure does not inspect the final coefficient.
The two fixed discriminant multiplication schedules are priced separately
and proved equal to `4*a^3+27*b^2`; C# signed remainder correction is paid.
Discriminant acceptance supplies ellipticity over the base prime field.

The raw final coefficient must equal the integer **1**; equality modulo p
would be a different guard. No canonical interior coefficients are
assumed. Accepted shape derives `kernel = low ++ [1]`,
`low.length = (ell-1)/2` and a positive degree.

Manual modulus normalization preserves the polynomial and its degree for
this raw monic input. The actual derivative/cubic gcd checks supply
square-freeness and cubic coprimality, which transport to the normalized
context. The wrapper's actual one-time unsigned initialization supplies
generated/accepted stored values, the empty root, global height/width
room and nonzero two. Together these derive the full `Good` domain needed
by the existing eager recursive evaluator. Successful membership is not
used to construct that domain.

## Complete ordered cost

The derivative and cubic arrays are both prepared before the first gcd.
Their preparation is charged **once** in the gcd-screen report. The
following two external Bézout checks use those same arrays; their prepared
specification does not introduce a second preparation fee. The second gcd
and second external certificate retain their respective short circuits.

The initial component normalization and constructor are paid once, before
the eager tree. Its already constructed descendants are retained. The
previous whole-tree theorem supplies at most **4d-1 visited attempts** for
the unsigned degree-d root and a uniform original-parameter work bound.
The initialization potential cancels the tree's incoming potential; all
retained/abandoned work remains covered.

No returned eigenvalue means no membership call. After a returned value,
the wrapper executes the fresh division-polynomial membership helper,
including its repeated auxiliary validation, fresh recurrence/cache,
division and independent schoolbook reconstruction check. The repeated
header cannot introduce an argument error after the public header has
passed. Every earlier rejected prefix is included in the all-outcome
cost theorem, whose bound depends only on original input parameters.
No successful transcript, supplied node-price callback, accepted
membership or favorable split history is a cost premise.

For the original accepted shape, the bound consists of header, curve,
shape, gcd/preparation, both external certificates, initial normalization
and initialization, `(4*d-1)*U`, fresh membership and fixed control fees.
Here U is the previously derived finite cap on explicit source budget
shapes over the original degree/height/width domain and both host policies;
it is a mathematical price bound, not an algorithmic input. Public checked
helpers are not given the stricter `ell<p` domain of the parent kernel
constructor. Replacing these explicit budgets by field-bit asymptotics
remains a later gate.

## Accepted result: mathematical consequences

A returned wrapper value derives all three public guard acceptances and
the reached signed scan result. It also derives the **executed** fresh
membership acceptance. Consequently its original raw kernel is a
squarefree factor of the odd division polynomial, coprime to the curve
cubic. Every kernel-root point has exact order ell over every extension
field, and the cubic is nonzero at every such root. These statements do
not assume a separate favorable membership result or factor certificate.

The returned scalar is bounded by ell. Interpreting that scalar as the
actual global Frobenius eigenvalue is now proved by the separate
[source-closed bridge](SEA_ELKIES_CHECKED_TRACE_WORK.md), which derives
constructor/cache provenance, retained-image meaning and a geometric point.
It also proves the eigenvalue nonzero and the actual trace formula.

## Precise next mathematical exit

**3d.4b is now source-closed.** Its three linked obligations, completed in
[the trace checkpoint](SEA_ELKIES_CHECKED_TRACE_WORK.md), were:

1. Derive and preserve actual constructor provenance at the initial node
   and both computed split children. In particular, a Python prepared
   cubic is present and correct; general runtime validity alone allows
   an absent cache and is insufficient for this read.
2. Use that provenance, the generated x/root laws and component point
   compatibility to prove the actual retained seed/image coordinates at
   a reached successful leaf. Carry the original cubic and kernel through
   the leaf selection, without reconstructing a component on its visit.
3. Feed that actual leaf scan, derived exact prime order and proved field
   meanings into the existing eigenvalue/actual-trace theorems. Derive the
   wrapper's returned trace meaning for its original component.

Next, batch combined freshness/axiom registration **3d.4c** before
publishing parent 3d closed. **3e** separately composes the parent
root/target/kernel routes, its separate Vélu call, discarded candidates,
final inverse and trace return. Atkin arithmetic, controller/fallback,
auxiliary-prime bounds and final asymptotics follow in order.

## Verification and scope

| Module | Checked endpoints | Source cap |
| --- | ---: | ---: |
| `SEAElkiesCheckedGuards` | 11 | 2048 MiB |
| `SEAElkiesInitialDomain` | 10 | 2048 MiB |
| `SEAElkiesInitializedRetry` | 3 | 2048 MiB |
| `SEAElkiesCheckedTail` | 8 | 3072 MiB |
| `SEAElkiesCheckedWork` | 8 | 3072 MiB |
| `SEAElkiesCheckedMembership` | 7 | 3072 MiB |
| **Total** | **47** | **24 endpoints at 2 GiB; 23 at 3 GiB** |

The two exact-name axiom queries use those same 2/3 GiB group caps.
The composed tail exhausted the 2 GiB limit on two source revisions,
including after making helper bodies locally opaque; its composition
group uses the measured 3 GiB exception. All final sources have zero
diagnostics and unchanged hashes during compilation. Only standard
`propext`, `Quot.sound` and `Classical.choice` dependencies occur.

This is algorithmic mathematics and arithmetic bit-work, without literal
AST/compiler/library, allocator or wall-clock claims. No protocol/recovery
implementation was edited. Permanent per-module audits retain the exact
endpoint lists. Temporary aggregate query sources were removed only after
exact hash/name/axiom verification; their evidence remains in the receipt.
