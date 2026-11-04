# Eager recursive Elkies splits

Source checkpoint: **2026-11-04**. Subgate **A6d.2e.3d.3 is source-closed
in 76 endpoints across twelve modules**, with zero source diagnostics,
exact-name standard-axiom audits and **2048 MiB throughout**, using Lean
4.35.0-rc3. The [source receipt](benchmarks/sea-elkies-eager-retry-source-checkpoint.json)
pins all sources/audits, prerequisites, compiler results, names and axiom
sets. Combined registration is pending. The registered 8,691-endpoint audit
and all preceding source checkpoints remain current.

Next is **3d.4**, the checked eigenvalue wrapper. The complete Elkies
attempt, Atkin/controller arithmetic and parameter/asymptotic gates remain
open; there are still five coarse mathematical gates.

## Retained child visits

The source split call constructs both children before recursive calls
begin. Each child already contains its eager/lazy initialization, stored
root, arithmetic cache and empty certified-unit cache. Its recursive visit
therefore reads those stored values, prepares the seed and **one**
Frobenius image, then runs the complete signed scan and final selection.
It does not reconstruct that child or use the classical two-image scan.

The retained image/scan bounds hold for any valid incoming unit cache.
The actual split-child entry uses the constructor's proved empty cache.
State validity, canonical point bounds, cache growth and complete work
derive from the executed body. The full original kernel and its raw signed
coefficient heights remain unchanged across every child rebase.

## Actual failed-coordinate domain

A global width bound alone does not justify the split dispatcher. Every
actual failed coordinate is additionally proved reduced to the current
component degree. On a signed component, every starting point/image and
every reached error coordinate has an empty formal-y coefficient.

These predicates are propagated through the real positive comparison,
ordinate-only negation, negative comparison and exceptional point addition.
The complete error is also the actual failed zero/unit query. Together
with the retained outgoing runtime, these facts construct the existing
manual dispatcher's full failure domain. No failure payload, successful
split certificate or local-price callback is supplied by the caller.

The existing proved dispatcher handles proper norm factors, proper
y-coefficient factors and signed-root splits. Its computed children have
accepted constructors, global height/width bounds, canonical nonconstant
moduli, squarefreeness, cubic coprimality and stored-root laws. Both child
constructor costs and retained potentials are paid before visits start.
The abandoned parent's complete scan and partial split work remain paid.

## Eager collection and recursion

Both hosts evaluate both child calls before deciding agreement. Python
inserts results into a set; C# enumerates both through `Distinct` and
`ToArray`. `None`/`null` is also a collected value. Thus the existing
short-circuit retry evaluator cannot be substituted unchanged here.

The new evaluator always computes the left and right returned trees,
including after a left failure or eventual disagreement. The two-value
manual distinct specification returns a scalar exactly when both results
are that same scalar. First and second insertion/inspection/comparison
envelopes are both included, even for unsuccessful answers.

Its complete generated tree contains **no waiting siblings**. Every
created occurrence is visited; equal component values do not erase
execution history or costs. Strict child ranks prove termination, and
the conserved degree/sign weight supplies the total node bound.
The derived rank formula also proves that every descendant component
degree is at most the original root degree, including same-degree sign
splits. Global coefficient/array bounds are retained by the actual
constructor domain at the original height H and width W.

## Uniform whole-tree budget

For constructed-node weight w, retained potential P and an explicit common
node budget U, the complete all-outcome result is

`work(tree)+retained(tree) <= (2*w-1)*U+P(initial)`.

For an unsigned degree-d root, `w=2d`, yielding at most **4d-1 visited
attempts** and

`work(tree)+retained(tree) <= (4*d-1)*U+P(initial)`.

U is derived, not assumed. The source visit budget includes one-image
preparation, the full original-kernel scan and its cache-query allowance.
The proved split envelope includes every dispatcher branch and both
constructors. Eager result collection adds its separately proved control
budget. All three depend only on the original fixed H/W/kernel/index
inputs and the current degree/host budget shape.

The existing finite cap takes a maximum of those explicit price shapes
over degrees `0..W` and both host policies. This covers the degree-96
reducer switch without assuming smaller-degree operations are cheaper.
The contexts used to price shapes are never fed to the curve algorithm
and need no squarefree or successful-run assumption. The maximum is not
a sum, so it introduces no extra width multiplier into later polynomial
complexity substitution. The final theorem discharges every descendant
price/envelope premise for the actual generated tree.

## Geometric composition

The actual branched report preserves the original-component validity and
the curve cubic. Every compatible parent point is covered by a computed
child over **every field extension**. Both facts are transported through
the new source-action report, retaining its actual failed coordinate.

An accepted parent scalar implies that both recursive child results are
that scalar. Well-founded induction and geometric coverage then derive,
for every compatible original point, a **real accepted source leaf** with
the same scalar and point, whose degree stays within the original bound.
The leaf, branch choices and trajectory are outputs of execution; no
geometric leaf selector is assumed.

The initial root domain remains explicit: a constructed node with the
proved `Good` invariants, 2 nonzero in the field and an index at least
three. The next wrapper gate composes its actual guards, raw-kernel
validation, fresh initialization and post-return membership in source
order. Those wrapper/whole-Elkies gates are not claimed closed here.

| Module | Checked endpoints |
| --- | ---: |
| `SEAElkiesScanSafety` | 10 |
| `SEAElkiesImageInvariants` | 8 |
| `SEAElkiesRetainedImageWork` | 6 |
| `SEAElkiesScanPayload` | 3 |
| `SEAElkiesRetainedScanWork` | 3 |
| `SEAElkiesRetainedSplitDomain` | 1 |
| `SEAElkiesRetainedRetryStep` | 6 |
| `SEAElkiesEagerAgreementWork` | 8 |
| `SEAElkiesEagerTreeWork` | 4 |
| `SEAElkiesEagerRetryWork` | 11 |
| `SEAElkiesRetryUniformBudget` | 11 |
| `SEAElkiesRetryGeometry` | 5 |
| **Total** | **76** |

These are algorithmic mathematics and bit-work proofs, without literal
AST/compiler/library, native allocator or wall-clock claims. Protocol and
recovery implementations were preserved. Permanent individual audits
retain every name. Temporary aggregate queries were removed only after
exact hash/name/axiom verification; their evidence remains in the
self-contained receipt.
