# Complete factor/sign retry validation

**A6d.2c.3c.3 is closed.** Together with the retained transport, generated
evaluator and uniform first-entry proofs, this closes the complete
**A6d.2c retry-cost gate** for its stated mathematical domain. Whole
classical counter/CRT costs, SEA controller/fallback costs, parameter
bounds and the final asymptotic remain open.

The [verifier](../scripts/check_schoof_retry_work.py) runs the original
Python recursion and isolated literal C# source bodies, then compares
their complete arithmetic streams and retained states with the existing
independent manual arithmetic models. The
[pinned receipt](benchmarks/schoof-retry-work-checks.json) contains every
fixture's result, work bound, tree/event hashes and coverage.

| Checked property | Python | C# |
| --- | ---: | ---: |
| Calls | 62 | 62 |
| Source-trace entries | 52 | 52 |
| Explicit nonunit continuation entries | 10 | 10 |
| Results checked by independent curve-cardinality enumeration | 40 | 40 |
| Actual constructors | 100 | 100 |
| Visited nodes with local work checks | 91 | 91 |
| Exact arithmetic events | 337,165 | 318,318 |
| Norm-factor / coefficient-factor / sign splits | 16 / 1 / 2 | 16 / 1 / 2 |
| Trees with two successive splits | 2 | 2 |
| Constructed but unvisited siblings | 3 | 3 |
| Stopped right child after a successful left child | 1 | 1 |
| Disagreeing successful child answers | 1 | 1 |
| Earlier stored match before a later split | 1 | 1 |
| Certified-unit cache hits | 945 | 945 |
| Maximum reciprocal-cache precision | 96 | 96 |
| Maximum stored inherited-root width | 2 | 103 |

## Source execution and explicit continuation inputs

The 52 source-trace entries execute the actual `_trace_on_component` /
`TraceOnComponent` recursion. The Python observer retains the original
syntax tree and changes only recording hooks. The C# harness retains the
original recursion, LINQ enumeration/guard and complete point-attempt
bodies, using the same established arithmetic observers as the earlier
component checks. Original and instrumented results and tree states must
agree before a manual-model comparison is accepted.

The ten continuation entries exercise the source catch body on a
separately supplied, validated nonunit coordinate. Python extracts that
handler directly from the source syntax tree; C# extracts its source
statements. Each input has canonical coordinates below the component
degree, is nonzero, and has a nonunit norm. Signed components additionally
have a zero ordinate coefficient. The source computes the gcd, factors,
inverse, roots and both children itself.

These supplied coordinates are **not claimed to be failures reached by
a trace visit**. The receipt labels both entry kinds separately. The 52
source-trace runs produced seven proper norm splits. The general
coefficient/sign handlers, repeated continuation, long inherited roots
and two-child disagreement are also tested through the explicit
continuation interface. This distinction preserves the actual evidence
instead of attributing a supplied coordinate to a natural execution.

## Complete retained state and event correspondence

Every constructed occurrence gets its own identifier, including an
unvisited right sibling. The checker compares:

- its parent and child identities, visit/result status and split payload;
- before/start/after modulus, stored ordinate and full reciprocal cache;
- the cubic slot's readiness and exact value;
- every certified unit's two coordinate arrays, with canonical ordering
  used only for comparing set contents;
- the original curve inputs and Python's eager point/curve values.

C# getters remain lazy. Snapshots inspect storage directly and do not
force a cubic fill or projective getter. Their actual reads and reductions
are checked in the arithmetic stream. Python's observed cubic property is
also bypassed by snapshots so inspection cannot add a source read.

The event comparison includes constructor normalization, derivative and
inverse calls, explicit reductions, polynomial and pair operations, point
calls, unit queries/cache hits/insertions and ordered candidate matches.
Each constructor occurs once; the global derivative check occurs once at
the root and is absent from child visits. Child unit caches begin empty.

The two languages have intentionally different arithmetic event counts:
Python repeats some base point work, while C# executes some expressions
before a branch query and reads lazy coefficients. Each host is compared
against its own proved manual schedule, rather than requiring identical
instruction streams between hosts.

## Work, stopping paths and mathematical domain

The manual models reuse the already audited primitive arithmetic. A
retained visit changes only the starting state; it does not rerun
normalization or initialization. A computed split retains the parent
state and constructs both child models before visiting either. Every
constructor and local action is checked against the derived numeric
envelope in [the uniform retry proof](SCHOOF_UNIFORM_RETRY_WORK.md).

The full check sums all reached work and every final, waiting and
abandoned cubic potential. Positive conserved degree/sign weight bounds
the actual created tree. An unsigned degree-`d` root satisfies the proved
form

```text
raw constructor work + complete first-entry/retry work + retained potentials
  <= raw constructor allowance + first-entry allowance + (4*d - 2)*U.
```

The first-entry allowance occurs once. `U` is the derived common maximum
over degree/host price shapes; no descendant cost is supplied by a
successful native run. The degree-95/96/97 fixtures check both sides of
the reducer switch and actual reciprocal-cache growth. The long-root
fixtures keep the original global width even at degree-one children.

The Lean theorems retain their prime-field, bounded-input, canonical raw
input structure, squarefree/cubic-unit, stored-root and geometric
premises. Signed/nonmonic normalization and rejected-domain fixtures are
additional regression evidence; the tests do not enlarge a theorem's
domain. In particular the earlier-match fixture uses an index equal to
the characteristic: it exercises the work domain, not the etale-torsion
correctness theorem.

For the 40 fixtures in the geometric domain, the checker verifies
divisibility by the relevant division polynomial, squarefreeness, cubic
coprimality and any stored-root equation, and compares the returned trace
with direct enumeration of the finite-field curve. These finite checks
supplement the existing general Lean correctness theorem. They are not
substitutes for it or proofs about a native compiler/ABI.

## Reproduce and next exits

```console
python scripts/check_schoof_retry_work.py
```

The offline harness uses the existing .NET SDK and a generated NuGet
configuration with package sources cleared. No API key or network
service is needed. Development selections `--limit`, `--label` and
`--python-only` do not publish a full passing receipt.

The [current-source mathematical audit](benchmarks/mathematics-first-proofs.json) passes **5,896 exact endpoints** across **2,281 local source/audit modules**, with **2,288 main pins** current and standard axioms only. All **57 focused receipts** and **2,397 distinct focused pins** are current; seven configuration tests and lint/format checks pass. No Lean theorem or RAM cap changed in this validation step. The default remains 2048 MiB, with the existing documented 4096 MiB Hasse exceptions. Native source checkpoints: `915b5ad8`, `4ea09d0f`, `fc88be71`. The validator is also included in `python scripts/check.py` so the full repository check runs this arithmetic matrix. A repeated full successful run preserves the receipt byte-for-byte when its source inputs and results are unchanged; the checker publishes changed evidence atomically.

The next four proof exits are **A6d.2d** classical counter/CRT costs,
**A6d.2e** SEA controller/fallback costs, **A6e.1** prime/degree parameters
and **A6e.2** the supported asymptotic. See
[the ordered cost-gap map](SCHOOF_COUNTER_COST_GAPS.md). Protocol and
cryptographic-distribution work remains separately delegated.
