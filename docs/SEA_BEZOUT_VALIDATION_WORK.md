# Bézout validation mathematics

Source checkpoint: **2026-11-04**. Both complete independent Bézout calls
are source-proved in **50 endpoints across thirteen modules**, including
the preceding fourteen division/extended-Euclid foundation endpoints.
Every source has zero diagnostics and every exact name passes standard-axiom
checking at **2048 MiB**, **Lean 4.35.0-rc3**. The
[source receipt](benchmarks/sea-bezout-completion-source-checkpoint.json)
pins all names, axiom sets, sources, audits and compiler results.
The [registered publication](benchmarks/sea-bezout-proofs.json) passes the
combined **8,691-endpoint** freshness/axiom audit, preserving all 8,641 preceding
names and axiom sets: 3,524 local modules, 3,531 main pins, 87 current focused
receipts, 26 configuration tests and owned lint. The separate fifty-endpoint
query retains 2048 MiB; all twenty-one prior groups, counts and caps are
unchanged. Fresh membership, the full validation wrapper and complete
Elkies/SEA costs remain open.

The original modulus is `low++[1]`, with arbitrary signed interior
coefficients and positive degree. Reducing its coefficients preserves its
polynomial and length. This establishes the positive-degree remainder-one
argument without assuming canonical original coefficients. The value may
be longer than the modulus, including a cubic against a degree-one or
degree-two kernel.

The source-shaped extended Euclidean algorithm computes every quotient and
coefficient update, including the last discarded update. Raw initial
coefficients have their original bit envelope; later remainder and
coefficient buffers are canonical. The terminal length-one test is
equivalent to a unit gcd. Empty values reject for a positive-degree monic
kernel; a reached singleton is canonical. Both leading inverses are
connected to the terminating manual scalar algorithm, with leading-one
inverse proved exactly one.

The complete inverse includes nonunit rejection, terminal scalar inverse,
coefficient scaling, reduction against the raw kernel, fast product,
division and both internal literal reconstruction guards. Its successful
result has a derived canonical degree bound and a polynomial identity;
no successful inverse, trace or intermediate envelope is supplied by a caller.

Each **external** call then independently executes its schoolbook product,
raw-kernel division, remainder-one comparison, schoolbook reconstruction,
addition and equality test. Schoolbook normalization and actual trailing-zero
trim checks are charged. Python's skipped-zero rows and C#'s full rows have
the same mathematical result and retain their respective costs. The
inverse's internal fast checks do not replace either external execution.

Both calls execute in the actual short-circuit order: a failed first call
skips the second. Failure-prefix, call-count and accepted-uses-both theorems
are proved. The complete prepared derivative/cubic checks have exactly the
same field acceptance predicate as the preceding gcd screens. This still
does not certify prime-order torsion; fresh division-polynomial membership
is a separate remaining obligation.

This stage prices the calls on arrays already prepared for the preceding
gcd screens; that earlier stage retains their preparation cost.

The final budget uses only the original kernel length, field size and raw
coefficient bit bound. The prepared value bound is `max (length-1) 4` and
the common Euclidean width is derived before execution. All final inverse,
quotient and reconstruction widths are proved from that initial potential.
No assumed callback cost, successful transcript or supplied intermediate
size is a premise. Both failed and accepted paths are covered.

| Module | Checked endpoints |
| --- | ---: |
| `SEABezoutRawRowWork` | 3 |
| `SEABezoutRawDivisionLoop` | 3 |
| `SEABezoutRawDivisionWork` | 4 |
| `SEABezoutRawEuclidWork` | 4 |
| `SEABezoutRawCertificate` | 3 |
| `SEABezoutRawFinishWork` | 2 |
| `SEABezoutRawTerminal` | 4 |
| `SEABezoutRawInverseExecution` | 7 |
| `SEABezoutSchoolbookWork` | 4 |
| `SEABezoutExternalWork` | 3 |
| `SEABezoutAttemptWork` | 4 |
| `SEABezoutOrderedChecks` | 6 |
| `SEABezoutUniformWork` | 3 |

Fresh membership (**3d.1e**) is separately [source-closed in 26 endpoints](SEA_MEMBERSHIP_VALIDATION_WORK.md),
pending combined registration. Next register it and proceed to the signed
scan and the remaining [ordered packages](PURE_MATH_NEXT.md).

The scope is mathematical algorithm models and arithmetic bit work,
including the stated loop/comparison/trim charges. No literal AST/compiler,
library, native allocator or wall-clock verification is claimed. Permanent
individual audits retain all fifty names. The temporary aggregate query
was removed only after checking its exact hash; its query evidence is
retained in the self-contained receipt. Earlier foundation evidence remains
in [the fourteen-endpoint checkpoint](benchmarks/sea-bezout-raw-source-checkpoint.json).
