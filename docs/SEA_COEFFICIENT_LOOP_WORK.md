# Coefficient-loop execution mathematics

The first source checkpoint adds **74 public endpoints in 12 modules**.
Direct source checks and one exact-name axiom query pass at **2048 MiB**,
using Lean **4.35.0-rc3** and standard axioms only. Individual source/audit
files are preserved. This is a source checkpoint; registration and the
combined publication follow after the remaining loop composition.
The published combined audit remains **8,113 endpoints** meanwhile.

The actual ODE loop now refines the existing power-series array at every
index. Its stored differential satisfies the derived coefficient relation;
initialized and future cells are handled explicitly. Its returned output
agrees with the direct quadratic recurrence and, at the allowed precision,
the formal Weierstrass coefficients. The caller supplies no recurrence
invariant or successful-prefix witness beyond the actual returned result.

Every literal scalar row has exactly one inverse. Its reached integer
prefix determines the denominator and its suffix is total arithmetic and
normalization. Actual row return is equivalent to a nonzero denominator
over a prime field. Consequently the actual ODE loop, for `p > 3`, returns
precisely when `2*T + 3 < p`; crossing the characteristic boundary returns
failure even for zero numerators. The complete direct-loop cost includes
zero allocation, both conditional seeds, all recurrence rows and failed
prefix propagation, with canonical cell bounds derived from actual outputs.

Still open in **A6d.2e.3c** are direct-loop correctness/completion,
the actual comparison of the two returned arrays and its complete wrapper
cost, then logarithm/exponential loops, retained powers, descending kernel
extraction and all final kernel checks. Existing scalar/ODE components are
closed for their stated domains; the entire coefficient/kernel gate is not.
No protocol, distribution, native runtime or new native replay claim is made.

See [the ordered queue](PURE_MATH_NEXT.md) and
[the scalar coefficient proof map](SEA_COEFFICIENT_WORK.md).
