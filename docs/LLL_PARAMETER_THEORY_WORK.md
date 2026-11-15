# Complete parameterized LLL mathematics

This component completes all three P36-R1 repair packets. It checks **78
distinct public theorem names in five new sources**, with a fresh joined
literal standard-axiom query. The earlier [27-name control receipt](LLL_PARAMETER_CONTROL_WORK.md)
remains unchanged evidence of R1.1 alone. The P32-P36 result-level paper
crosswalk and its parent thirteen-paper join are still separate gates.

## Constructed execution and quantitative bound

For every rational `1/4 < delta < 1`, the actual parameterized descending
rounding/Lovasz controller constructs its complete output on every
independent finite rectangular integer basis. It derives the initial
Gram-Schmidt state, preserves the integer lattice, returns a reduced
basis, handles empty input and counts its own iterations. There is no
supplied successful output, trace, termination or reducedness premise.

`LllParameterQuantitative62` derives a concrete halving block

```text
N(delta) = ceil(1 / (1 - delta));
delta ^ N(delta) <= 1/2.
```

The proof uses Bernoulli's inequality and the actual parameter bound.
With input entries bounded by `2^height`, the actual total reducer has

```text
iterations <= rows - 1 + 2 * N(delta) * bitBudget(rows, columns, height),
bitBudget = rows^2 * (rows + columns + 2*height) + 1.
```

Both forward and retreat branches are counted. The initial potential
bound is derived from actual integer Gram determinants and input height;
neither the desired tail/decay law nor a successful iteration cap is an
assumption. For fixed delta this is polynomial in dimensions and height;
its explicit constant grows as delta approaches one.

## General quality and actual output

Write `alpha = 1/(delta-1/4) = 4/(4*delta-1)`. The 34 quality endpoints
prove adjacent and arbitrary Gram-Schmidt norm comparison, row bounds,
first-vector approximation against every nonzero lattice vector, all-row
approximation against independent competitors, actual attained squared
successive minima, full volume preservation and product/Hermite bounds.
The conclusions compose with the computed parameterized reducer and the
original input lattice and Gram determinant. Real squared-norm versions
are included; the underlying norms in the rational algebra are squared
Euclidean norms, not lengths with a missing square root.

The determinant statements retain their exact triangular exponent and
also cover rectangular bases and empty products. Quality alone is not
claimed to recover a specified hidden vector. The official fixed-data
row-one certificate and the separate finite-separation readout theorem
remain the accepted exposure routes on their actual domains.

## Exact default specialization and cost boundary

`LllParameterDefault62.execution_default_iff` identifies both directions
of the complete execution relation at `99/100`. Execution uniqueness then
proves equality of the full returned state and iteration count, and
`reduction_default` identifies the initialized complete reducer. The
quality constant is exactly `50/37`, and the derived halving block is
exactly 100. This is an equality with the existing source, not a comment
that two algorithms look similar.

The already checked complete degree-eleven elementary bit-work theorem
belongs to that default source and its fresh checker. The new general
family proves its parameter-sensitive iteration and quality bounds; it
does not silently assert that the existing default bit-work constant
uniformly covers arbitrary delta or its representation height. Nor does
it claim the paper's tighter complexity for a different source schedule.
Both mathematical host defaults remain unchanged. Python's optional
parameter falls in the new theoretical domain; the C# challenge route
uses its existing fixed default. Native API changes and execution
interpretation are not performed by this pure-mathematics repair.

## Verification, provenance and next action

All five final source checks have zero diagnostics on Lean 4.35.0-rc3
with `-M2048`; the full 78-name query allows standard axioms only.
One compiler runs at a time, with stable source/import hashes. The
3072 MiB OS ceiling follows the retained 2048 MiB import failure;
measured commitment is about 2.5-2.9 GiB. Exact sources and failed
development checks are retained separately. The selected existing local
proof dependencies are reused by hash rather than rebuilt.

The retained primary review pins the downloaded scan and inspected page
labels. Temporary PDF/PNG evidence was removed after inspection; it is
not required to read this report. The original parameter remark is a
confirmed source statement; this repair corrects our former proof scope,
not the paper.

```text
python -X utf8 outputs/research/mathematics/checkpoint_lll_parameter_full.py verify
```

The [full component receipt](benchmarks/lll-parameter-full-proofs.json)
closes P36-R1.1/R1.2/R1.3, not R10.4c.3 as a whole. Continue the actual
P32-P36 domain/sign/readout mapping and probability-premise audit. No
arbitrary-data success law or `2^-128` recovery bound is inferred from
LLL quality. Native programs, all six protected drafts and external
services remain untouched. Published combined baseline stays 8,691.
