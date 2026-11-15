# Completed full-parameter LLL repair

**All P36-R1 packets now pass:** the [full theory package](LLL_PARAMETER_THEORY_WORK.md)
checks 78 new exact theorem names in five sources, with a fresh joined
standard-axiom query. The [earlier control package](LLL_PARAMETER_CONTROL_WORK.md)
checks its 27-name subset. The original 1.5-3-hour reserve is fully retired.
The P32-P36 paper map and parent gates remain open.

R10.4c.3's P36 audit found a precise mismatch. The accepted complete
source, termination, work and quality proofs use `delta = 99/100`.
The execution contract also requires theory throughout `1/4 < delta < 1`.
Python's optional delta parameter admits that interval; the C# challenge
route and both default routes use 99/100. The existing default and fixed
numerical proofs remain accepted and are not rebuilt or weakened.

The [1982 primary paper](https://www.math.ucdavis.edu/~deloera/MISC/LA-BIBLIO/trunk/Lovasz/LovaszLenstraLenstrafactor.pdf)
was downloaded with SHA-256
`dabefb8bcfb5dbb8b36a43745081f8ab6f18aadc85b1e252fd7c85abefc5f704`.
PDF pages 2-5, printed 28-31, were visually inspected. Printed page 29
explicitly allows replacing 3/4 by any parameter strictly between 1/4
and 1; its Proposition 1.6 remark replaces the powers of 2 by powers of
`4/(4*delta-1)`. This is missing required mathematics in our scope,
not a paper erratum. The scanned PDF has no extractable text.

## Exact domain and reusable construction

Use finite rectangular integer bases, independence over Q, exact rational
Gram-Schmidt and the actual descending half-away nearest-integer loop.
The initial state, positive norms and reconstruction are derived from
the basis. A rational parameter contains its actual value and proofs of
`1/4 < delta < 1`. Reuse the accepted size-reduction, swap, lattice,
Gram-determinant, norm-product and input-height facts. Keep unused upper
coefficient cells unconstrained. Count both forward and retreat branches.

The generic squared-norm approximation constant is
`alpha = 1 / (delta - 1/4)`. It is greater than one throughout the domain.
Every swap shrinks the positive integer Gram potential by a factor less
than delta. A derived finite halving-block length, rather than a supplied
decay/cost hypothesis, gives the quantitative iteration bound. Its
parameter dependence must be explicit as delta approaches one.

## Ordered internal rounds

| Repair round | Required mathematical exit | Reused inputs | Initial focused hours |
| --- | --- | --- | ---: |
| P36-R1.1 | Checked: actual parameterized iteration/prefix invariants, total completion, reducedness and lattice preservation on independent input. Both empty and nonempty row cases are handled. | `LllIteration62`, `LllReducedPrefix62`, `LllIntegerPotential62`, `LllStateInitialization62`, `LllTermination62` | 0.5-1 |
| P36-R1.2 | Checked: derived delta-dependent halving/swap/iteration bound and general first/all-row, successive-minimum and determinant quality, composed with the actual parameterized output. | `LllInputHeight62`, `LllWorkBound62`, general local Lovasz algebra, integer-coordinate and Gram determinant lemmas | 0.75-1.5 |
| P36-R1.3 | Checked: exact default-parameter source specialization, full source/name/axiom query, domain/cost reconciliation and paper-map integration. Keep default complete bit-work and general parameter-sensitive bounds accurately distinguished. | Accepted 99/100 source and numerical/readout receipts; new parameter family | 0.25-0.5 |

Original registered reserve: **1.5-3 focused hours plus builds**, low confidence; now fully retired.
Register it before implementation and retire only checked repair packets.
No package is checked merely because its source is prepared.

R1.1 must construct the loop from the actual arithmetic operations.
R1.2 cannot assume a successful output, an iteration count, or the desired
approximation/decay conclusion. R1.3 must identify the default execution,
not just note similar definitions. All required proof bodies and exact
names must pass with standard axioms and stable selected source hashes.

This repair does not prove hidden-vector exposure for arbitrary samples.
The official fixed data has an exact row-one execution certificate;
the stronger first-vector gap is false there. General readout retains its
proved finite separation domain unless an actual complete fallback is
supplied. No paper's asymptotic success law is silently transferred to
the challenge's fresh low-bit-biased samples.

The parent P32-P36 paper audit, thirteen-paper join, A6e.2 and whole goal
remain open. Continue at R10.4c.3/L1 while reusing all completed repairs.
