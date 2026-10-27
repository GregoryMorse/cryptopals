# Classical counter: generated arithmetic and final order

**A6d.2d.3b closes 94 mathematical endpoints in eight modules.** This
completes the classical counter's arithmetic composition, including the
once-only curve guard. It uses the established fresh-preparation,
two-torsion, odd-torsion and factor/sign-retry proofs. Prime-search body
costs and their parameter bounds remain explicit follow-on components.

The fresh aggregate audit passes **6,122 exact endpoints** across
**2,351 local source/audit modules**, with **2,358 main pins** current.
All 94 new names and all previous 6,028 names are present; only
`propext`, `Quot.sound` and `Classical.choice` occur. All 61 focused
receipts and 2,478 distinct focused pins are current. Eight
configuration tests and owned Python lint/format pass. The 124-case native
receipt is byte-stable on replay. Root/selection modules retain 2048 MiB;
the inherited cardinality/retry-cost union uses 4096 MiB. Existing caps
are preserved. Source checkpoint: `a060b860`.

## Exact proof exits

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| [PythonSquareRootPolicyWork](../lean/PythonSquareRootPolicyWork.lean) | 15 | The degree-two specialization of `integer_root` computes the floor square root. Small and bit-length exits, shifted initialization, all Newton rounds, the final stopping round and repeated degree arithmetic have explicit bit-work bounds. |
| [SchoofCounterRootPolicyWork](../lean/SchoofCounterRootPolicyWork.lean) | 12 | The actual Python/C# initial/final root lifetimes, bound construction, exact Hasse/elementary widths, complete root costs and bit lengths. |
| [SchoofCounterSelectionWork](../lean/SchoofCounterSelectionWork.lean) | 17 | Actual stopping prefix, characteristic skips, chosen/visited/remaining lists, accumulated modulus, cursor capacity, final failed while test, search events and complete controller allowance. |
| [SchoofCounterResidueWork](../lean/SchoofCounterResidueWork.lean) | 9 | A certified selected prime constructs its own typed two/odd call. Generated results equal the actual trace residue; complete arithmetic and retained retry potential are bounded. Distinct selected primes derive the CRT coprimality invariant. |
| [SchoofCounterInterleavedWork](../lean/SchoofCounterInterleavedWork.lean) | 10 | Actual fresh residue generation interleaves with computed manual CRT inverses/updates. Callback records precede inverse attempts. All paid prefixes, emitted records and retained work survive rejection. Source erasure, final bounds, exact modulus and actual trace recovery compose. |
| [SchoofCounterSelectedWork](../lean/SchoofCounterSelectedWork.lean) | 11 | The computed stopping prefix supplies its own calls, coprimality and sufficiently wide modulus. Prefix cursor/search observations, chosen indices and selection costs are derived. No trace or correct-residue oracle is an input. |
| [SchoofCounterBoundaryWork](../lean/SchoofCounterBoundaryWork.lean) | 13 | Root policies, selection, fresh residues, interleaved CRT, final centering/check and order subtraction compose. The result is the actual curve cardinality; source search/chosen observations, callback counts, root counts and all core work are proved. |
| [SchoofCheckedCounterWork](../lean/SchoofCheckedCounterWork.lean) | 7 | The signed discriminant guard runs once, derives the ellipticity instance internally and feeds the counter. Rejection performs no roots or residues. Both outcomes have a composed bound and accepted inputs return the actual order. |

Each adjacent `Audit*.lean` file prints every theorem's exact axiom set.
The [focused receipt](benchmarks/schoof-counter-boundary-work-proofs.json)
records the names, current source pins and compilation caps.

## Stated domain and source correspondence

The universal result assumes a prime field, original signed coefficients
within the stated working height, and a distinct certified candidate prime
stream whose product after removing the field characteristic is wider
than twice the stopping bound. Nonsingularity is derived from the actual
input guard. Residues, inverse success, selected stopping position and the
actual cardinality are derived, rather than supplied as certificates.

The source's ordinary stream begins at two and advances to the next prime;
the odd route prepares a characteristic-free prefix before processing it.
The selection theorem is general over a supplied certified stream. Native
checks instantiate both actual streams. Existing exact prime-search
correctness/termination supplies the mathematical search foundation;
bounding every tested candidate and trial division in field bit size is
still A6e.1. Equivalence of the preselected cursor assumes a
characteristic-free stream, matching its actual producer.

Python always computes one initial root, including for the elementary
bound. Its odd route uses `integer_root(field, 2)` and reuses the result.
C# computes two roots on the Hasse route and none on the elementary route.
The normal Python `isqrt` remains the library reference; replacing that
reference by `integer_sqrt_manual` is the explicit non-library proof route.
The checker exercises both replacements. No implementation-cost theorem
about the platform's square-root library is asserted.

Selection retains the final failed while test and the normal route's
unused next-prime advance after its final appended residue. A characteristic
skip changes neither the CRT modulus nor the residue cursor. The
preselected read allowance uses the original array capacity, including
its last reached entry. The callback is observed after residue validation
and before manual CRT inversion, matching both current sources.

The decorated reports give a conservative arithmetic cost decomposition
for the native algorithms, rather than a cost semantics for Lean's own
interpreter. Their allowances use known field/curve inputs, bit heights,
selected primes and interval widths. The unknown trace and actual
cardinality are never budget inputs. Hypothetical early CRT failures
retain paid prefix work; the genuine prime/curve domain derives complete
processing and exact recovery.

## Explicit external fees and remaining mathematics

The once-only field predicate, odd-prefix preparation, normal next-prime
search and arbitrary user callback bodies have explicit separate work
terms. The proven root/controller/residue/CRT/order sum does not price
those bodies as constants. The preselected route charges its preparation
separately even though it makes no next-prime calls inside the residue
loop. Probabilistic predicate soundness is outside this deterministic
prime-field theorem.

The remaining pure-mathematics exits, in order, are:

1. **A6d.2e:** complete SEA controller/fallback coefficient bit-work.
2. **A6e.1:** actual tested prime candidates, selected prime and polynomial
   degrees, and accumulated modulus size, as functions of field bit size.
3. **A6e.2:** substitution into the full budgets and a precisely supported
   classical/SEA asymptotic, keeping faster expectations explicit.

See [the ordered cost map](SCHOOF_COUNTER_COST_GAPS.md). Protocols,
cryptographic output-distribution assumptions and whole-challenge recovery
accounting remain in the delegated workstream.

## Native mathematical evidence

The [counter receipt](benchmarks/schoof-counter-boundary-work-checks.json)
checks **124 cases per route**, covering the C# source counter, Python's
reference root and Python's manual-root replacement. Each route includes
112 accepted cases, 12 guard rejections, 358 generated residues, 179
callbacks, eight characteristic skips and twelve unused final advances
that return the characteristic. All four elementary/odd policy
combinations and callback on/off are tested. Signed coefficients reach
258 bits.

The harness copies the current C# polynomial/torsion classes, actual
residue algorithms and counter statements. Its external field/search
predicate uses an exact trial-division reference over this small matrix;
Python keeps its actual predicate. Cardinalities are independently
enumerated only after the genuine torsion algorithms generate their
answers. CRT temporaries, inverse inputs and final checks are also
checked against the existing arithmetic models.

The separately pinned fresh-prime, two-torsion and full retry receipts
validate the internal arithmetic. This new matrix observes the counter
boundary; it does not claim to retrace every internal polynomial primitive
or prove native compiler/ABI correctness. It runs offline and is included
in `scripts/check.py`.
