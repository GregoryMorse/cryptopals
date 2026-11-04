# One-image Frobenius mathematics

Source checkpoint: **2026-11-04**. The image-computation core of
**A6d.2e.3d.2a** has **27 endpoints across four modules**, checked with
**Lean 4.35.0-rc3** at **2048 MiB**, with zero source diagnostics and an
exact-name standard-axiom audit. The [source receipt](benchmarks/sea-elkies-image-source-checkpoint.json)
retains source hashes, every theorem name, its axiom set, direct compiler
results and the verified aggregate-query hash. Combined registration is
pending. Complete seed/constructor composition and the signed scan remain
open; this checkpoint does not close the whole subgate.

The source schedules differ:

In the actual scan the exponent is the validated field characteristic p.
The generic exponent lemmas retain their explicit natural/odd-exponent
domains; input-header and constructor composition remain the next step.

| Route | Actual one-image computation |
| --- | --- |
| Python | Ordinary polynomial power of stored X to p; ordinary polynomial power of the stored cubic to (p−1)/2; projection of the latter times the ordinate. |
| C# | A fresh X property read and a full quotient-pair power to p; a fresh Y property read and a second full quotient-pair power to p. |

The older classical Frobenius helper prepares two images. Its four-power
schedule is not used here. The existing manual binary-power, reciprocal
reduction, five-product pair arithmetic and projection theorems supply the
actual primitive programs and their work bounds. The unused final square
remains in each binary power. No callback cost or successful image transcript
is a premise.

The ordinate adapter distinguishes Python's stored-value read, C#'s
symbolic ordinate and C#'s reduction of an optional raw linear root on
**each** property read. It proves boundedness, canonical/length invariants,
manual-reduction agreement and value meaning. Those reads preserve the
lazy-cubic potential while retaining changes to the reciprocal cache.

Python's two ordinary powers and projection preserve that potential.
The C# proof threads the full shared state through both powers and reads,
telescoping the actual lazy-cubic fill cost. Its first positive pair power
fills the cubic cache even when a multiplied ordinate component is zero.
Canonical output coordinates and bounded cache state are proved for both
routes. Raw signed cubic/root coefficient heights are explicit inputs to
these core bounds; deriving them from the original constructor is the next
composition step.

Over **every field extension** and at **every root of the quotient modulus**,
the Python and C# source computations evaluate to `(x^p,y^p,1)` under the
stated curve and prepared-input conditions. The general exponent form is
also proved. Python's half-power identity uses the explicit odd-exponent
condition; C#'s full-pair proof works for every natural exponent. The
unsplit C# theorem verifies both ordinate signs. An optional selected root
has its value meaning as an explicit premise, to be supplied by the
constructor/split proofs. The two routes need not use the same intermediate
pair representation.

| Module | Checked endpoints |
| --- | ---: |
| `SEAElkiesOrdinateRead` | 11 |
| `SEAElkiesPythonImageWork` | 7 |
| `SEAElkiesCSharpImageWork` | 5 |
| `SEAElkiesImageMeaning` | 4 |

The next ordered exits are:

1. **Finish 3d.2a:** compose the seed-point reads and actual component
   constructor with this core. C# reads X and Y once for the seed and again
   for the powers. Derive Python's stored X/cubic/root conditions and all
   original signed-input degree/height bounds, including rejected
   constructor prefixes. Start with the fresh reciprocal/lazy-cubic state;
   derive each cache condition from its executed constructor.
2. **3d.2b:** execute and price the homogeneous kernel program. Bridge the
   original ascending coefficient array to its descending Horner traversal.
3. **3d.2c–d:** compose both sign comparisons, closure rejection, negation,
   cache queries and match appends; prove the exact d-row/d−1-advance scan,
   uniqueness and eigenvalue/trace meaning.
4. Continue with eager recursive splits, the checked wrapper and complete
   Elkies attempt in the [ordered queue](PURE_MATH_NEXT.md).

The five coarse mathematical gates remain Elkies, Atkin, the SEA
controller/fallback, auxiliary-prime bounds and final complexity
substitution. This is a mathematical algorithm and bit-work model. It
does not claim literal AST/compiler, native allocator or wall-clock
verification. Protocol/recovery sources were not changed. Permanent
individual audit files retain all 27 names; the temporary aggregate query
was removed after its exact source hash was verified, and its self-contained
receipt retains the evidence.
