# Canonical point signs, signed CRT and complete bounded completion

Checkpoint: 2026-10-26. This closes the mathematical **A2** round with
**91 exact endpoints** in eight modules. Each source compiles without
diagnostics on Lean 4.35.0-rc3 at `-M 2048`. The combined audit passes
**4,495 exact endpoints** over **1,920 local modules**, with **1,927 current
pinned inputs**. Only `propext`, `Quot.sound` and `Classical.choice` occur.
This gate's source/audit targets and exact queries uses `-M 2048`; retained
dependency caps are unchanged. See [the A2 receipt](benchmarks/residue-completion-proofs.json)
and [the combined receipt](benchmarks/mathematics-first-proofs.json).

## Exact proof map

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| `CanonicalRootSigns` | 13 | The actual manual canonical root and its normalized negative enumerate every canonical integer root. Absence, minimum-root selection, signed normalization, involution, exact length, repeated zero and distinct nonzero signs are covered. |
| `BoundedResidueCompletion` | 11 | Exact inclusive quotient interval, integer reconstruction and residue fibers; the finite candidate set equals all canonical scalars in the represented residue classes. Zero/one shortcuts and the reduced-base group equation follow. |
| `FiniteResidueGroupCompletion` | 15 | Computed optional proposal, verification, deterministic bounded-log fallback and first-return controller. Every return is canonical and verified. A covered point/residue guarantees a return, without a premise that the optimizer succeeds. Pair counts and exhaustion counts are explicit. |
| `SignedCrtRepresentatives` | 9 | Every branch of the complete manual signed-CRT enumeration has the same computed LCM period. Canonical natural representatives, duplicate removal and sorting retain exactly the signed congruence solution set, with at most `2^n` representatives. |
| `CanonicalPointSigns` | 10 | Computed manual point lifting, its curve-equation guard and actual point negation supply exactly the complete finite x-coordinate fiber. No successful-root or supplied point-lift certificate is assumed. |
| `CanonicalResidueCompletion` | 8 | Complete composition of those point signs, arbitrary canonical residue lists and the computed controller. Exact-order bases identify the full scalar sign class, including zero. Manual signed-CRT coverage composes directly; pair work is at most twice the residue count. |
| `ConcreteCanonicalResidueCompletion` | 19 | Full published scalar interval, actual Montgomery-to-short coordinate conversion, both root signs, seven mathematical unsigned residues and their complete manual CRT representatives. At most four pair attempts for two narrowed residues or 256 for all seven-factor combinations; exact maximum quotient and search width. |
| `ConcreteCompletionValidation` | 6 | The actual integer x-only ladder comparison equals short-coordinate validation throughout the canonical candidate interval. The identity/zero-encoding case is ruled out correctly for a positive public scalar. Every released result passes the integer check. |

## Roots and canonical point signs

The canonical root program from M11/M16 returns the smaller nonnegative
root. Its pair `[r,(-r) mod p]` is the entire root set for an odd prime.
The source traversal keeps two equal entries at zero; the proof does too.
For a nonzero square, the two entries are distinct. A nonsquare returns
an empty list. Every returned integer is canonical.

The point program uses the same manual root computation, checks the
actual short-curve equation and constructs the nonsingular point under
the explicit elliptic-curve domain. The list `[P,-P]` contains exactly
all points with the supplied finite coordinate. This is proved from the
computed lift and its guard, not from a supplied successful root. Both
possible orientations of the public point are therefore available.

## Complete signed CRT and quotient arithmetic

The manual CRT route permits signed residues and overlapping positive
moduli. The common period is its computed LCM fold; it is not assumed to
be the product. Sign enumeration changes residues while preserving that
period. After conversion to natural canonical representatives, duplicate
removal and ascending sort preserve exactly the represented solution set.
This includes zero and coincident signs. There are at most `2^n` entries.

For a canonical residue `r`, stride `m>0` and scalar limit `N`, define

```text
U = (N-1-r) // m
c = r + q*m.
```

When `r<N`, `q<=U` is equivalent to `c<N`. The computed quotient of every
canonical scalar reconstructs it exactly; all candidates in a residue
fiber and only those candidates are represented. The group equation is
`c*B = r*B + q*(m*B)`. The zero shortcut returns `r`. The one-step shortcut
returns `r+m`; its canonical bound uses the explicit `2*m<=N` domain.
That condition is discharged numerically for the published parameters.

## Computed controller and deterministic fallback

The controller visits each point sign and each residue in order. It
models the zero and one-step shortcuts, a checked optional quotient
proposal, and the complete deterministic bounded-group fallback. Every
release passes the mathematical public-coordinate check.

No probability of optimizer success is needed. An absent, incorrect or
out-of-range proposal does not remove the complete fallback. The proposal
model checks the interval explicitly; `proposed_existing_guard` proves
this check is redundant when the proposal provider already returns only
bounded quotients. Both actual source kangaroo helpers have that return
guard and verify their group result before returning. This round does
not prove a random-walk success law.

The fallback reuses the proved first-match bounded group search. A true
point and its canonical residue give a quotient inside the exact interval,
so that point/residue attempt cannot exhaust. Earlier successful attempts
are also canonical and satisfy the public observation. An exact base
order then restricts every return to the intended scalar or its normalized
opposite. The zero scalar has only the zero representative in that class.

The general `complete` computation takes the public coordinate and residue
list. The concrete `finish value` wrapper is theorem shorthand for invoking
that public-input computation on the public coordinate of `value`; the
scalar is quantified in the correctness theorem, not passed into the
candidate search. Its proposed quotients can be arbitrary functions of
the candidate point and residue.

## Full published domain and limits

The concrete result holds for **every** `1<=value<29246302889428143187362802287225875743`.
It derives the actual short coordinate from the integer public ladder and
the existing proved change of variables. The complete manual canonical
lift includes the corresponding group point; the integer validation
comparison is proved equivalent to the short-coordinate comparison,
including the otherwise ambiguous integer zero encoding.

For two narrowed canonical residues containing the true residue, there
are at most **four point/residue attempts**. The full mathematical
seven-factor unsigned residues also supply coverage internally through
the newly connected manual CRT route, with at most **256 attempts**.
The largest inclusive quotient is **785,764,257,006**, and the bounded
search width is at most **886,434**. These are mathematical work/entry
bounds, not wall-clock or operating-system memory promises.

The point/sign/CRT/completion mathematics is deterministic on its stated
domain. The returned class is the inherent two-sign public-coordinate
class; final transcript discrimination remains a separate parent-row
obligation. Whether a real oracle supplies the specified mathematical
unsigned residues, or a narrowed list retains them, is also a separate
security/protocol bridge. No fresh cryptographic sampling law or complete
Challenge 60 failure bound is claimed here.

## Native arithmetic checks

Run `python scripts/check_residue_completion_routes.py`. The
[pinned receipt](benchmarks/residue-completion-host-routes.json) passes:

- **2,553 root-sign cases** on 33 nonsingular small odd-prime curves,
  independently enumerating the full ordinate fiber and checking both
  source point-lift routes, negation, signed coordinates and repeated zero.
- **Nine signed-CRT fixtures**, including zero, wraparound and values
  beyond the base order, against an independent closed CRT formula.
  Python executes the actual source sign loop in both arithmetic routes;
  C# replays its inline mask fragment using both CRT routes.
- **42 bounded group searches**, including identity targets, early repeated
  baby points and interval endpoints. Both actual optimized batched helpers
  and their manual alternatives match independent affine enumeration.
- **Six actual source completion shortcuts**, covering zero and one
  quotients on the published curve. Python confirms the optimizer/fallback
  is not called in these fixtures; C# checks the same returned scalars.

Python's manual routes run with native `pow` disabled. C# and its reflection
helper compile without warnings or errors. The full 886,434-entry fallback
is covered by the general mathematical interval proof; it is not replayed
as a new full-size fixture in this check. No exchange, tag or protocol
function runs, and no native solution implementation changed in this round.

A3a is next: the literal historical word multiplication/reduction program.
The standard canonical group formulas do not establish historical
noncanonical word-to-point propagation. That distinction remains explicit
in [the mathematical queue](MATHEMATICAL_GAPS.md).
