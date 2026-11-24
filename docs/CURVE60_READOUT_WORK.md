# Challenge 60: ordered mathematical completion

Challenge 59 is accepted in commit `44004f76`. Challenge 60 is pending.
This pass inspects and changes mathematical sources only. Challenges 47 and 48
remain open; native protocol sources and execution remain separate.

The official specification is https://cryptopals.com/sets/8/challenges/60.txt.
The accepted P27/P31 scope supplies the reduced integer/projective ladder,
curve/twist count identity, exact group geometry, complete signed CRT and
finite logarithm completion. Their general premises must be joined to actual
public inputs and observations; fixture checks alone cannot accept this row.

## F15-R1: actual reduced-coordinate information

Prove the zero/infinity identification explicitly. On an odd-period subgroup,
a point of finite coordinate u=0 would be nontrivial two-torsion, hence cannot
occur. The reduced encoding then identifies exactly a point and its negative.
Use this for both the base subgroup and the odd twist subgroups. Keep the
u=1 parity ladder, all exceptional inputs and the full 128-bit scalar domain.
F15-R1 and F15-R2 are checked in the partial [foundations receipt](TWIST60_FOUNDATIONS.md). The complete F15/challenge-60 disposition remains pending.

## F15-R2: computed orders, factors and source admissions

Run the general completed original Schoof/SEA counter on the main curve,
then derive the twist count from the proved paired count identity. Do not
misuse the challenge-59 label wrapper, which only enumerates its three
alternate curves. Produce the small-factor plan by the manual trial program;
use the seven published factors as proof conclusions, not runtime inputs.
The factor limit is 2^24. The remaining cofactor is 4*1571528514013.

The mathematical source predicate must use the manual quadratic-character
and reduced integer ladder programs. Start coordinate cursors independently
of successful witnesses. The existing seed-6 and seed-1000 certificates can
prove finite prefix bounds without becoming point inputs to the client.
Derive exact orders from actual projection and order screens. Charge rejected
coordinates and every counter admission/fallback branch.

## F15-R3: observed residues, all signs and complete recovery

The checked [readout composition](benchmarks/twist60-readout-composition-proofs.json)
bridge now proves the public finite
scan collects the true unsigned residues under explicit per-order separation,
and the seven-factor signed CRT list contains the true class modulo
37220200115549684379403037 among at most 128 branches. Its scan work is at
most the sum of the seven half-order budgets. The separation premise and the
whole candidate readout remain open.

Implement a public first-match scan taking observed tags, with no secret in
its program arguments. Derive unsigned residues using the actual ladder and
the R1 coordinate-fiber theorem. Enumerate all compatible signed CRT branches;
retain zero/coincident signs and the true branch. Extra combined-order
observations filter candidates rather than supplying a correct sign mask.

Compose both public root lifts with the actual bounded logarithm and complete
manual fallback. The public zero case must be derived, not assumed away.
Classify the u=1 parity observation from the actual two candidate tags, then
use the odd base-order parity theorem to select the exact scalar. No correct
residue, sign, quotient, successful walk or parity bit is a client input.
The raw CRT alternative can avoid relying on library sorting/deduplication;
any optimized alternative must retain the same complete mathematical route.

## F15-R4: full failure and finite work

Use explicit finite canonical-input KDF/MAC laws. Never assign a tiny random
collision probability to deterministic equal x-coordinates. Define the whole
wrong-or-absent event of the composed client, including classification,
source exhaustion, CRT rejection, branch caps and fallback. Derive <=2^-128
with all comparison and discarded-work terms. Bound every branch, even if
false tag matches prevent the usual two-candidate narrowing.

Only after literal-name/standard-axiom checks and the full result receipt
passes may F15/challenge 60 be accepted and work proceed to 61. Keep the
published combined baseline unchanged until the fresh combined release.

## Checked checkpoint and next action

Seventeen fresh source/query checks passed, covering 2,504 new mathematical theorems and 93 literal standard-axiom endpoints. The immutable record is `docs/benchmarks/twist60-foundations-math-proofs.json`. F15-R1/R2 are checked; F15-R3/R4 remain pending. The four precise remaining joins are listed in [TWIST60_FOUNDATIONS.md](TWIST60_FOUNDATIONS.md#remaining-joins-in-execution-order). Keep count-dependent program functions dynamic: the reference-count readout lemmas are proof normal forms, not permission to hardcode the count in the final client.
