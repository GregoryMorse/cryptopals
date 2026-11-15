# P21-P24: RC4 mathematical scope and probability review

This review covers the all-bin single-byte estimator, exact integer score
and margin arithmetic, moment/calibration tails, the whole thirty-byte
release event, cached observations and the supporting papers' actual
probability models. It adds no native implementation or sampling job.
The complete conditional recovery route keeps `H_RC4` explicit.

## Adopted primary subsets

| Paper | Required subset and proof boundary |
| --- | --- |
| P21, AlFardan et al. | Full paper dated 2013-07-08, sections 3.1, 4.1/Algorithm 4 and relevant 5.1 experiments. The all-bin XOR-shifted score uses all 256 bins. Double-byte, live TLS and WPA machinery are outside this challenge's subset. The paper's 2^44-key experiment and the separately published 2^45 table retain distinct provenance. |
| P22, Sen Gupta et al. | SAC 2011 Theorem 9 and its needed model premises. The complementary-event distribution is assumed. Visually confirmed P22-E1 corrects its scalar mixture simplification; it does not prove the actual population law. Other key recovery/correlation results are outside the supporting scope. |
| P23, Sarkar et al. | Preprint section 4, Theorems 10/11; journal Theorems 11/12. The key-length multiples include positions 16 and 32. The model uses unquantified approximation/random association, which cannot supply a rigorous one-sided error term. Other state anomalies are context. |
| P24, Maitra–Paul–Sen Gupta | Lemma 1, Equation 8 and Corollary 1 for the relevant zero-bin derivation. The authors identify ideal-randomness approximations and a difference from 16-byte-key observations. One bin's bound alone does not bound every XOR-shift score. Other broadcast strategies are comparison context. |

## Complete conditional event and budgets

`RC4HostResult56.finish_failure_iff` identifies the actual modeled bad event
as operational calibration rejection **or** whole-cookie recovery failure.
Recovery failure includes a wrong selected byte and any missing strict
margin, so a true candidate that loses or is rejected is counted. The
public parent theorem bounds `finish != some cookie`; no successful-only
or accepted-only event substitutes for it.

Under independent uniform 128-bit keys within each calibration/attack
sample, the separate product law for calibration and attack, and `H_RC4`:

| Included event | Allocation |
| --- | ---: |
| Operational calibration rejects | `2^-130` |
| Some one of thirty selected bytes is wrong or lacks its required margin | `2^-129` |
| Whole wrong-or-no-release union | `3*2^-130 < 2^-128` |

Positions 16 and 32 may share a key. The proof does not require them,
different rivals or different alignments to be mutually independent.
Independence within each alignment and the exact uniform-key marginals
remain explicit. The operational calibration budget is `100*2^29` keys;
the attack uses sixteen alignments of 1,016,985,400 queries. Their total
is 69,958,857,600 physical queries, within signed 64-bit range. The theorem
models completion of these finite draws; OS resource failures are separate.

The independent predeclared `2^39`-key validation is supporting evidence.
Its false-certification bound is `2^-130`; a separate theorem bounds the
joint event of validation passing and later operational failure. It does
not bound validation rejection or give a posterior probability for `H_RC4`.
It is not substituted for the user-approved full conditional recovery law.

## Confirmed local erratum and model limitations

P22-E1: with `c` the conditional probability, the stated mixture is
`c/N+(1-1/N)/N = 1/N+(N*c-1)/N^2`. Theorem 9 and its proof print
`1/N+(c-1)/N^2`. At `N=256,c=7/256`, the mixture gives the positive
`6/N^2` bias used by the following illustration; the printed expression
instead falls below `1/N`. The primary author PDF was visually inspected
at PDF page 16. Its hash and removed render's hash are retained in
`outputs/research/mathematics/rc4-primary-mixture-review.json`.

The corrected algebra is proved over arbitrary nonzero rational `N` and
rational `c`, with a finite-event partition theorem and explicit component
mass premises. No actual RC4 randomness is inferred from those premises.
Approximate formulas, key reuse and permutation-support differences remain
model limitations, separate from this confirmed local arithmetic error.

## Verification and release boundary

The scope check reuses the accepted 222-module/102-endpoint clean baseline
and the exact 115-name squared-distance certificate receipt. Current
baseline proof/definition bodies match after import-only normalization;
the import/scheduling changes still require R11's fresh combined build.
The small supporting sources and new mixture algebra receive isolated
source checks and a complete literal-name standard-axiom query. This does
not relabel older source checks as a new dependency build.

`check_rc4_scope_cached_arithmetic.py` independently recomputes the cached
first/second-moment guards and all thirty integer score/margin decisions
using only standard-library integer arithmetic. It imports no cipher or
host runner and makes zero new queries. Histogram hashes establish data
identity, not entropy, IID generation or the truth of `H_RC4`. The separate
operational and empirical provenance is preserved.

Acceptance requires the exact result/declaration/domain/evidence rows in
`docs/benchmarks/paper-scope-p21-p24.json`, the checked P22-E1 repair and
all probability events above. Then join P16-P24 once and advance to curve
and lattice paper scopes. The whole mathematical/repository goal remains open.
