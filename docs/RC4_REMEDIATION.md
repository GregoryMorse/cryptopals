# RC4 Challenge 56: remediation plan for the `2^-128` gate

> **Live verdict (2026-12-15)** · 64/66 scoped Lean results accepted. **F07-B2 accepted** for the [47 and 48 Python experiments](PADDING_47_48_SOURCE_MAP.md#fixed-message-validation) at 95% simultaneous confidence. The [workspace proof](PADDING_47_48_SOURCE_MAP.md#simultaneous-storage-at-each-controller-prefix) covers every controller prefix in a fixed layout. Intermediate evaluation coverage, host proofs and final receipts remain open. The full release is OPEN with 10 work units in 9 gates, none deferred. F22/F23/F27 cover papers, curves and hosts. Challenge 56 assumes `H_RC4`. Challenge 66 assumes uniform raw words and an ideal fault-output function. [Live status](CURRENT_STATUS.md#snapshot-what-remains) · [machine ledger](LIVE_CLOSURE_LEDGER.json) · registered proof cutoff `e03362f7`.
> **This ledger:** Topic-specific paragraphs below record dated evidence or plans. Use the live status and machine ledger for the current gate disposition and exact remaining work.

**Closure classification:** [Current challenge matrix](CURRENT_STATUS.md#current-disposition-by-challenge). The accepted `3·2^-130` total bound is conditional on `H_RC4` and includes calibration rejection, wrong recovery and no result. The separate empirical theorem bounds the joint event of validation passing and the operational run failing. Validation rejection is excluded.

**Operational cache and source refinement, 2026-10-24.** The completed
calibration and attack checkpoints/results are committed in
[`data/rc4_qualified_56`](../data/rc4_qualified_56/README.md). The current
manual Python/C# runners release the same cookie and reject a synthetic
missing-margin control with no fresh queries. The source-shaped final
release theorem includes calibration rejection under the adopted `H_RC4`
premise. See [the exact host/proof map](RC4_HOST_REFINEMENT.md): its accepted
mathematical gate is closed, with a clean 222-module baseline and 102 exact
axiom endpoints, plus current-host replays and unchanged Lean-body checks.
The later parallel scheduling configuration still needs release validation.
The optional sequential proposal
below is not required by this implementation.

**Adopted proof contract (2026-10-17).** We use the literature's observed
z16/z32 separation to motivate an explicit *population hypothesis*:
`RC4ScoreMomentTotal.H_RC4`, the exact first- and second-score-moment
inequalities needed by the implemented selector. These inequalities are a
deliberately slackened operational formulation, **not a bound stated or proved
verbatim by the paper** for uniform 16-byte keys. Lean proves that,
given this premise and independent uniform keys, the probability of
calibration rejection, wrong recovery, or no certified recovery is at most
`3·2^-130 < 2^-128`. Python and C# compute the same fixed integer guards.

A separate, predeclared `2^39`-key sample tests that premise. Lean proves
`Pr[sample passes ∧ H_RC4 is false] ≤ 2^-130` under the stated sampling
model and combines it with the conditional recovery theorem to prove
`Pr[sample passes ∧ recovery fails] ≤ 2^-128`. A passing sample is strong
frequentist evidence for the hypothesis; it is not a deductive proof of the
population law, and the latter joint event excludes sample rejection. These
are the precise guarantees we will report with the completed receipts. The
conditional total guarantee is our accepted Challenge 56 research-paper
contract; an unconditional proof of the exact RC4 output law is no longer a
release gate. We still count calibration rejection, wrong recovery, and no
certificate in that conditional guarantee.

The validation test's rejection is a distinct event. Its probability is not
bounded by `H_RC4` alone: a population moment can lie on an interior boundary
while the stricter validation guard rejects frequently. Adding validation
rejection to the unconditional joint-event theorem would therefore change the
claim. We keep both rigorous statements visible rather than treating a
passing finite sample as a deductive proof of `H_RC4`.

The true-candidate rejection omission identified in Section 4.6 concerns
only the optional sequential two-sample sketch. The adopted theorem uses the
actual host-shaped event `not calibrationGuard OR recoveryFailed`.
`recoveryFailed` includes either a wrong selected byte or a missing margin
certificate at any of the 30 positions, so a rejected true candidate is
already counted. Its proved allocation is `2^-130` for calibration rejection
plus `2^-129` for attack failure, totaling `3·2^-130` under `H_RC4`.

**Empirical gate now formalized (2026-10-17).**
[`RC4EmpiricalGate.lean`](../lean/RC4EmpiricalGate.lean) combines the
independent `2^39`-key false-certification theorem with the sharper
`3·2^-130` conditional recovery theorem. For IID uniform validation,
calibration and attack keys, Lean proves
`Pr[validation passes AND (calibration rejects OR recovery fails)] ≤ 2^-128`
without assuming `H_RC4`. The two cases are `¬H_RC4`, where passing
validation costs at most `2^-130`, and `H_RC4`, where recovery failure costs
at most `3·2^-130`. The formalized event deliberately excludes validation
rejection. A passing finite sample supplies a high-confidence empirical
qualification; it does not turn `H_RC4` into a deductive theorem or give a
posterior probability for it. Both the hypothesis and this exact event split
are visible in the Lean statements and the independent Python receipt audit.

## What a successful validation establishes

Write `V` for the optional independent validation passing, `F` for failure of the operational run and `ε = 2^-130`. The latter run includes its own calibration. Rejection there counts as failure. The [operational theorem](../lean/RC4HostResult56.lean) assumes the fixed population satisfies `H_RC4` and that the stated fresh-key laws hold.

| Question | What the proofs establish |
| --- | --- |
| How often can an unsuitable population pass validation? | If `H_RC4` is false, `Pr(V) ≤ ε`. This is a statement about repeated samples from that fixed population. |
| How often can validation pass and the run fail? | The [original theorem](../lean/RC4EmpiricalGate.lean) proves `Pr(V ∩ F) ≤ 2^-128`. The [finite probability proof](../lean/ValidationProbability.lean) sharpens the combination of the same two premises to `3ε`. If the hypothesis is false, the intersection is a subset of passes. If true, it is a subset of failures. Only one case applies to the fixed population. |
| What is the chance of failure given a pass? | Under the product law with positive pass probability, `Pr(F given V) = Pr(F)`. Observing one pass supplies no proof of a high population pass rate. If the population hypothesis is assumed, the operational theorem already gives `Pr(F) ≤ 3ε`. |
| What if a rejected validation prevents the run? | Failure then has mass `q + (1 − q) f`, where `q = Pr(validation rejects)` and `f = Pr(F)`. If `f < 1`, the target holds exactly when `q ≤ (2^-128 − f)/(1 − f)`. At `f = 3ε`, this becomes `q ≤ ε/(1 − 3ε)`. No such bound on optional validation rejection is assumed for the accepted operational result. |

**Counterexample.** In `rare_pass_witness`, a two-outcome test passes with probability `ε` and an independent one-outcome run always fails. The joint probability is `ε`. Among passes the failure rate is one. Counting validation rejection as failure also gives one. This example separates the mathematical statements without asserting that the actual population behaves this way.

The converse `stopped_128_requires_hypothesis` explains why adding the optional test cannot eliminate the population question. If the population hypothesis fails, counting rejected validations makes failure at least `1 − ε`. The [audit receipt](benchmarks/validation-probability-proofs.json) records the exact names, assumptions on inputs, source pins and axiom lists. The test is evidence for the stated hypothesis. It provides no posterior probability for that hypothesis.

## Adopted resolution: a named literature hypothesis and a fresh empirical test

The project now defines `RC4ScoreMomentTotal.H_RC4` as its explicit
`Interior` condition at the exact
uniform-key population and fixed reference weights as an explicit
**hypothesis**. It is the 510-pair first- and second-score-moment condition,
with fixed
weights derived from the published distribution table. It is not a Lean
`axiom`, and neither the paper's approximate formulas nor its sampled table
are silently promoted to exact uniform-key inequalities.
Existing C#/Python receipt fields retain the stable wire label
`RC4ScoreMomentTotal.Interior`; this denotes the same Lean `H_RC4` condition.

Under `H_RC4` and the stated fresh-key independence model, Lean proves the
complete host-shaped failure event, including calibration rejection, wrong
cookie and missing margin, at most `2^-130 + 2^-129 = 3*2^-130 < 2^-128`.
Python and C# implement the same integer score guards. A **separate**
predeclared `2^39`-key sample tests `H_RC4`; Lean proves that a passing test
when `H_RC4` is false has probability at most `2^-130`, assuming its keys are
IID uniform and independent of the table used to fix the weights. That is a
frequentist false-certification bound, not a posterior probability or a
deductive proof of the population hypothesis. The existing `2^45` paper
table passes the numeric checks but is ineligible as its own independent
validation sample. The separate evidence test is **not** part of the
rejection-inclusive attack event: requiring it to pass before every recovery
would add a new rejection event whose probability is not bounded by
`H_RC4` at these stricter validation thresholds.

The `53,687,091,200`-key operational calibration finished with all observed
guards passing; its receipt keeps `H_RC4` unproved and does not claim
independent empirical certification. The linked fresh attack completed all
`16,271,766,400` queries, released the correct 30-byte challenge cookie with
all 30 margin certificates, and passed the independent Python receipt audit
at [`outputs/7.56/reference-qualified-1016985400-ef5012bd41df0ed589abeeac8e8ab80ff5c1b4d6fbb0c604b96afb781966b8ea-audit.json`](../outputs/7.56/reference-qualified-1016985400-ef5012bd41df0ed589abeeac8e8ab80ff5c1b4d6fbb0c604b96afb781966b8ea-audit.json).
The separate predeclared `2^39`-key hypothesis test completed on 2026-10-18.
All empirical and total-profile guards passed; the immutable checkpoint and
result are in [`data/rc4_empirical_2p39`](../data/rc4_empirical_2p39/README.md).
The local verifier checked the full count, protocol, hashes, and both guard
families. Ordinary checks require the cached receipt and never rerun this
sample. This is independent empirical qualification under the stated sampling
assumptions, not a deductive proof of `H_RC4` or a rejection-probability bound.
The sequential
two-sample proposal below is retained as an alternative design, not a
prerequisite for this adopted route.

**Implemented empirical bridge, 2026-10-17:**
[`RC4EmpiricalInterior.lean`](../lean/RC4EmpiricalInterior.lean) proves that a
predeclared, independent `2^39`-key z16/z32 sample passing stronger integer
moment guards while `Interior` is false has probability at most `2^-130`.
Python and C# implement matching guards. The published table passes those
guards arithmetically and is Lean-checked, but it was also used to choose the
weights, so it is **not** an independent statistical certificate. The completed
`53.7`-billion-key total calibration is smaller than this empirical test's
budget. The rejection-inclusive `2^-128` recovery theorem remains
conditional on the named `Interior` hypothesis; no unconditional output-law
claim has been made. The stronger thresholds were fixed after inspecting
partial data from the earlier calibration run, so that run cannot be recycled as
the formal independent sample. A distinct fixed-protocol `2^39`-key
checkpoint completed with the full `2^39` fresh draws. See
[the exact thresholds](RC4_SCORE_MOMENTS.md).

The live collector initially used a stale executable that dropped the
predeclared protocol marker. Its 8,803,000,001-sample checkpoint was archived,
then repaired without changing any counts and resumed with a current build;
[the receipt](../outputs/7.56/empirical-interior-protocol-repair.json)
records the hashes and provenance. The completed sample passed the verifier.

Status: the direct score-moment route and its independent empirical check are
implemented; Sections 3–7 retain the reviewed two-sample alternative as a
research design, not as the release gate. It builds on
[RC4_BIAS_AUDIT.md](RC4_BIAS_AUDIT.md) and
[RC4_SCORE_MOMENTS.md](RC4_SCORE_MOMENTS.md), and assumes their results and
module names as stated there.

**Project decision, 2026-10-17:** We may use a quantitative RC4 output-law
bound as an explicit *hypothesis* rather than undertake a new proof of the
16-byte-key RC4 distribution. This changes the intended claim to a conditional
one. The existing [direct score-moment route](RC4_SCORE_MOMENTS.md) already
has a rejection-inclusive `2^-128` Lean theorem under its named `Interior`
hypothesis, a host-shaped fresh-key calibration decision, and matching Python
and C# runners. That is the economical first route; the sequential two-sample
design below is an optional alternative, not a prerequisite. The pinned paper
table and independent observed runs support the hypothesis empirically, but
neither a finite sample nor the papers' idealized-key approximation proves it
for every uniform 16-byte key. A fresh, predeclared calibration must still be
completed before the modeled route has its planned operational evidence.

**Review, 2026-10-17:** This plan does not prove an unconditional
`2^-128` guarantee. Its total theorem retains the explicitly unproved
`H_RC4` premise. Rejection/exhaustion must remain in the failure event, and
the hypothesis must be visible in every claim. The two-sample test could improve unconditional
*wrong-answer* soundness and expected runtime, but it requires the six
proposed Lean modules, both host implementations, and a proof of its
completeness premise for actual uniform 16-byte-key RC4. The necessity
argument is conditional on correctness for two distinct cookies; it does
not by itself establish that no exact RC4-law proof can be found.

The completeness proof sketch in Section 4.6 also needs the event that the
**true** candidate is rejected. With `K,M <= 64`, `L=102`, and its proposed
wrong-survivor bound, the two terms are respectively at most
`30*64*64*exp(-102)` and `2*7650*exp(-100)`. Their sum is about
`1.188e-39`, below `2^-129` (about `1.469e-39`), so the proposed constants
have enough *numerical* slack. Lean must prove both events and their sum;
the wrong-survivor bound alone is not a completeness theorem. The fallback
in Section 7 proves only the weaker bound `3*2^-130` for accepted failure,
which is greater than `2^-129`; it cannot inherit the stated (S) allocation
without a tighter proof or reallocation.

## 1. Short answer

1. The literal gate, a proof that
   `Pr[wrong answer OR no answer within budget] <= 2^-128`, remains open for
   real 128-bit-key RC4. Any all-cookie guarantee entails a quantitative
   distinguishability property of RC4's own keystream laws. That holds whether the
   strategy is fixed, sequential, adaptive, randomized or pseudo-random, and
   whether or not it uses calibration. Section 2 gives a conditional
   necessity argument; no sufficient exact-law theorem was found in the
   audited literature. Every route in the audit is a restatement of the
   same missing fact: table accuracy, `Interior`, the 510 or 1,020 keyspace
   sums, and the two `L2` inequalities. That is the current research gap.
2. The half of the gate that controls **wrong answers** can be proved with
   no RC4 premise at all. The selective theorem already does this in
   substance. Section 4 gives a cleaner version.
3. A proposed organization is to split the gate into two theorems:
   - unconditional **soundness** (a wrong cookie is never printed, except with
     probability `2^-129`);
   - **completeness** (some cookie is printed within budget, except with
     probability `2^-129`) under one named, falsifiable RC4 hypothesis
     `H_RC4`.

   If formalized and implemented, the two theorems would give a
   **conditional** `2^-128` bound, rejection and exhaustion included, under
   `H_RC4`. They would not prove an unconditional RC4 result.
4. The optional design below is a **sequential two-sample test** that compares
   oracle ciphertexts with the attacker's own fresh-key RC4 keystream:
   - It has no calibration stage and no accept/reject event.
   - It has no published-table premise and needs no logarithm-error analysis.
   - Its soundness proof is three lines: symmetry, then `cosh y <= exp(y²/2)`,
     then Markov's inequality.
   - At the measured C# throughput, a run is expected to take one to two hours
     (planning estimate).
5. The adopted direct-moment route already counts rejection and exhaustion
   under its explicit `Interior` hypothesis. This split gate remains an
   optional alternative if its runtime or unconditional wrong-answer bound
   later justifies the additional implementation and proof work.

## 2. Why the literal gate needs an RC4-law result

### 2.1 Necessity theorem

> **Theorem N.** Let `Π` be any procedure that makes at most `B` oracle
> queries and outputs a cookie or `⊥`. Each query encrypts an
> attacker-chosen prefix followed by the cookie, under a fresh uniform
> 128-bit key. `Π` may also do any amount of local computation, including
> running RC4 under its own keys. Let `c` and `c'` be cookies that differ
> only in byte `j`, by `δ != 0`. If `Pr_c[Π = c] >= 1 - ε` and
> `Pr_c'[Π = c'] >= 1 - ε`, then some prefix length `k` satisfies
>
> ```text
> TV( Z , Z XOR δ·e_(k+j+1) )  >=  (1 - 2ε) / B,
> ```
>
> where `Z` is the RC4 keystream under a uniform 128-bit key, over the bytes
> that one query returns, and `e_i` is the unit vector at one-based
> position `i`.

*Proof.* Under `c`, `Π` outputs `c` with probability at least `1 - ε`. Under
`c'`, it outputs `c` with probability at most `ε`. So the two transcript laws
are at least `1 - 2ε` apart in total variation. Local computation has the same
law under both cookies and adds nothing. A hybrid argument replaces the oracle
responses one at a time. Each replacement costs at most the single-query
distance, maximized over the prefix the procedure might choose. A response is
`Z XOR (prefix || cookie)`, so the single-query distance is exactly
`TV(Z, Z XOR δ·e_(k+j+1))`. ∎

Consequences:

- **Any proof of an RC4 property is enough to imply this.** A proof of the
  gate at `ε = 2^-128` contains, for every byte and every `δ`, a proof that
  the real RC4 keystream law is about `1/B` away from one of its single-byte
  XOR shifts. That is a quantitative statement about real RC4.
- **Histogram-only procedures need the marginals separated.** For procedures
  that see only the single-byte histograms at positions 16 and 32, the same
  argument applies to the 256-bin marginals `p_16` and `p_32`. Every procedure
  in this repository works this way, and so does every feasible attack in the
  literature.
- **Generic premises cannot supply the separation.**
  `RC4ReferenceIdentifiability.lean` already shows that it does not follow
  from normalization and independence. A flat law satisfies every generic
  premise and defeats every procedure. The separation must come from
  RC4-specific mathematics or from enumerating the keys.
- **Local computation alone does not remove the separation requirement.**
  Full keyspace enumeration could establish the exact RC4 law in principle,
  but cannot make a shift-invariant law distinguishable; the argument is
  information theoretic at that point.
- **The gate quantifies over all cookies.** It must, because otherwise
  printing the known fixture cookie would pass.

### 2.2 Every route so far needs this premise in some form

| Route in the audit | Premise it ultimately needs | Size of the premise |
| --- | --- | --- |
| Fixed published table | Table within 49,627,675 counts per bin of the true law | 512 bin inequalities |
| Fresh `2^45` calibration | Acceptance needs the population interior | `RC4ReferencePopulationInterior` |
| Score moments, total route | Actual-law `Interior` | 1,020 keyspace sums |
| Direct attack, no calibration | First-moment sums `<= -2^170` | 510 keyspace sums |
| `L2` transfer | `sum_x D_r(x)^2 <= 2^214` for `r = 16, 32` | 2 keyspace inequalities |
| Selective calibration | Does not bound rejection | Missing completeness |

These are all sufficient conditions for the fact that Theorem N shows is
necessary. They differ in strength and form, not in kind.

### 2.3 What this rules out

- **Sequential or anytime-valid testing on its own.** It makes soundness
  unconditional and runtime adaptive, which is why Section 4 uses it. But
  `Pr[not finished by B]` remains a property of the unknown law.
- **More calibration, larger `N`, or retries.** `Pr[reject]` is a property of
  the unknown law. Repeating the calibration does not bound it. If the premise
  is false, every retry can reject.
- **Pseudo-random keys.** You were right to worry about this. Each reading of
  it fails:
  - PRG-generated reference keys measure RC4 composed with the PRG, not RC4
    under uniform keys. Transferring the result back needs a concrete PRG
    security bound, which is an extra assumption.
  - A deterministic or structured subset of keys (a "derandomized census")
    measures RC4 on a non-uniform key set. Transferring that to uniform keys
    is exactly the missing theorem.
  - A PRG for the attacker's own coins is irrelevant, because those coins are
    not the bottleneck.

  Pseudo-randomness also breaks the exact exchangeability that Section 4
  relies on. Use the OS CSPRNG, which is the same trust boundary as the
  oracle.
- **Enumerating keys.** There are `2^128` keys. At about `1.3e6` keys per
  second that takes about `8e24` years.
- **Citing the papers.** The audit has already traced each published bias
  result to an approximation or an independence assumption.

### 2.4 What still holds: soundness

The flat-law counterexample forces **no answer**, not a **wrong answer**. A
procedure can guarantee `Pr[prints a wrong cookie] <= 2^-129` for every
keystream law at once.

The current pipeline already has this property. The bound
`Pr[accept AND wrong-or-no-margin] <= 2^-130 + 2^-129` holds whichever law is
true:

- If the true moments are bad, acceptance is rare.
- If they are good, the attack is right.

What the selective theorem lacks is a completeness statement. That is why
[RC4_SCORE_MOMENTS.md](RC4_SCORE_MOMENTS.md) correctly called it vacuous on
its own: a procedure that always rejects satisfies it.

## 3. Proposed conditional proof architecture

```text
(S) Soundness, unconditional:
      Pr[the program prints a cookie AND it is wrong] <= 2^-129.
    Premises: the modeled RC4 code; independent uniform keys for the oracle
    and for the attacker's local stream. No premise about the RC4 law, the
    table or a calibration run.

(C) Completeness, under H_RC4:
      Pr[the program prints no cookie within budget B] <= 2^-129.

(T) Therefore, under H_RC4:
      Pr[wrong answer OR no answer within budget] <= 2^-128.

(H) H_RC4 is a declared, falsifiable statement about the real z16/z32 laws
    (Section 4.7). Its proof status is "open". Theorem N shows that every
    attack on this challenge needs a statement of this kind.
```

This split keeps both kinds of failure in the event, but its total bound
remains conditional on the unproved `H_RC4` premise:

- **Nothing is dropped.** Rejection and exhaustion appear in (C) and (T). The
  only change from the current gate is that the dependence on RC4 is named
  once, and the wrong-answer half no longer depends on it.
- **The always-reject loophole is closed.** (C) rules out a procedure that
  never answers.
- **This is standard practice.** Security proofs assume that a primitive (for
  example AES as a PRP) has a property nobody has proved. `H_RC4` is far more
  modest: a numeric inequality with a large chosen margin, checkable to high
  accuracy by sampling.
- **If `H_RC4` is false, soundness still bounds wrong output, but completion
  has no stated bound.** The program may print `⊥`, and a wrong output remains
  possible with probability at most the soundness bound. When `H_RC4` holds,
  reaching the budget without an answer is a `2^-129` event. A successful
  attack run is not a statistical certificate of `H_RC4`.

The project now permits this kind of conditional guarantee when the RC4-law
hypothesis is named and backed by independent empirical evidence. An
unconditional theorem about the real 16-byte-key RC4 law remains open.

## 4. Optional design: sequential two-sample test

### 4.1 The key move

Compare the oracle against **our own RC4**, never against a table.

Take the true cookie byte `c_j`. The de-XORed ciphertext byte `C XOR c_j` and
one byte from our own fresh-key keystream are two independent draws from the
**same** unknown law. Any statistic that swaps sign when the two draws are
swapped therefore has a symmetric distribution, whatever that law is.
Symmetric variables obey an exact exponential inequality that needs no
variance or range assumption. That is the entire soundness proof.

The published table is used only to choose a scoring function. The scoring
function affects speed, never correctness.

### 4.2 Predeclared constants

Fix these constants and hash them into the run metadata before drawing any
key.

| Constant | Meaning | Suggested value |
| --- | --- | --- |
| `s16, s32 : byte -> int` | Score tables | `round(2^16 · ln(256 · Q_r(x) / 2^45))` from the pinned table. Any table is valid. |
| `n_1 < ... < n_K = B` | Checkpoints, counted in steps per alignment | Geometric, for example `ceil(2^(20 + k/2))`, with `K <= 64` |
| `Λ = {2^-ℓ}` | Bet sizes, in integer score units | For example `ℓ = 8..40` (`M = 33`) for scores scaled by `2^16`; `M <= 64` |
| `L` | Rejection level | `102` (needs `L >= ln(30·64·64) + 129 ln 2 ≈ 101.14`) |

### 4.3 Data collection

At each step `t = 1, 2, ...`:

1. Draw one fresh local key and compute our own keystream bytes
   `X_t = (z16, z32)`.
2. Make one oracle query for each of the 16 alignments, using the existing
   layout: cookie byte `j` lands at keystream position `r(j)`, which is 16 or
   32.
3. For each byte `j` with ciphertext byte `C` and position `r = r(j)`, update
   four integer accumulators:

```text
hC_j[C] += 1
G_j[C]  += s_r(X_t[r])
A_j     += s_r(X_t[r])
Qx_j    += s_r(X_t[r])^2
```

One local sample may serve all 30 bytes. The union bound below does not need
the bytes to be independent of each other.

For a candidate value `v`, the two statistics are exact integers computed
from 514 accumulator values per byte:

```text
S_j(v) = sum_t [s_r(C_t XOR v) - s_r(X_t)]
       = sum_c hC_j[c]·s_r(c XOR v) - A_j

V_j(v) = sum_t [s_r(C_t XOR v) - s_r(X_t)]^2
       = sum_c hC_j[c]·s_r(c XOR v)^2 - 2·sum_c G_j[c]·s_r(c XOR v) + Qx_j
```

### 4.4 Decision rule (integers only)

At checkpoint `n_k`, for each unresolved byte `j` and each candidate `v` not
yet rejected, reject the hypothesis `cookie[j] = v` if some `ℓ` satisfies

```text
-2^(ℓ+1) · S_j(v)  -  V_j(v)  >=  2^(2ℓ+1) · L
```

This is `-λS - λ²V/2 >= L` with `λ = 2^-ℓ`, multiplied through by
`2^(2ℓ+1)`.

- Rejections are permanent.
- Byte `j` is resolved when exactly one candidate remains.
- When all 30 bytes are resolved, print the cookie.
- If checkpoint `n_K` is reached with a byte unresolved, or with all 256
  candidates rejected, print `⊥`.
- An alignment whose bytes are all resolved may stop querying. Decisions at
  `n_k` depend only on the first `n_k` steps, so analysing the full-length
  path covers early stopping.

Use 128-bit integers in C# (or `BigInteger`) for `2^(2ℓ+1)·L` and for `V`.

### 4.5 Soundness theorem

> **Theorem S.** Take any byte laws `p16` and `p32`, from RC4 or not. Suppose
> that in each alignment the oracle keys are IID uniform and independent of
> the local keys, which are also IID uniform. Then
> `Pr[a cookie is printed and it is wrong] <= 30·K·M·e^-L <= 2^-129`.

*Proof.*

1. **Deterministic step.** Printing a wrong byte `j` requires the true
   hypothesis `cookie[j] = c_j` to have been rejected at some checkpoint `k`
   and bet size `ℓ`.
2. **Symmetry.** Fix `j` and its true value `c_j`, and write
   `W_t = C_t XOR c_j = z_r(K_t)`. The pairs `(W_t, X_t[r])` are IID, and the
   two coordinates of each pair are IID. So `Δ_t = s(W_t) - s(X_t)` has the
   same law as `-Δ_t`, and the `Δ_t` are independent.
3. **One-step bound.** For symmetric `Δ` and any real `λ`,
   `E[exp(-λΔ - λ²Δ²/2)] = E[cosh(λΔ)·exp(-λ²Δ²/2)] <= 1`, because
   `cosh y <= exp(y²/2)`.
4. **Tail bound.** By independence, `E[exp(-λS_n - λ²V_n/2)] <= 1` for every
   `n`. Markov's inequality then gives
   `Pr[-λS_n - λ²V_n/2 >= L] <= e^-L`.
5. **Union bound.** Sum over 30 bytes, `K` checkpoints and `M` bet sizes. ∎

The proof uses no boundedness, variance, table, calibration or RC4 property.
The bytes may be arbitrarily correlated: z16 and z32 share keys, and every
alignment shares the local samples. This is a finite-horizon form of the
self-normalized inequality for symmetric variables (Efron 1969; de la Peña
1999). The anytime-valid (Ville) version is not needed, because there are
finitely many checkpoints.

### 4.6 Completeness under `H_RC4`

Take a wrong candidate `v != c_j` and let `δ = c_j XOR v`. Then
`Δ_t = s(Z_t XOR δ) - s(X_t)`, where `Z` and `X` are IID with law `p_r`.
Define the drift `μ` and second moment `ν`:

```text
μ_r(δ) = E[s_r(Z XOR δ) - s_r(Z)]
ν_r(δ) = E[(s_r(Z XOR δ) - s_r(X))^2]
```

> **`H_RC4(m, v)`.** For `r` in {16, 32} and every `δ != 0`:
> `μ_r(δ) <= -m_r` and `ν_r(δ) <= v_r`.

Over the exact key counts `K_r(x)` from `RC4UniformBias`, this is 1,020
integer inequalities:

```text
sum_x     K_r(x)·(s(x XOR δ) - s(x))              <= -m_r · 2^128
sum_{x,y} K_r(x)·K_r(y)·(s(x XOR δ) - s(y))^2     <=  v_r · 2^256
```

This has the same shape as the existing contract, but now you choose the
slack. It only has to hold with margin, not tightly.

*Proof sketch.*

1. A Bernstein-type bound uses `e^y <= 1 + y + y²` for `|y| <= 1` and
   `|Δ| <= 2R_r`, where `R_r = max|s_r|`. It shows that `S_B <= -Bm/2` and
   `V_B <= 2Bv` each fail with probability at most `e^-100`.
2. When both hold, take the grid value nearest `λ* = m/(4v)`. It gives
   `-λS - λ²V/2 >= κ·Bm²/(16v)`, with `κ >= 0.82` for a ratio-2 grid.
3. Therefore, if `m·R <= v` (true here by orders of magnitude) and

   ```text
   B >= 16·v·max(L/κ, 100) / m²,
   ```

   every wrong candidate is rejected by `B`, except with probability at most
   `7650·2·e^-100 <= 2^-129`. ∎

Lean must check these constants exactly, and the planning script should
output the exact `B`.

The displayed bound covers only surviving **wrong** candidates. A complete
proof of `Pr[no cookie]` must also count rejection of the **true** candidate,
bounded by the Section 4.5 union term `30*K*M*exp(-L)`. The two terms must be
added before claiming the `2^-129` completeness allocation. The suggested
numbers have sufficient approximate slack, as checked in the review note,
but neither concentration argument nor the final inequality is formalized.

### 4.7 Choosing `H_RC4` and the budget cap

Soundness does not depend on `(m, v)`. Those values only fix the cap
`B ~ v/m²`. The **expected** stopping time depends on the true `μ` and `ν`,
roughly `n ≈ 2Lν/μ²` steps per alignment. You can therefore make `H_RC4`
conservative at no cost to expected runtime:

- Compute plug-in values of `μ` and `ν` for every `(r, δ)` from two sources:
  - the pinned `2^45` table;
  - independently, the pooled 16- and 14-billion-sample fixture data already
    on disk (diagnostic only, never fed to the attack).
- Set `m_r` to half (or a quarter) of the smallest plug-in drift over `δ`.
- Set `v_r` to twice the largest plug-in second moment over `δ`.
- Record both sources and both slack factors in the gate text.
- Optional extra evidence: test `H_RC4` once, in a predeclared fresh run at
  level `2^-130`, with the existing selective-calibration machinery. This is
  supporting evidence, not part of the gate.

There is an optional compact form. If `||p_r - q_r||₂ <= η_r` for the
published law `q_r`, then `H_RC4` follows by Cauchy–Schwarz, by the same
pattern as `RC4L2Transfer`. A rough estimate is that `η ≈ 2^-15` keeps half the
drift, compared with the current `2^-21` premise. The moment form is
nevertheless recommended as the official statement, because it mentions only
RC4 and your own integer table, with no external data.

Planning estimates below are derived from the audit's minimum `S_d` values,
in natural-log units. They are rough and must be recomputed by the planning
script.

| Quantity | z16 | z32 |
| --- | ---: | ---: |
| Smallest true drift `-μ` | ≈ 4.7e-6 | ≈ 2.1e-6 |
| Second moment `ν` | ≈ 1e-5 | ≈ 4e-6 to 1e-5 |
| Expected stop `2Lν/μ²` (steps per alignment) | ≈ 1e8 | ≈ 2e8 to 5e8 |
| Cap `B` with `m` set to half the drift | ≈ 4e9 | ≈ 7e9 to 2e10 |

Each step costs 17 RC4 evaluations: 16 oracle queries and 1 local sample. At
about 1.3 million per second:

- **Expected run:** about 3e9 to 9e9 evaluations, roughly 45 minutes to 2
  hours.
- **Worst-case cap:** tens of hours. Choosing tighter slack in `H_RC4` lowers
  the cap but makes the assumption stronger.

### 4.8 What this design makes unnecessary

The following existing results stay valid, but they leave the critical path:

- The fixed-table accuracy premise. The SHA-256 pin stays, only to make `s`
  reproducible.
- The log and floor error bounds (`RC4LogApprox`, `RC4ReferenceLogError`,
  `RC4ReferenceFixedWeight`, `RC4ReferenceNormalizedWeight`).
- The `2n·8193` margin certificate.
- The calibration guard, its 53.7-billion-key run, and the `Interior`
  premise.
- The Hellinger-affinity sample budgets.

## 5. Lean plan

Add new modules only. No existing module needs to change.

| # | Proposed module | Content | Reuses |
| --- | --- | --- | --- |
| 1 | `RC4PairSymmetric` | Finite-sum one-step bound: `sum_w sum_x p w · p x · exp(-t·Δ - t²·Δ²/2) <= 1` for any nonnegative normalized `p`, any score `s`, and `Δ = s w - s x` | `Real.cosh_le_exp_half_sq` (check the name in the pinned Mathlib) |
| 2 | `RC4SelfNormTail` | `n`-fold product over pair sequences; Markov; `Pr[reject at (n, t)] <= e^-L`. State it for any finite type and any symmetric pair law | `RC4Affinity` sequence-weight lemmas |
| 3 | `RC4TwoSampleDecision` | Integer rule ⇔ real inequality; permanent rejection; "wrong print ⇒ true hypothesis rejected"; accumulators `(hC, G, A, Qx)` equal the sample sums `S` and `V`; early stopping changes nothing | `RC4ReferenceHistogramLoop` style |
| 4 | `RC4TwoSampleSound` | Union over `30·K·M`; finite measure with correlated bytes; uniform-key instantiation for oracle and local streams; Theorem S at `2^-129` with `L = 102` | `RC4ReferenceEventPushforward`, `RC4ReferenceSampler`, `RC4ReferenceCanonicalExperiment`, `RC4UniformKeyMeasure`, `RC4ArrayAttack` |
| 5 | `RC4TwoSampleComplete` | `structure H_RC4` (moment form and integer key-count form, proved equivalent); Bernstein-type bound; completeness at `2^-129` for the declared `B` | Ideas from `RC4BernoulliMGF`; counts from `RC4UniformBias` |
| 6 | `RC4TwoSampleGate` | The three gate theorems (S), (C), (T); axiom audit | — |
| 7 (optional) | `RC4GateNecessity` | Theorem N for non-adaptive query schedules, which covers every procedure in the repository; TV hybrid over product laws | `RC4ReferenceIdentifiability` |
| 8 (optional) | `RC4TwoSampleL2` | `\|\|p - q\|\|₂ <= η` implies `H_RC4` | `RC4L2Transfer` pattern |

Core statements, as sketches to adapt to the existing conventions:

```lean
-- Module 1: one pair, any law, any score table.
theorem pair_selfnorm_le_one {α : Type*} [Fintype α]
    (p : α → ℝ) (hp : ∀ a, 0 ≤ p a) (h1 : ∑ a, p a = 1)
    (s : α → ℝ) (t : ℝ) :
    ∑ w, ∑ x, p w * p x *
      Real.exp (-t * (s w - s x) - t ^ 2 * (s w - s x) ^ 2 / 2) ≤ 1

-- Module 2: n IID pairs; S and V are the paired sums.
theorem selfnorm_tail (n : ℕ) (L t : ℝ) :
    ∑ seq : Fin n → α × α, (∏ i, p (seq i).1 * p (seq i).2) *
      (if L ≤ -t * S s seq - t ^ 2 * V s seq / 2 then 1 else 0)
    ≤ Real.exp (-L)

-- Module 6: the gate (μ is the canonical experiment measure).
theorem twoSample_sound :
    μ {ω | ∃ c', printed ω = some c' ∧ c' ≠ cookie} ≤ 2 ^ (-129 : ℤ)
theorem twoSample_complete (h : H_RC4 m v) :
    μ {ω | printed ω = none} ≤ 2 ^ (-129 : ℤ)
theorem twoSample_total (h : H_RC4 m v) :
    μ {ω | printed ω ≠ some cookie} ≤ 2 ^ (-128 : ℤ)
```

Proof notes:

- **Module 1.** Pair the `(w, x)` and `(x, w)` terms with `Finset.sum_comm`,
  rewrite `½(e^a + e^-a)` as `cosh a`, bound it with `cosh a <= exp(a²/2)`,
  then use `sum_w sum_x p w · p x = 1`.
- **Bernstein-type bound.** `Real.abs_exp_sub_one_sub_id_le` gives
  `|e^y - 1 - y| <= y²` for `|y| <= 1`. Check the name in the pinned Mathlib.
- **Keep it light.** Modules 1–3 and 5 are finite sums over bytes and
  `Fin n` sequences; only module 4 needs measures. This keeps imports at the
  level the RC4 modules already load. Target `-M 2048`.
- **Auditing.** Add an `AuditSet7RC4TwoSample` target and a checker script,
  following existing practice: serial builds and a focused axiom audit.
- **Coordinate the build configuration.** Do this work after the SEA
  formalization. The build and audit configuration is shared, so plan any
  lakefile or audit-script changes with whoever owns them at the time.

## 6. Python and C# plan

Add new runners in both languages. Leave the existing runners untouched and
keep them as historical routes.

- **Checkpoint format.** The same resumable JSON in both languages, holding
  `hC`, `G`, `A` and `Qx` for each byte, plus the step count, the hash of the
  constants file, and the rejection sets.
- **Hot loop.** Per sample and per byte, the update is two array increments
  and two scalar additions. Checkpoint evaluation costs about
  `256 × 256 × 3` operations per byte, which is trivial.
- **Reported fields:**
  - `status`: one of `certified`, `budget-exhausted` or `inconsistent` (all
    candidates rejected);
  - `soundnessBound: "2^-129 unconditional"`;
  - `completenessHypothesis`: the name, the values of `m` and `v`, and the
    constants hash;
  - `completenessHypothesisProved: false`;
  - `totalBoundUnderHypothesis: "2^-128"`.

  Do not reuse `unconditionalFailureBoundCertified`.
- **Tests:**
  - A synthetic, strongly biased law: recovers the right cookie quickly.
  - A flat synthetic law: never prints a cookie, and prints `⊥` at the cap.
    This is the sanity check for soundness and illustrates Theorem N.
  - A deliberately wrong score table (for example, `s` shifted by `0x10`):
    slower or `⊥`, but never a wrong cookie. This shows the design does not
    depend on the table.
  - Cross-language equality of the accumulators, `S`, `V` and the rejection
    sets on a fixed checkpoint, in both directions after interruption.
  - Integer range guards on `V` and on the threshold.
- **The real run.** Use fresh keys only. The saved fixture data stays
  diagnostic.

## 7. Fallback: close with the theorems that already exist

If Lean time stays scarce, the current pipeline can be closed under the split
gate with one small corollary module and one host change.

- **(S)** Use `RC4ReferenceSelectiveJoint`. A printed wrong cookie is contained
  in the event "accepted and wrong", whose probability is at most
  `3·2^-130 < 2^-128` with no premise.
- **Check before relying on (S).** That theorem was proved for the
  *selective* guard profile (`N = 100·2^27`). The total route uses the looser
  *total* profile (`N = 100·2^29`). Check whether a premise-free
  false-acceptance theorem exists for the total profile. If it does not,
  re-instantiate the selective proof: the gap halves and `N` grows fourfold,
  so the exponent stays at 100 and the `2^-130` result should carry over.
  Verify this in Lean.
- **(C) and (T)** come from the existing total theorem, under `Interior`
  (or the two `L2` inequalities), at `2^-130 + 2^-129`.
- **Host change.** Add a release step that prints the cookie only if the fresh
  total calibration accepted **and** the margin certificate passed.
  Otherwise it prints `⊥`.
- **Run.** One fresh 53,687,091,200-key calibration, then a fresh
  16,271,766,400-query attack: about 15 hours at 1.3 million per second.

| | Fallback (Section 7) | Recommended (Section 4) |
| --- | --- | --- |
| New Lean work | 1 corollary, plus a possible re-instantiation | 6 small modules |
| Premise used for (S) | None | None |
| Premise used for (C) | `Interior` at fixed tight thresholds | `H_RC4` with slack you choose |
| Published table | Inside the score weights and guards | Tuning only |
| Runtime | About 15 hours, fixed | About 1–2 hours expected, capped |

## 8. Unconditional closure: what it would take

This is the remaining research obligation for the requested project goal.

- **What would be needed.** A proof, for uniform 16-byte keys, of `H_RC4`-type
  bounds. Equivalently: two-sided bounds on the z16 and z32 bin probabilities,
  accurate to about `1e-5` absolute (a few tenths of a percent relative).
- **Exact starting point now available.** `RC4KSAPivotCoordinates.lean`
  proves the first 16 KSA swap indices are jointly uniform coordinates for
  all 128 key bits. It rewrites actual output counts and score sums over those
  histories while preserving deterministic key reuse in later KSA rounds.
  The resulting sums still require a non-enumerative inequality proof.
- **Why it is hard.** Lower bounds are possible in principle by exhibiting key
  events that force an output. Upper bounds need control of the complementary
  event. The published analyses replace that step with a uniformity or
  independence assumption; the audit records where. Proving that the
  complement is near-uniform to `1e-5` would be a mixing theorem for the keyed
  RC4 key schedule and output generator. The audited sources do not provide
  such a theorem.
- **Routes already closed.** Whole-state closeness is ruled out by
  `RC4KeyScheduleSupport`. Full enumeration is infeasible (Section 2.3).
  Partial enumeration combined with exact output-preserving symmetries of the
  16-byte key schedule would need symmetries that are not known to exist.
- **Forward compatibility.** If someone proves `H_RC4` one day, the split gate
  becomes unconditional with no other change.

## 9. What not to do

- Do not claim a bound on calibration rejection from the distribution-free
  soundness theorem. A separate RC4-specific population bound, such as a
  proved `H_RC4`, is needed for the proposed completeness proof. Theorem N
  establishes the need for some distinguishability property in any all-cookie
  guarantee; it does not rule out other ways to establish that property.
- Do not add retries, larger `N`, or PRG key sources.
- Cite the paper formulas as explicit modeling hypotheses and empirical
  motivation, not as proved inequalities for actual 16-byte-key RC4.
- Do not count post-hoc fixture data, or the table hash, as fresh evidence.
- Do not set `unconditionalFailureBoundCertified` to true under the split
  gate. Report the new fields instead.

## 10. Acceptance checklist

1. If implementing this optional split gate, report its total bound as
   conditional on `H_RC4`, with rejection and exhaustion included. The
   adopted direct-moment route has its own conditional release checklist in
   [RC4_SCORE_MOMENTS.md](RC4_SCORE_MOMENTS.md).
2. The `H_RC4` constants `(m, v)` and the score tables are fixed, hashed and
   published, together with the two plug-in sources and the slack factors.
3. Lean modules 1–6 build, the three gate theorems pass the axiom audit using
   only `propext`, `Classical.choice` and `Quot.sound`, and the planning
   script's `B` matches the Lean constant.
4. Python and C# pass the tests in Section 6, including the wrong-table and
   flat-law tests.
5. A fresh run prints the cookie with `status = certified`.
6. Documentation states (S) as unconditional and (C)/(T) under `H_RC4`, and
   states that `H_RC4` is unproved.

## References

- AlFardan, Bernstein, Paterson, Poettering, Schuldt, *On the Security of RC4
  in TLS* (USENIX Security 2013); full version linked from the audit.
- The Sen Gupta–Maitra–Paul–Sarkar and Sarkar et al. papers, as audited in
  [RC4_BIAS_AUDIT.md](RC4_BIAS_AUDIT.md).
- B. Efron, *Student's t-test under symmetry conditions*, JASA 1969.
- V. H. de la Peña, *A general class of exponential inequalities for
  martingales and ratios*, Annals of Probability 1999.
- Howard, Ramdas, McAuliffe, Sekhon, *Time-uniform, nonparametric,
  nonasymptotic confidence sequences*, Annals of Statistics 2021. This is
  background for the anytime-valid version, which the finite checkpoint
  design does not need.
- L. Le Cam, total-variation testing bounds, used in Theorem N.
