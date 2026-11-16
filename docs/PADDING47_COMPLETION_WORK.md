# R47-C: complete source controller and whole exhaustion bound

**Open required mathematics.** Challenge 46 is accepted in `4f5448ee`.
F07, challenge 47 and challenge 48 remain open. Their existing exact fixture
certificates and general refinement/soundness theorems remain accepted.

## Verified domain boundary

`PaddingDomainBoundary` proves nine statements, including the following
general reflection law for every positive integer `B` and every integer `v`:

```
PrefixAccepted(-v, 5B-1, B) <=> PrefixAccepted(v, 5B-1, B).
```

Consequently messages `m` and `5B-1-m` have exactly the same prefix-oracle
answer for **every integer multiplier**, including all rejected queries.
For `B=65536`, `n=327679`, the distinct canonical unit messages 131072 and
196607 are both initially accepted. Every exact representation of their
compatible positive history necessarily remains nonsingleton. The two
public ciphertext integers for exponent 7 are nevertheless different.

This disproves a proposed universal singleton-completion theorem using only
the old generic conditions `B>0`, odd `n`, `3B<=n` and unit plaintext. It is
**not** an impossibility theorem about recovery using the public ciphertext,
and it is **not** a Cryptopals/paper erratum or a counterexample to the actual
byte-width configuration. The example violates `256B<=n`. For a genuine
`k`-byte modulus and `B=256^(k-2)`, that stronger lower bound is mandatory;
the full-width 256/768-bit profiles have an even stronger bound. Retain
these actual domains rather than extrapolating from the coarse interval model.

## Exact remaining obligations, executed in order

### R47-C1: derive execution from a callback-driven source controller

Working allowance: **1–2 focused hours**, conditional on the accepted search,
inclusive-range, refinement, merge and source-trace primitives.

1. Implement the mathematical source controller using public parameters and
   a Boolean callback. Match the initial multiplier scan, multiple-interval
   scan and single-interval quotient/band scan from `SearchShape`. The secret
   plaintext and a successful trace are not runtime inputs.
2. Include rejected calls, first-success stopping, empty bands, quotient
   increments, retained sorted/merged interval unions and both query and
   computation exhaustion. Any added computation fuel needs its own visible
   completion proof, not silent truncation of empty-band scans.
3. Prove every produced finite execution refines `SourceExecution`, with
   exact query accounting and correct singleton readout. Derive this trace
   from the actual controller; do not take completed execution as a premise.

Accepted exit: fresh exact-source/name/standard-axiom receipt for the complete
controller, and a theorem identifying its full wrong-or-none event. This exit
alone does not accept challenge 47 or the engineering failure target.

### R47-C2: discharge actual convergence and whole-budget failure

Analysis/proof working allowance: **1.5–4.5 focused hours**. This is a bounded
working reserve, not a claim that an unknown new convergence result is
already proved or will fit. Register and reforecast any residual theorem
before this checkpoint can be accepted.

1. State the exact selected key/message/byte-width domain and source
   configuration, including initial blinding. Explicitly separate the
   256/768-bit profiles, admitted input keys and any fresh-key generation.
   The reflection counterexample shows the weaker domain is insufficient.
2. Establish finite completion for the actual controller on that domain,
   together with a justified total cap. A successful fixture, a supplied
   singleton, an average query count or an arbitrary deterministic brute-force
   substitute is insufficient.
3. If claiming probability rather than deterministic completion, define the
   complete sampling/dependence law and the union of wrong output, no output,
   initial-blinding rejection, search exhaustion and every fallback failure.
   Prove the union at most `2^-128`. Consecutive multiplier probes are
   deterministic; they must not be treated as independent uniform draws.
4. The existing 2000000-query cap is not presumed sufficient. If it cannot
   support the target, prove the needed mathematical configuration/budget
   change and identify its exact source binding. A wider certified budget,
   a genuine literature hypothesis or a matching fallback must be explicit;
   unsupported hypotheses cannot be invented to close the gate.

Accepted exit: the actual full deterministic or probability theorem, including
all exhaustion. The receipt must identify exact constants, input domains and
every premise. Until this exists, both challenge recovery gates remain open.

### R47-C3: original RSA input, full bytes and joined acceptance

Working allowance: **0.5–1.5 focused hours**, after C1 and C2 pass.

1. Compose certified/admitted RSA factors and the computed manual inverse
   with the initial observation/blinding, complete controller and final
   unblinding. Include nonunits, zero/unsupported inputs and recorded byte
   width according to the actual selected domain; do not lose a failure term.
2. Compose every optimized branch and actual fallback, then freshly query
   all required old/new endpoints with standard axioms. Reuse unchanged
   expensive concrete traces by exact hash.
3. Accept 47, then 48, then the complete 41–48 component. Retain all failures,
   measured caps and source snapshots and commit the full F07 exit.

## Schedule and validation

The **3–8 focused-hour** repair allowance replaces the old 1–3-hour F07 reuse
allowance. It includes C1–C3 and is not an additional acceptance-round count.
Unestimated residual convergence mathematics and build waiting remain
explicit. F07 cannot close merely because the reserve is spent.

```
python -X utf8 outputs/research/mathematics/checkpoint_padding_domain_boundary.py verify
python -X utf8 outputs/research/mathematics/checkpoint_challenge_parity46.py verify
```

The boundary query passes at a 2048 MiB internal and Windows Job cap. It
asserts no 47/48 completion and does not alter the accepted paper statements.
This is pure mathematical work: no native protocol execution, protected draft,
global runner, source export or new exhaustive experiment is authorized here.
