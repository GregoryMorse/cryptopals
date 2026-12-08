# Checked C2 search and quantitative separation mathematics

This is a checked dependency of R47-C2, not completion of C2, challenges 47-48
or F07. The numerical counting bounds below do not certify the existing
two-million-query controller or a finished practical fallback.

## Finite discovery by the actual source searches

The accepted milestone uses a correctness witness only:

```text
k = floor(first / message) + 1
q = message*k
s = n*k + 1
```

For a canonical conforming message, `message*s mod n = message`, and this
accepted multiplier lies in the exact single-interval window at quotient q.
The quotient satisfies `first <= q < first + 3B`. The actual program never
receives the message, q, s or a supplied successful search trace.

`PaddingSingleCompletion` proves discovery by the actual callback scan,
successive empty-window seek and single-interval search. A public sufficient
single-search query budget is

```text
3B * (max(0, 3B + (first + 3B)*n) + 1).
```

The linear search has the public sufficient bound `n+1`. The chosen budget
therefore produces a genuine source step in every unfinished admitted state.
These deliberately coarse finite bounds establish termination of each
search; they are not practical global recovery budgets or singleton proofs.

## Identifiability and exact uniform separation

For `B >= 2`, `n >= 6B`, and a canonical residue r, if multiplication by r
maps every integer in `[2B,3B-1]` into the same prefix interval modulo n,
then `r=1`. This rules out the earlier coarse-domain reflection ambiguity
on the genuinely wide domain. With a true-message modular inverse, the
complete positive query period consequently distinguishes every distinct
canonical rival. This is an identifiability theorem, not a claim that the
optimized controller traverses that period.

For **even** B, the proof is quantitative. Put

```text
S_r = {x in [2B,3B-1] : r*x mod n is in [2B,3B-1]}.
```

For every canonical `r != 1`, the checked exact integer inequality is

```text
4*|S_r| <= 3B.
```

The proof constructs a forbidden input shift `0 < t <= B/2`. No two members
of S_r can differ by t. The disjoint sets S_r and S_r+t fit into an interval
of length B+t, giving the bound. The residues 0 and -1 are handled explicitly.
No sampled data, population estimate or independence assumption enters this
geometric argument.

If the true message m has a modular inverse and a canonical rival c differs
from it, multiplication by that inverse transports at least B/4 rejecting
residues to distinct actual positive queries which accept m and reject c.
All canonical rivals are covered, including nonunit rivals. Thus an IID
uniform query in `[1,n]` distinguishes each fixed rival with probability at
least `B/(4n)`. Under the byte-width upper bound `n < 65536B`, the exact
per-rival count satisfies

```text
n <= 262144 * distinguishingQueryCount.
```

## Exact finite-source budgets

`PaddingUniformBudget` composes that count with the accepted finite uniform
avoidance/union lemmas. Set

```text
Q = 4*256^2 = 262144
T = Q*(129 + bitLength(n))
```

On the displayed finite IID uniform source space, the **union of all rival
survival events**, not just a fixed rival, has the proved counting bound

```text
badSourceCount * 2^129 <= n^T.
```

The query-count envelopes are 100925440 for a 256-bit modulus and 235143168
for a 768-bit modulus. These are mathematical count certificates for a
candidate fallback, not instructions to run it or a completed implementation.

For a bounded rejection sampler with `n <= W <= 2n` and T requested draws,
put `M=129+bitLength(T)`. The checked sampler-exhaustion allocation is

```text
T*(W-n)^M * 2^129 <= W^M.
```

This counts every requested sampler's exhaustion. The accepted-result
uniformity law, independent source-block composition and connection to the
actual manual sampler remain required before using it as a whole-algorithm
probability theorem. The two half-allocations must be joined only after their
events are proved to cover all wrong/no-result outcomes.

## Progress and budget boundaries

If consecutive candidate integers all pass a positive multiplier s with
`s < n-B`, their diameter d satisfies `d*s <= B-1`. Therefore a computed
single interval after an accepted multiplier `B <= s < n-B` is a singleton.
These conditions are explicit; existence of an accepted multiplier congruent
to one modulo n does not establish this progress condition.

The checked integer family `m=3B-2`, `n=m*d-1` also has long rejection gaps
despite a modular inverse witness and a wide modulus. With d=16000 its n/B
ratio lies in the full-byte-width range. No RSA factor/primality or normal
key-generator certificate is asserted for that family. It is not an official
challenge counterexample or a paper erratum, and no whole-controller timeout
is inferred from its numerical multiplier gap.

Uniform global multipliers may create an enormous interval fragmentation
cost. A query-count certificate alone does not justify using the existing
explicit interval refinement as a practical uniform fallback. No such
fallback is accepted by this checkpoint.

The sequential quotient-window search has a stronger checked obstruction.
For `B = 256^(i+2)` in a valid byte-width family, one source query inspects
at least `2^(8i+9)-2` windows for every oracle. A certified semiprime
instance in that family requires at least 33,554,430 windows. These are
source-search lower bounds on the displayed interval state; the general
family is not certified semiprime and full-controller reachability is not
claimed. [Lean receipt](benchmarks/finite-window-search-lower-proofs.json).

## Precise remaining C2 obligations

1. Supply the actual bounded controller/readout with an explicit time and
   space bound, preserving the optimized route. Prove its entire no-result
   event is contained in the verified rival-survival/sampling events. Do not
   substitute an exponential candidate enumeration or assume the required
   singleton/input trace.
2. Prove the bounded manual sampler's accepted conditional uniformity and
   independent finite-block law, including rejection/exhaustion and all
   consumed words. No entropy-library implementation proof is required.
3. Compose the actual source events, the two 129-bit allocations and every
   remaining branch into the complete `<=2^-128` theorem and a justified
   configuration. Then execute C3's RSA/blinding/nonunit/byte composition.

## Evidence

The fresh checks cover 55 new theorem declarations in five sources and one
literal-name/standard-axiom audit. Every internal Lean cap is 2048 MiB. The
four Std roots pass under 2048 MiB Windows Job caps. The Mathlib budget and
audit roots use 3072 MiB Jobs after a retained 2048 MiB contained-import
failure; largest final Job peak 2357.418 MiB. Failed checks, exact source
snapshots and cap records are retained in isolated C2 directories.

Receipt: `docs/benchmarks/padding-search-completion-math-proofs.json`.
No native protocol code changed or ran; protected delegated files are
unchanged. The full release and published baseline remain open.

## Finite-candidate targeted terminal case

The [Lean readout receipt](benchmarks/finite-candidate-targeted-readout-proofs.json)
checks a small terminal-case alternative. For an invertible candidate, its
manual modular inverse maps every target in the accepted prefix to a query
that the candidate accepts. A distinct actual value rejects at least one
quarter of these targets. The proved per-candidate allocation uses 520
independent uniform targets for a two-candidate case and reserves at most
`2^-129` for wrong-candidate survival after the candidate-count multiplier.
The [joint Lean receipt](benchmarks/padding-targeted-joint47-proofs.json)
subsequently proves the entire wrong-or-missing terminal event at `2^-129`
on one exact finite uniform target source, assuming that the true candidate
is present and each candidate has a modular inverse. The source-controller
practical bound, host random-byte law and native implementation join remain
open.

The [manual byte-stream receipt](benchmarks/padding-target-byte-stream47-proofs.json)
adds an exact bijection from fixed-width valid base-256 blocks to the finite
target space and proves the same `2^-129` fraction on uniformly selected byte
blocks. This verifies the abstract byte-source count, while leaving the
actual host RNG law and implementation join open.

## First nonempty quotient without a sequential scan

The [fast quotient-window receipt](benchmarks/padding-fast-quotient-window47-proofs.json)
uses the Euclidean floor-sum evaluator to count possible multipliers across
any natural quotient range. It proves exactness, bisection to the *first*
nonempty quotient, and at most `k+1` range-count calls for a range of width
`2^k`. Each range-count expression calls the Euclidean evaluator four times.
The [signed source bridge](benchmarks/padding-fast-quotient-signed47-proofs.json)
proves that this bisection returns exactly the old signed `seek` answer on the
valid positive selector domain. The existing `3b` source milestone supplies
the required positive-count range, and the replacement needs at most
`(3b).size+1` exact range counts. The source controller still calls the old
scan and materializes skipped windows; its efficient replacement, transcript
refinement, and whole-run work cap remain open.

The [compact single-interval receipt](benchmarks/padding-fast-source-single47-proofs.json)
checks an executable replacement that omits those empty windows. For every
oracle and budget `Q`, its answer and oracle-call count equal the old
`PaddingSourceSingle.search` result on the valid positive domain, while its
exact range-count calls are at most `Q * ((3b).size + 1)` and, more sharply,
the actual oracle-call count times `((3b).size + 1)`. This is a proved
alternative single-interval route. The wider source controller, host
implementation, full transcript and whole-run bit-cost join remain open.

The [source-choice receipt](benchmarks/padding-fast-source-choice47-proofs.json)
extends that equality and actual-call range-count bound across the controller's initial,
single-interval, and multi-interval choice branches. It proves the signed
state-domain conversion needed by the compact single-interval branch. The
whole-run `run` function still uses the original transcript-building choice;
the compact full-run result is documented below.

The [compact adaptive-run receipt](benchmarks/padding-fast-source-run47-proofs.json)
proves that a full compact alternative preserves the original `run` final
state, answer and total oracle-call count under `StateDomain`. Its exact
Euclidean quotient-range count is bounded by the *actual* total oracle calls
times `((3b).size + 1)`; the caller-budget version follows. Each range count
uses four Euclidean floor sums. The original controller and Python/C# host
routes still construct the old transcript. Full transcript refinement,
host adoption, big-integer bit cost and a bounded path to terminal recovery
remain open.

The compact run also inherits the source controller's honest-oracle soundness:
every returned value is the message, and wrong-or-missing is exactly no answer.
The work bound therefore covers an answer if one is reached; a practical
finite cap that makes no answer sufficiently unlikely is still missing.

The [compact hybrid join](benchmarks/padding-fast-hybrid-join47-proofs.json)
transports the existing finite-source hybrid's entire `2^-128` wrong-or-missing
count to the compact adaptive run. The two hybrid readouts agree on every
finite source table; the compact adaptive phase has the fast quotient-range
count and the fallback schedules exactly `recoveryTrials(population)` source
observations. The fallback's candidate/materialization cost remains too large
for the practical release gate, and host source correspondence is open.

The [post-run readout receipt](benchmarks/padding-fast-hybrid-post47-proofs.json)
adds a no-query singleton check after the compact adaptive run. If that check
returns a value, Lean proves it is the message. On all other states the same
finite-source fallback runs, and the complete `2^-128` bad-stream count is
preserved. The probability of reaching that singleton in a practical number
of adaptive calls is still unproved.

```text
python -X utf8 outputs/research/mathematics/checkpoint_padding_search_completion.py verify
```
