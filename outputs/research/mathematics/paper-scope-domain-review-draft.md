# Historical foundational result-domain review

The retained table below is preparation evidence, superseded by the accepted
[187-name P1-P15 manifest](../../../docs/benchmarks/paper-scope-p1-p15.json)
and [current work map](../../../docs/PAPER_SCOPE_P1_P15_WORK.md).
References below to pending checks describe that earlier draft, not the
current execution state. R10.4a is now closed and R10.4b is next.

| Paper | Mathematical distinction to preserve in the final manifest | Required remaining acceptance check |
| --- | --- | --- |
| P1 | Complete exact PKCS#7 recovery and conservative 4352-query/block accounting; the last-byte confirmation removes longer-padding ambiguity deterministically. | Match the modeled Boolean queries and full native collector schedule to the manual route. |
| P2 | XOR cancellation is unconditional; language-based recovery requires the displayed unique-best/candidate specification. | Map the actual corpus/scorer domain without claiming arbitrary-plaintext identifiability. |
| P3 | Untempering, actual 624-output capture, exact post-observation state and arbitrary future prediction are now proved. Seed scans retain all matching seeds. | Finish version/manual-route and errata mapping; distinguish the 1998 paper from the scalar initialization revision below. |
| P4 | Byte-aligned strengthening and actual MD4/SHA-1 continuation are general. The correct key-length guess supplies the extension equation. | Include finite guess inclusion/acceptance and the precise encoded-length convention. |
| P5 | Exact comparator and median algebra are separated from probability. The source theorem explicitly assumes measurable independent uniform wide-word draws. | Record complete wrong-or-none/rejection events, both 2^-129 allocations and the exact model/host interpretation; no universal network-noise theorem. |
| P6 | Agreement is general modular algebra; zero-secret conclusions require positive exponents, and minus-one cases retain exponent parity. | Link exact malicious-value cases and validation domains, without a discrete-log hardness claim. |
| P7 | Exact orders, complete residue scans and generalized CRT are mathematical results. Tag separation or the ideal-tag law remains explicit. | Keep protected host drafts excluded and identify the exact law/budget at the mixed parent. |
| P8 | Honest-secret/proof equality is deterministic; dictionary recovery establishes inclusion and matching, with collisions retained. | Match challenge encodings, actual dictionary inclusion and any additional uniqueness claim. |
| P9 | Distinct-prime RSA includes nonunit messages. The computed inverse and byte-envelope value/width conditions remain explicit. | Include multiplicativity and the separate primality/rejection allocation wherever actual key generation is randomized. |
| P10 | Pairwise CRT, reduction before cube extraction and the message bounds yield deterministic broadcast recovery. The shared integer-Newton implementation now has a checked general correctness/termination proof and the full broadcast composition. | Retain the proved challenge-instruction counterexample and identify the exact special-case scope; no optimal general Newton-rate claim is transferred. |
| P11 | General cube-window geometry and concrete digest/block certificates have different domains; the actual computed Newton ceiling is now proved equal to the certified candidate, with prefix acceptance and strict rejection. | Match actual construction and verifier bytes rather than crediting every ASN.1 parser. |
| P12 | Bad-generator identities include the zero-exponent exception. Magic-signature construction retains modular inverse/range conditions. | Connect all required generic construction conditions and the certified concrete message cases. |
| P13 | General interval/refinement/source-trace correctness is conditional on its execution hypotheses. The 81,474- and 124,074-query completions are certified fixtures. | Inspect blinding/unblinding and all search phases; retain the advertised-domain and exhaustion distinction instead of generalizing the fixture certificates. |
| P14 | Actual-AES MAC identities are general under their displayed IV/message-domain premises; concrete bytes/tags are separately certified. | Keep parser/browser acceptance in its interpretation row and preserve fixed-length theorem assumptions. |

## P3: verified primary implementation revision

The authors identify a weakness in older initialization routines and
recommend the revised scalar initializer on their
[2002 initialization page](https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/emt19937ar.html).
Their [reference source](https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/CODES/mt19937ar.c)
labels the improvement 26 January 2002. Its scalar recurrence, integer
generation constants and tempering parameters match the mathematical
definitions inspected here. The required scope is scalar 32-bit seeding
and integer output; array seeding and floating outputs are separate.

This is a documented implementation revision, not a new paper erratum.
The native implementation-version audit remains an explicit final check.
The new observation bridge is checked in
`docs/benchmarks/mt-clone-observation-source-checkpoint.json`; all paper
coverage flags remain false until the complete result/route/domain,
primary-source, axiom and fifteen-ID acceptance checks pass.
