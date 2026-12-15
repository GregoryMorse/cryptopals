# Challenges 47–48: current source-to-Lean map

This review tracks the manual Python and C# routes. F07-B covers the
[mathematical resource model](#arithmetic-interruptions-and-returns)
and the [fixed Python experiments](#fixed-message-validation).
F07-C remains open for host correspondence and separate result receipts.
Resource bounds allow exhaustion and do not imply successful completion
on every input.

| Source operation | Python / C# | Checked mathematical model | Remaining join |
| --- | --- | --- | --- |
| Public input, key width and initial query budget | [`recover_plaintext`](../Python/Set6/bleichenbacher.py), [`RecoverPlaintext`](../CSharp/Set6/Bleichenbacher.cs) reject zero or noncanonical ciphertext, a width below 11 bytes, and a nonpositive limit. Both default to 2,000,000 queries and permit lower positive overrides. | `PaddingSourceController.enter` takes an already admitted modulus and prefix width; `PaddingPublicEarlyController47.runPublic` takes a public ciphertext. | Prove the host width and validation branches imply the Lean domain, including the C# checked integer conversion. An exception at the query cap must correspond to modeled no-result. Any whole-failure theorem must state a certified budget; the optional one-query setting cannot complete a conforming unit input. |
| Honest callback and accounting | `Pkcs1PrefixOracle` decrypts a canonical ciphertext, tests only the leading `00 02`, and increments its own count. `Ask`/`ask` increments the controller count before each callback and refuses the next call at the cap. | `PaddingOracleRsa47.crt_oracle_equiv`, `PaddingOracleSourceTrace.SourceExecution`, `PaddingSourceController.entry_accounting`. | Join callback argument reduction, every refusal and both counters for **all** reached calls. The fixture traces verify this only for pinned runs. |
| Public nonunit ciphertext | Before blinding, both hosts compute `gcd(ciphertext, modulus)` (manual routes use their own extended Euclidean algorithm). A proper factor yields the other factor, the inverse exponent modulo their Euler product, and the plaintext by modular exponentiation. The returned result has zero oracle calls, zero rounds and no interval state; it is checked by public re-encryption. Zero ciphertext remains outside the hosts' admitted input domain. | `PaddingFactorRecovery48.recoverFromFactor` and `PaddingNonunitRecovery48.nonunit_recovers_including_zero` prove the arithmetic for distinct-prime RSA, including the mathematical zero case. | The host branch now mirrors the proved factor formula on its nonzero admitted domain. The [paired edge receipt](benchmarks/padding-nonunit-public-factor-hosts.json) tests both implementations and manual routes; a literal interpreter-semantics proof is still outside Lean. |
| Initial conforming and blinding branches on unit ciphertexts | Challenge 47 probes the supplied ciphertext once with factor 1. Challenge 48 scans factors from 2, skips nonunit factors without querying, and stops on a conforming blinded ciphertext. | `PaddingSourceController.enter`, `PaddingBlindingSource48` and `PaddingPublicEarlySelectedSource48`. | Connect the native factor-selection order, nonunit factor skips, query count, selected ciphertext and inverse to one joint source. The existing finite bad-factor bound uses a different explicit source law from the deterministic fixture stream. |
| Linear and single-interval search | Both hosts scan consecutive multipliers for the initial and multiple-interval branches. The single-interval branch checks eight nearby quotient windows, then uses a handwritten Euclidean floor sum and bisection to skip a long empty span. It scans candidates in the first feasible window under the same query cap. Optional tracing expands skipped windows; the normal route does not retain them. | `PaddingFloorSumEuclid47`, `PaddingFastQuotientSourceBudget47`, `PaddingFastSourceChoice47`, `PaddingFastSourceRun47` and `PaddingFastQuotientCertificate47.hybrid_eq_source_seek` prove the source-shaped eight-window selector returns the same first window as the source model. The [first-quotient receipt](benchmarks/padding-fast-quotient-current-hosts.json) audits the exact names. | Map the literal host Euclidean recurrence and prefix-count bisection loop to the checked Lean hybrid tail for every admitted state. The paired helper check and both full fixture traces pass, but are not that arbitrary-input mapping. No independent-draw premise may be assigned to these deterministic scans. |
| Exact interval update | Both hosts enumerate quotient values, intersect each candidate with `[2B,3B-1]`, sort and merge touching ranges. Manual variants use insertion sorting; reference variants use collection sorting. | `PaddingOracleHostRefine.rawRefine`, `PaddingOracleHostMerge.refine`, `PaddingOracleSourceTrace.nextState`. | Map signed division and empty ranges, the manual sort and reference sort, simultaneous interval maximum and per-round counter. The model's source trace retains histories; the host retains them only when optional tracing is enabled. |
| Early public finish | After every refinement both hosts count represented integers and test at most three against the public ciphertext. They then invert the blinding factor and check re-encryption of the returned representative. | `PaddingPublicEarlyController47.runPublic`, `PaddingPublicIntervalReadout47`, `PaddingOracleEarlyFixture48`. | Join the public check's selected candidate, inverse, zero further oracle calls and failure branch. The Challenge 48 fixture certifies the 124,069-query prefix and public result; it is not a universal termination theorem. |
| Output and challenge checks | Both challenge modules compare the manual and reference routes and verify the decoded message and counters. | `PaddingOracleRsa47.fixture_attack_completes`, `PaddingOracleEarlyFixture48.early_unblinds_to_plaintext`, and general soundness theorems. | Give 47 and 48 separate receipts for the final native mapping. Soundness of a returned value does not bound no-result probability or all resource use. |

The Python and C# code agree on the relevant branch order and arithmetic in
this review. Their [current-source complete four-route fixture transcript check](benchmarks/padding-public-transcript-current-hosts.json)
independently verified search bands, quotient gaps, interval states, the first
public terminal state and counters on both challenge fixtures. That receipt
pins the current source bytes, although both fixtures are units and do not
enter the nonunit branch. The [current nonunit source check](benchmarks/padding-nonunit-public-factor-hosts.json)
records that separate branch. The
[earlier host receipt](benchmarks/padding-public-early-host-alignment.json)
records the initial 48 early-stop alignment.
F07-B1 has [arithmetic and call bounds](#integer-arithmetic-across-the-branches)
for the modeled cases and a [fixed workspace layout](#simultaneous-storage-at-each-controller-prefix).
The [interruption proof](#arithmetic-interruptions-and-returns) covers intermediate evaluations.
F07-B2 is accepted for the
[fixed-message experiments](#fixed-message-validation). The existing finite
exhaustive fallback has a mathematical failure bound but is not practical.
The [four-candidate local Lean obstruction](benchmarks/padding-four-candidate-gap47-proofs.json)
shows an exact byte-power interval family can require exponentially many empty
quotient windows without consuming an oracle query. The [paired fast-selector
check](benchmarks/padding-fast-quotient-current-hosts.json) confirms both hosts
skip over a 734,921,610,207-window instance; Lean bounds the Euclidean range
counts logarithmically, proves the eight-window hybrid equals full bisection,
and proves the compact selector preserves answers and query counts. The local
gap is therefore removed from the normal single-interval
host route. The constructed modulus is not certified as an RSA semiprime or
reachable. The [interval proof](#interval-growth) now covers refinement counts
through exhaustion. The production resource
claim concerns `trace=None`. Optional diagnostic tracing expands skipped
windows and can emit exponentially
many bands on the local abstract gap family, while fixture trace correctness is
still checked.
The [Lean no-result theorem](benchmarks/padding-public-early-exhaustion47-proofs.json)
rules out silent early failure on an honest reachable interval state; all
modeled no-result outcomes consume the supplied query budget. It does not
bound the chance of that budget being exhausted.

The nonunit route now aligns with the existing Lean factor theorem. It leaves
the two fixed unit-ciphertext transcripts unchanged. The accepted statistical
statement covers only the [fixed-message experiments](#fixed-message-validation).

## What the budget proofs establish

The interval argument bounds the work performed within a budget. Separate
finite counts rule out a general `2^-128` failure bound under the input laws
below. Neither count assumes independent replies to successive queries.

### Interval growth

The [Lean proof](../scripts/CheckIntervalGrowth.lean) and [checked result](benchmarks/interval-growth47-48.json) cover the mathematical interval controller starting from its one initial interval. They apply to any answers, including when the controller stops early or uses all the remaining calls. Write $Q$ for the remaining budget, $n$ for the modulus and $B$ for the interval width. The initial counter can already be nonzero.

The peak number of components and the number of proposed intersections in **each** refinement are at most

$$
K(Q)=\left\lfloor\frac{2n+3BQ}{n}\right\rfloor.
$$

The key is to count the extra pieces created by a change in scale. The earlier scale bounds the width of each surviving piece. The disjoint pieces together span at most $B$, so their extra costs can be summed before rounding. Empty intersections count as proposals. Surviving pieces are already ordered, so the measured insertion sort needs at most one comparison per piece. The proof uses a history as a logical witness. It does not charge the implementation for storing that history.

For either full width, $32768B\le n<65536B$. With $Q\le 2{,}000{,}000$ the bound becomes $2+\lfloor 6{,}000{,}000/32768\rfloor=185$.

| Quantity | Proved limit at either width |
| --- | ---: |
| Calls since entry | $Q$ |
| Final public power checks | 3 |
| Peak components and proposals per refinement | 185 each |
| Total proposals, merge visits and modeled sort comparisons | $QK(Q)\le 370{,}000{,}000$ each |

The specific products and division numerators in `RowBits` have absolute value below $32B^2$. That gives 485 magnitude bits at $B=2^{240}$ and 1,509 at $B=2^{752}$. These are upper limits on integer magnitudes. They say nothing about elapsed seconds or allocator overhead.

The [first receipt](benchmarks/interval-growth47-48.json) records 63 restored project imports and 19 fresh axiom queries. The [combined interval receipt](benchmarks/interval-phase47-48.json) adds eight project imports and checks all 70 declarations in the four files below. Both use Lean 4.35.0-rc3 and the recorded external package identity. The combined release build remains separate.

### Selection and exhaustion

A selection can fail after consuming the last call. It then contributes no refinement row. Counting only successful rows would miss its cost. The [arithmetic proof](../scripts/CheckIntervalArithmetic.lean) uses `Visits` to record every selection under the equations of `runPublic`. Its final case charges the last unsuccessful attempt. Immediate return and zero fuel are distinct from an attempted selection.

For $Q$ calls left on entry, the phase makes at most $Q+1$ selections. Each visited nonempty window consumes at least one call. There are at most $Q$ such windows and $8Q$ slots for the direct prefix checks. For each window, Lean checks that the eight-position prefix followed by bisection returns the same first index as the counted reference. When the prefix succeeds the bisection cost is zero.

Write $d$ for the endpoint bit width. Each bisection uses at most $d$ internal nodes. The leaf contributes no range predicate. Each internal node evaluates two prefix differences with four Euclidean floor sums in total. Each sum has at most $2d$ nonzero-divisor frames. Thus the hybrid tails together have at most $8Qd^2$ frames. The alternative full-bisection reference has a depth count of at most $Q(d+1)$ including leaves. The alternative cost is excluded from the hybrid total.

| Worst-case quantity at two million calls | 256-bit width | 768-bit width |
| --- | ---: | ---: |
| Endpoint bits $d$ | 242 | 754 |
| Full-bisection depth count | 486,000,000 | 1,510,000,000 |
| Hybrid Euclidean frames | 937,024,000,000 | 9,096,256,000,000 |
| Euclidean register bits $W$ | 791 | 2,327 |
| Floor-sum charge in the model below | 11,144,472,455,424,000,000 | 936,004,196,624,640,000,000 |

**Integer sizes and cost model.** The count argument never increases at a Euclidean descent. The other three inputs stay within the same bound $K=2^{d+21}$, including on an unsuccessful run. The products, affine numerators and accumulated sums fit below $3K^3$, hence $W=3(d+21)+2$ bits suffice. The [floor-sum proof](../scripts/CheckIntervalBitCost.lean) counts a test, addition or subtraction as $W$ units, a multiplication as $W^2$ and a division or remainder as $2W^2$. These are fixed-width schoolbook charges. The two occurrences of the reduced affine numerator each pay their own arithmetic.

Each frame pays $5W+13W^2$ and a nonterminal frame pays another $2W+6W^2$. With $F$ frames in $L$ nonempty chains, the exact charge in this model is

$$
F(5W+13W^2)+(F-L)(2W+6W^2).
$$

The displayed ceiling drops the terminal discount. It deliberately combines worst cases. It gives no prediction of wall time, typical work or machine instructions.

### Retained interval state

The [storage proof](../scripts/CheckIntervalStorage.lean) applies when the initial counter plus remaining budget is at most two million. It constructs an injective code for every state in the successful prefix, including the final state on exhaustion. Each of at most 185 pairs has two $d$-bit endpoints. The endpoints are positive, so zero padding distinguishes different list lengths. A previous value uses $d+1$ bits, with zero denoting absence. The counter and peak use 21 and 8 bits.

| Lossless representation | 256-bit width | 768-bit width |
| --- | ---: | ---: |
| One retained state, $371d+30$ bits | 89,812 | 279,764 |
| Before and after states, raw and sorted lists together | 358,704 | 1,117,488 |

The second code assumes no sharing. The proof checks its injectivity and the validity of the snapshot at each refinement. It concerns the listed mathematical values. Stack frames, allocator overhead and language-specific object layouts are outside this figure.

### Interval arithmetic budget

The [combined proof](../scripts/CheckIntervalBudget.lean) bounds the arithmetic of **one interval run**, including early returns and exhaustion. The modulus has exactly the indicated width, the nonnegative exponent fits that width, and the comparison value lies in $[0,n)$. The initial call count plus remaining budget is at most 2,000,000. The proof works for any Boolean response function. It bounds calls to that function separately and leaves their internal work outside the arithmetic total.

The [visit proof](../scripts/CheckIntervalVisits.lean) counts direct checks, scans and bisections, including the last unsuccessful visit. The [refinement and readout proof](../scripts/CheckIntervalPrimitives.lean) charges proposals before filtering and follows the halving recurrence for each final power, including its base case. The arithmetic uses the floor-sum prices above with one extra sign bit outside the floor sums. The two signed widths are 792 and 2,328 bits.

| Fixed-width arithmetic charges | 256-bit width | 768-bit width |
| --- | ---: | ---: |
| Euclidean floor sums | 11,144,472,455,424,000,000 | 936,004,196,624,640,000,000 |
| Selection outside floor sums | 1,918,585,152,001,584 | 49,876,990,272,004,656 |
| Refinement, sorting and merging | 3,720,435,840,000,000 | 32,104,609,920,000,000 |
| Bookkeeping | 7,761,604,471,632 | 58,572,511,022,928 |
| Final powers and comparisons | 5,785,852,248 | 149,883,924,312 |
| **Total ceiling** | **11,150,119,243,806,325,464** | **936,086,236,947,226,951,896** |

The [workspace proof](../scripts/CheckIntervalWorkspace.lean) encodes the four lists above together with the pending returns for both arithmetic recursions. One sentinel bit per sequence preserves its length even for all-zero entries. The proof shows how to reconstruct the arithmetic result after suspension and proves that two different valid payloads cannot share a code.

| Simultaneously represented values | 256-bit width | 768-bit width |
| --- | ---: | ---: |
| Four-list snapshot | 358,704 | 1,117,488 |
| Pending floor-sum additions | 382,845 | 3,509,117 |
| Pending exponent parity bits | 257 | 769 |
| Sixteen registers | 12,657 | 37,233 |
| **Total bits** | **754,463** | **4,664,607** |

The [interval receipt](benchmarks/interval-budget47-48.json) covers these charges and mathematical payloads. The next calculation uses this interval result in the larger arithmetic bound.

### Integer arithmetic across the branches

The [integer budget theorem](../scripts/CheckIntegerBudget.lean) adds the arithmetic before and after the interval phase. It covers both widths for a product of two primes in either order. The exponent fits the width, the input is canonical and the quota is at most 2,000,000. For a continuation the comparison value and correction argument must also be canonical. The proof permits any response function and every remaining budget that fits after entry. The [receipt](benchmarks/integer-budget47-48.json) records the inputs and separate charges.

#### How many integers must be inspected?

The direct case consumes at most one call. In the other case, consider the consecutive integers from 2 onward. Every inspection pays for a greatest common divisor. Only coprime integers use a call. A stopping predicate can end the prefix early. Write $p$ for the smaller prime, $q$ for the larger and $u$ for the number of calls actually used.

The [prefix proof](../scripts/CheckCoprimePrefix.lean) shows that the inspected length is exactly

$$
k=u+\left\lfloor\frac{u}{p-1}\right\rfloor.
$$

Indeed $q$ exceeds 4,000,001 because otherwise even $q^2$ would be below the 256-bit lower bound. Before reaching $q$, the only excluded integers are multiples of $p$. At most $2u$ inspections suffice. A nonempty prefix ends on a coprime value, so the numbers of excluded integers through $k$ and $k+1$ coincide. Inverting that count yields the formula. When the quota is zero, the first check is already terminal and $k=0$.

At the full quota the general ceiling is **4,000,000 inspections**, or **3,000,000** if both primes are odd. If $p>u+1$, every inspection counts. Neither termination nor the skip count assumes independent responses.

#### What the arithmetic total covers

The [Euclid proofs](../scripts/CheckIntegerEuclid.lean) show that the recursive pair of Bézout coefficients and the iterative signed loop agree on the coefficient and gcd. They bound the product before subtraction and allow the first operand to exceed the modulus. The [boundary proofs](../scripts/CheckIntegerBoundary.lean) cover the proper-divisor branch, normalized products, powers, the final comparison charge, and fixed-length byte conversion. A missing result or an out-of-range value stops before the correction charge. The conversion retains leading zero bytes and charges traversal of the previous list at each append.

Let $Q$ denote the quota and $r$ the interval calls. The proof uses $u+r\le Q$. It reserves one additional power and product to recompute the selected value without making another call. After the initial charge the total takes the larger of the proper-divisor and interval branches. An entry that ends before the interval phase fits in the same bound.

| Arithmetic charge | 256-bit width | 768-bit width |
| --- | ---: | ---: |
| Initial gcd and fixed setup | 140,363,963 | 3,677,699,259 |
| Proper-divisor branch after setup | 5,571,029,376 | 144,219,748,992 |
| Inspections and entry guard | 546,376,172,000,792 | 14,580,652,524,002,328 |
| Arithmetic per call across both phases, plus one recomputation | 3,863,510,987,754,528 | 99,976,866,692,408,352 |
| Interval arithmetic | 11,150,119,243,806,325,464 | 936,086,236,947,226,951,896 |
| Correction, final power and bytes | 3,642,411,960 | 94,258,440,888 |
| **Initial charge plus larger branch** | **11,154,529,134,748,856,707** | **936,200,794,564,379,502,723** |

The external Boolean function is a mathematical parameter. Its invocations count toward the quota. These charges cover caller arithmetic. They exclude computation inside that function, physical allocation and diagnostic expansion. The figures combine worst-case charges and provide no timing prediction.

#### Additional simultaneous storage

The [lossless code](../scripts/CheckIntegerWorkspace.lean) combines the interval image with both Euclidean methods and two byte buffers. It preserves signed coefficients and zero entries. The fixed-length result needs no delimiter. A suspended conversion does, since the low bytes alone do not identify their count.

| Simultaneously represented values | 256-bit width | 768-bit width |
| --- | ---: | ---: |
| Interval image | 754,463 | 4,664,607 |
| Pending Euclidean quotients | 131,329 | 1,180,417 |
| Fifteen signed fields | 3,856 | 11,536 |
| Pending bytes and fixed-length result | 513 | 1,537 |
| **Total bits** | **890,161** | **5,858,097** |

### Simultaneous storage at each controller prefix

The [two width theorems](../scripts/CheckLiveWhole.lean) prove an injective encoding for a fixed mathematical layout. They give a resident controller image at every prefix of the actual run. The same size limit holds for every combination of local groups and suspended arithmetic described by `InUse` at that prefix. An empty history covers entry and early return. A failed last selection contributes to the counters even though the interval list never advances.

The [trace proof](../scripts/CheckLiveTrace.lean) ties the forward counters to the same selected steps as the returned report. Its `synchronized` theorem converts recursive additions into three running totals. The `timeline_at` theorem recovers the remaining quota and counters at a prefix. Monotonicity then bounds the intermediate counts by the totals. The mathematical witnesses for the history, the future suffix and the cost calculation take no space in the layout.

| Register groups | Values covered |
| --- | --- |
| [Context, entry, callback, result, bytes](../scripts/CheckLiveBoundary.lean) | Inputs, quota, prefix position, signed call argument, response bit, either result path and byte conversion |
| [Control and candidates](../scripts/CheckLiveRefinement.lean) | Controller counts, list index, partial total and both candidate lists after the small-count test |
| [Seed, scan, band and split](../scripts/CheckLiveSearch.lean) | Starting index, cursor after a miss, both halves of a split and the partial sums retained during the other floor evaluation |
| [Refinement](../scripts/CheckLiveRefinement.lean) | Index and proposal operands together, or merge positions and both intervals |

The [encoder](../scripts/CheckLiveBank.lean) uses twelve rows of at most 32 signed fields. With $v=d+21$, each field uses $3v+3$ bits including its sign. Each row has a sentinel, and the bank has one more. Lengths remain distinguishable even when every field is zero. The program tag has eight bits.

| Storage in bits | 47 | 48 |
| --- | ---: | ---: |
| Arithmetic, lists and byte buffers | 890,161 | 5,858,097 |
| One signed field | 792 | 2,328 |
| One row including sentinel | 25,345 | 74,497 |
| Twelve rows including bank sentinel | 304,141 | 893,965 |
| Program tag | 8 | 8 |
| **Combined ceiling** | **1,194,310** | **6,752,070** |

### Arithmetic interruptions and returns

**F07-B1 accepted for the fixed mathematical model on 2026-12-15.** The [width theorems](../scripts/CheckReturnBridge.lean) combine the arithmetic ceiling with the space needed at intermediate steps. Both widths allow any quota up to 2,000,000. The [replay record](benchmarks/return-space47-48.json) pins the 82 new declarations and 241 parent checks.

| Model parameter | Challenge 47 | Challenge 48 |
| --- | ---: | ---: |
| Width of the product of two primes | 256 bits | 768 bits |
| Fixed byte count | 32 | 96 |
| Caller arithmetic ceiling in the units above | 11,154,529,134,748,856,707 | 936,200,794,564,379,502,723 |
| Simultaneous storage ceiling in bits | 1,194,310 | 6,752,070 |
| Ceiling rounded to whole bytes | 149,289 | 844,009 |

The public exponent fits the width. The input, comparison value and correction argument are canonical residues. The initial count plus remaining budget is at most the quota. These are deterministic resource statements, including exhaustion. The statistical decision below concerns the chance of returning a correct message.

#### How the return proof works

1. **On descent**, the [current frame](../scripts/CheckReturnFrame.lean) holds operands and four lists of pending values. The floor sum saves one additive term, exponentiation saves a parity bit, recursive Euclid saves a quotient and byte conversion saves the low byte. Iterative Euclid updates its signed state directly. A step decreases the sum of the current divisor, exponent, second Euclidean operand, iterative remainder and remaining byte count. The other components are unchanged.
2. **At the turn**, the leaf computes the base cases. Each [return step](../scripts/CheckReturnPop.lean) reads only current data and consumes exactly one saved element. A mathematical parent is used to prove preservation. The program never receives the parent as an input. Every permitted order of pops recovers the root answers and the fixed-length byte string, including leading zeroes.
3. **At an interruption**, a [full mathematical image](../scripts/CheckReturnRead.lean) witnesses membership in the previous `InUse` layout. That image includes mathematical values such as the completed floor sum. To avoid depending on an answer in advance, the [compact encoding](../scripts/CheckReturnWire.lean) separately proves that the actual descent fields fit with a blank output buffer. The return encoding keeps the computed prefix and remaining byte suffix. Both have explicit left inverses.
4. **On resumption**, one tag bit chooses descent or return. Seven bits retain the caller index. The [execution proof](../scripts/CheckReturnExecution.lean) recovers the direction, current data, snapshot, caller index and all twelve groups. The rank decreases lexicographically, so even an interruption just before the turn cannot introduce a cycle. The final result is the only reachable halted state.
5. **At the caller**, [partial snapshots](../scripts/CheckReturnBuffers.lean) include the emitted prefix, sorted suffix, insertion at any cursor, every intermediate merge accumulator, reversal and commit. During the merge, the endpoints of the next component may come from different input intervals. The proof bounds both endpoints directly. [Caller preservation](../scripts/CheckReturnCaller.lean) keeps every occupied group across a call. Committing to the selected destination leaves the others unchanged.

#### Which executions are covered

[Operation sites](../scripts/CheckReturnSites.lean) derive the arithmetic bounds from interval visits and branch data. [The controller proof](../scripts/CheckReturnBridge.lean) relates the saved counts to the same execution that produced the report. At every step the current query count plus the remaining quota equals the initial count plus the original budget. A last unsuccessful selection still uses the available budget even though no new interval state follows.

The [branch lemmas](../scripts/CheckReturnCoverage.lean) cover the filtered entry position, separate proper-divisor return, all four floor evaluations at a split and the final reported value or no answer. Within this model a call retains its caller groups. Multiple independent arithmetic components may coexist and descend in any order, then unwind in any order. The arithmetic ceiling charges the operations used by the selected route. Unused capacity in the joint storage layout adds no arithmetic charge.

The result applies to this mathematical schedule and the declared operation sites. It excludes physical allocator overhead, diagnostic histories and the internal work of the external Boolean function. F07-C1 remains responsible for matching the two hosts to the schedule. The [ledger](LIVE_CLOSURE_LEDGER.json) keeps final acceptance of 47 and 48 separate.

### Numeric checks for the host comparison

The [sixteen width lemmas](../scripts/CheckPublicWidths.lean) and [receipt](benchmarks/public-widths47-48.json) are prerequisites for F07-C1. Neither host has to store a full execution history to track the counters.

| Mathematical quantity | 47 | 48 |
| --- | ---: | ---: |
| Required significant bits | 256 | 768 |
| Unsigned bytes | 32 | 96 |
| Entry position plus two, maximum | 4,000,002 | 4,000,002 |
| Selection attempts, maximum | 2,000,001 | 2,000,001 |
| Windows, maximum | 2,000,000 | 2,000,000 |
| Range count, maximum | 486,000,000 | 1,510,000,000 |

**Check the significant bits separately.** An unsigned byte length of $k$ admits numbers as small as $256^{k-1}$. These have only $8k-7$ significant bits. The two resource profiles require the high bit of the first unsigned byte to be set. Interpreting that exact bit pattern as a signed two’s-complement integer gives a negative value. The fixed-length codec lemma also recovers the original bytes with their leading zeroes.

**Check casts by quantity.** The range count is at most the quota times $d+1$, even with a failed last selection. The proof checks signed 32-bit conversion of the running and final controller counts. The initial interval population is $b$, already at least $2^{31}$ in either profile. The arithmetic ceiling and intermediate products have separate size bounds. A check on the counter types alone cannot justify narrowing those values.

F07-C1 still needs to match the actual bit-length test, signedness, leading zeroes, casts and branch behavior in both hosts. This numerical result neither checks runtime code nor extends the profiles to shorter inputs.

### Replaying the interval proofs

From the project root, use the [interval replay](../scripts/replay_interval_phase.py) after generating the [tracked plan](PROOF_COVERAGE.md#tracked-lean-inventory). It fingerprints the installed compiler and package artifacts, checks all 106 project imports against the pinned closure, then recompiles thirty supplemental files in a temporary directory. All 339 full names and individual axiom lists must agree with the receipts for the [first 70 proofs](benchmarks/interval-phase47-48.json), [48 interval results](benchmarks/interval-budget47-48.json), [62 integer results](benchmarks/integer-budget47-48.json), [61 register and trace results](benchmarks/live-space47-48.json) and [82 interruption and return results](benchmarks/return-space47-48.json), plus the [16 numerical prerequisites](benchmarks/public-widths47-48.json). Each compilation runs at `-M 2048`. Only matching source checkpoints are reused.

```text
python scripts/forecast_tracked_lean.py verify --emit-plan
python scripts/replay_interval_phase.py
```

For manual inspection from the `lean` directory with pinned dependencies, run the commands below in order. Each file except the last produces a local import for later proofs.

```text
lake build PaddingWholeWork47 PaddingWindowThreshold48 PaddingMergedSeparation47 PaddingPublicEarlyController47 PaddingEuclidDepth47 PaddingFastSourceChoice47 PaddingFastQuotientCertificate47
lake build EuclidInverseWork PaddingFactorRecovery48 RSAEntry
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntervalGrowth.olean ../scripts/CheckIntervalGrowth.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntervalArithmetic.olean ../scripts/CheckIntervalArithmetic.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntervalStorage.olean ../scripts/CheckIntervalStorage.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntervalBitCost.olean ../scripts/CheckIntervalBitCost.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntervalPrimitives.olean ../scripts/CheckIntervalPrimitives.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntervalVisits.olean ../scripts/CheckIntervalVisits.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntervalBudget.olean ../scripts/CheckIntervalBudget.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntervalWorkspace.olean ../scripts/CheckIntervalWorkspace.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckCoprimePrefix.olean ../scripts/CheckCoprimePrefix.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntegerEuclid.olean ../scripts/CheckIntegerEuclid.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntegerBoundary.olean ../scripts/CheckIntegerBoundary.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntegerBudget.olean ../scripts/CheckIntegerBudget.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckIntegerWorkspace.olean ../scripts/CheckIntegerWorkspace.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckLiveBank.olean ../scripts/CheckLiveBank.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckLiveSearch.olean ../scripts/CheckLiveSearch.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckLiveRefinement.olean ../scripts/CheckLiveRefinement.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckLiveBoundary.olean ../scripts/CheckLiveBoundary.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckLiveTrace.olean ../scripts/CheckLiveTrace.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckLiveWhole.olean ../scripts/CheckLiveWhole.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnFrame.olean ../scripts/CheckReturnFrame.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnPop.olean ../scripts/CheckReturnPop.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnRead.olean ../scripts/CheckReturnRead.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnWire.olean ../scripts/CheckReturnWire.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnExecution.olean ../scripts/CheckReturnExecution.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnBuffers.olean ../scripts/CheckReturnBuffers.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnCaller.olean ../scripts/CheckReturnCaller.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnSites.olean ../scripts/CheckReturnSites.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnBridge.olean ../scripts/CheckReturnBridge.lean
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckReturnCoverage.olean ../scripts/CheckReturnCoverage.lean
lake env lean -M 2048 --root=../scripts ../scripts/CheckPublicWidths.lean
```

### A common event across all choices

The [finite-choice lemma](../lean/FiniteCommonFailure.lean) gives an exact
minimum over arbitrary selectors. Each selector fails at least on the
intersection of all failure sets. For nonempty choices, one selector
attains that intersection by choosing a successful option whenever one
exists. This last assertion is about sets and makes no complexity claim.

The [47 proof](../lean/CommonFailure47.lean) improves the earlier count
below. Fix the middle string. For each of the two prime divisors, at most
one low digit can admit any payload for which the block is a multiple of
that divisor. Two different low digits would produce two strictly ordered
multiples closer than the divisor, even with different payloads. At least
253 low digits therefore work for **all** payloads simultaneously. Summing
over the middle strings gives

```text
253 * 255^16 / 255^28 = 253 / 255^12 > 2^-88.
```

This one set forces a missing result at every remaining budget through
`2^31` for the certified key. The [48 proof](../lean/CommonFailure48.lean)
shows that the intersection through a cap is exactly exhaustion at the cap.
Its fraction bound holds on any uniform population between the units and
all canonical residues, under the displayed width hypotheses.

In both theorems a finite source can include arbitrary additional choices
or randomness. Its projection onto the original input must be uniform.
All attempts on that same sample still fail on the common set, even if the
schedule depends on the sample. This statement concerns the specified
family of attempts. Independent replacement samples or a separate terminal
result require their own probability accounting.

[Combined theorem and axiom receipt](benchmarks/common-failure47-48-proofs.json). The [fresh dependency replay](benchmarks/common-failure47-48-fresh-closure.json) checked all 244 root declarations in the selected import and Lake prerequisite closure. Only external package objects were reused. [Reproduction commands](PROOF_COVERAGE.md#tracked-lean-inventory).

### Fixed-message validation

**Decision on 2026-12-14.** F07-B2 is accepted for both exercises on the scope below. The [machine ledger](LIVE_CLOSURE_LEDGER.json) pins the decision to the sample and proof in commit `20ca72a0`. Stronger claims for other keys, payloads or residue distributions are optional research. A changed input law, source, budget or outcome rule calls for fresh validation before the limits can be reused.

As with Challenge 56, the evidence and its assumptions stay visible. The mathematical claims differ. Challenge 56 assumes `H_RC4` and derives a conditional failure bound. Here Lean proves the coverage of the statistical procedure. The data supply its observed endpoints. F07-B1 covers the mathematical resource bounds. Host correspondence (F07-C1) and the separate final receipts (F07-C2) remain open.

**What can we expect from the two Python exercises with new padding?** We kept each packaged key, message and reference implementation fixed. We ran each trial in a fresh process and compared the first returned field of `solve()` with the original `MESSAGE`. Only the source of the test padding bytes changed. The probability of interest is returning a wrong message or no message on a fresh draw. This includes exceptions and exhaustion.

| Exercise | Independent test cases | Wrong or missing | One-sided failure limit | Equivalent success floor |
| --- | ---: | ---: | ---: | ---: |
| 47 | 128 | 0 | 2.8409% | 97.1591% |
| 48 | 64 | 0 | 5.6010% | 94.3990% |

These are **simultaneous 95% confidence bounds**. Under repeated sampling with the stated law, the probability of reporting an upper limit below the true failure probability for either exercise is at most 5%. Zero observed failures does not imply zero population risk.

**Design.** The [validation record](benchmarks/fixed-padding-validation47-48.json) contains the fixed design, all 192 public test byte strings, outcomes, consumption counts, timings, source hashes and Lean results. Before the randomized trials, we fixed the two sample sizes, the decision rule and all test strings. The SHA-256 of that design was `6066ecf23206a991bf3f684c2e1a45cf3bab811f787e89a5aee6d5a0212536b2`. The two deterministic timing checks are excluded. The test data came from separate 96-byte draws using Python’s `secrets.token_bytes`. The original generator consumed each stream in order, including rejected zeros. The 47 exercise needs 18 nonzero bytes and 48 needs 38. Exceptions, a 600-second timeout, an exhausted test stream and missing outcomes were all to count as failures. No trial was dropped, replaced or repeated. The one-time local runner was separate from the published solutions.

**Calculation.** For a sample of size `n` with `k` failures, report the smallest millionth `u` in the unit interval with

$$
\sum_{j=0}^k {n\choose j} u^j (1-u)^{n-j} \le 1/40,
$$

or one if none qualifies. With `k = 0` this reduces to `(1 − u)^n ≤ 1/40`. Integer arithmetic checks that each displayed endpoint passes and the previous millionth fails. Each group spends at most 2.5% error probability. The union bound gives at most 5% for both together.

**Scope of the proof.** The [Lean proof](../scripts/CheckFiniteValidation.lean) assumes that within each group the probability of a trial failure stays fixed conditional on each preceding count threshold. Independent fresh draws with a fixed deterministic outcome rule suffice. `count_law` derives the binomial tail. `coverage` proves joint coverage for any observed counts at least as large as the true ones, allowing conservative timeouts. Dependence between groups is allowed. `observed47` and `observed48` check the two exact endpoints. Lean 4.35.0-rc3 checked all 12 axiom queries at `-M 2048` with no warnings. Only standard axioms appeared. The source of randomness and the recorded Python executions are empirical premises.

The experiment covers the returned message. It does not certify every internal byte or diagnostic counter. The separate one-byte/key experiment for 47 and the full-residue or unit laws for 48 have different populations. No numerical transfer is claimed for those populations, new keys, the manual route or C#. The [ledger checker](../scripts/check_live_closure_ledger.py) verifies the sample digest, source pins, complete trial accounting, arithmetic and proof receipt. Rechecking these rows adds no independent samples.

### The 19-in-20 benchmark

**Secondary calculation, 2026-12-15.** The 19-in-20 question came after the original results. This calculation uses the same 192 observations. The prospective analysis above remains the basis of F07-B2.

Suppose **either** exercise has a true success probability at most $19/20$. How likely is a clean sweep in **both** groups? The weaker population must itself have produced a clean sweep. If that is 47, the probability is at most $(19/20)^{128}$. If it is 48, the bound is $(19/20)^{64}$. The larger number covers both possibilities, even if the groups are dependent.

$$
\Pr(\text{zero failures in both groups}) \le
\max\{(19/20)^{128}, (19/20)^{64}\} =
(19/20)^{64} \approx 3.752414\%.
$$

This bound is sharp under the trial model. If 47 always succeeds, 48 succeeds with probability exactly $19/20$ on each fresh draw and all outcomes are counted exactly, equality holds. Pooling 192 trials would incorrectly assume the two populations share a rate. The joint rule makes no claim after even one failure. The original procedure reports two limits for every outcome.

The [Lean proofs](../scripts/CheckAllClear.lean) and [replay record](benchmarks/joint-zero47-48.json) verify the inequality and boundary case. The percentage is a sampling probability under the stated hypothesis. It gives neither the probability that the hypothesis is true nor an unconditional guarantee of future performance. The same fixed keys, messages, Python implementation, timeouts and exhaustion rules apply.

### Joint lower limits after two clean samples

The observed success rates were **128/128** and **64/64**. We can invert the joint test above to answer a different question. How high a success floor can the two clean samples support together at 95% confidence?

For a group of size $n$, take the largest integer $k$ with $20k^n \le 10^{6n}$. Report $k/10^6$ for each group **only if both groups had zero failures**. Otherwise report zero for both. The smaller sample determines the common floor when both groups are clean.

| Exercise | Sample size | Lower success limit | Upper failure limit |
| --- | ---: | ---: | ---: |
| 47 | 128 | 97.6867% | 2.3133% |
| 48 | 64 | 95.4270% | 4.5730% |

If either reported floor is too high, the corresponding group must have produced a clean sample despite having success probability below its threshold. That happens with probability at most $1/20$. When both true rates are below the thresholds, the rule still needs both samples to be clean. This is why the error bound uses the maximum of the two tail probabilities. The argument allows dependence between groups.

In Lean, **grid_limits** verifies both exact power inequalities and checks that raising either floor by one millionth exceeds the corresponding tail budget. **lower_coverage** bounds the probability of overstating either success rate over the entire sample space. **observed_coverage** specializes it to these sample sizes and thresholds.

This is a **retrospective analysis** of the same observations. Its sharper limits come at the cost of giving up both positive floors after a single failure. The [original analysis](#fixed-message-validation) was specified before sampling and remains the primary result. Neither rule establishes a universal success rate or predicts how many failures will occur in the next twenty runs.

### Rechecking the accepted reliability evidence

Run the [validation report](../scripts/replay_fixed_validation.py) from the project root. The default checks the cached observations, the sampling design, the source hashes, the exact integer inequalities and the proof records. The second command also compiles both statistical proofs in a temporary directory using the pinned Lean compiler and installed dependencies. Neither command reruns a trial.

```text
python scripts/replay_fixed_validation.py
python scripts/replay_fixed_validation.py --lean
```

| Python exercise | Observed successes | Primary lower limit | Secondary lower limit |
| --- | ---: | ---: | ---: |
| 47 | 128/128 | 97.1591% | 97.6867% |
| 48 | 64/64 | 94.3990% | 95.4270% |

Each column of lower limits uses a separate rule with 95% simultaneous coverage for the two exercises. Only the secondary rule clears 19/20 for both. It uses the same observations and was evaluated after the results were known. The accepted primary analysis remains unchanged. Neither column implies one expected failure per twenty trials or guarantees a particular future block of twenty.

For a manual check from the `lean` directory after building the dependencies, run

```text
lake env lean -M 2048 --root=../scripts -o .lake/build/lib/lean/CheckFiniteValidation.olean ../scripts/CheckFiniteValidation.lean
lake env lean -M 2048 --root=../scripts ../scripts/CheckAllClear.lean
```

### What failure rate follows from partial outcomes?

**Result for the current finite policies.** The [Lean check](../scripts/CheckCommonFailureLaws.lean) and [verification record](benchmarks/failure-laws47-48.json) bound the probability of a wrong or missing result, including exhaustion. The counts rule out the preferred `2^-128` ceiling in the experiments below. They leave the actual uniform rates undetermined. In particular there is no proved `2^-32` ceiling for either experiment.

The two sides have separate premises. For the lower bound the common failure event must force a wrong or missing result. For the upper bound `RespectsClass` requires the final outcome to preserve correct returns on positive nonunits. The existing [correctness theorem](../lean/PaddingFactorRecovery48.lean) supplies the mathematical result for that class. These statements leave the separate Python and C# correspondence obligations open.

| Uniform experiment | Proved failure floor | Proved failure ceiling with the stated success premise |
| --- | --- | --- |
| 47 on the certified single key, any fixed one-byte payload | `(8 × 255^17 − 313174699) / 255^28`, about `2.699 × 10^-26` | `1 − G / 255^28`, about `1 − 6.761 × 10^-39` |
| 48 on all canonical residues, including zero | `L / n` | `(φ + 1) / n` |
| 48 on the positive canonical residues | `L / (n − 1)` | `φ / (n − 1)` |
| 48 on units alone | `L / φ` | `1`. A separately certified success on that same population gives `1 − 1/φ`. |

**47.** The denominator is all `255^28` independent uniform nonzero-byte strings. The earlier count fixed eleven leading bytes. The entire proved interval allows eight choices for the last of those eleven. This gives `8 × 255^17` strings. Even allowing every payload, at most 134,217,728 and 178,956,971 strings can be excluded by the respective divisibility conditions. Counting all multiples in the interval overestimates these exclusions safely. The resulting floor exceeds `2^-85`, simultaneously for every payload and remaining budget through `2^31`. It is specific to one key.

For the other side, `G = 163349757635100134273912116164` is a lower bound on the number of successes **on that same key** for each fixed payload. `ByteCount.nonunit_count47` counts the two disjoint divisibility classes. For each of the 28 digit positions it bounds the number of zero bytes by packing disjoint translates of the corresponding indices into a slightly longer interval. It charges the boundary loss, then adds all 28 exclusions. No independence of digit events is assumed. The resulting upper bound is very close to one. The `2^-64` target remains undecided on this population.

**48.** Write `n = pq` and `φ = (p − 1)(q − 1)` for distinct odd primes. The upper bounds require a positive exponent coprime to this product. There are exactly `φ` units. Among all residues the additional possible failure is zero, which lies outside the hosts' positive domain. Restricting the population to units removes all the successes counted by this argument.

For the default budget, `3B ≤ n < 65536B` and `B ≥ 2^72`, put `u = floor((2B − 1)/6000001)` and `L = u − floor(u/p) − floor(u/q)`. The interval already covered by the exhaustion proof contains at least `L` units. Subtracting both counts of multiples improves on keeping one unit per triple. `SmallCount.uniform48_and_worst_case` gives the following strict inequalities on all three populations.

* Failure exceeds `1/294912049153` (about `3.391 × 10^-12`), excluding a `2^-39` ceiling.
* When both primes are at least `2^40`, failure exceeds `1/196608032769` (about `5.086 × 10^-12`), excluding a `2^-38` ceiling.

The integer bounds in the table retain the actual population size and can be stronger. The calculations do not give an observed frequency or a bound for an average over randomly generated keys.

**Unrestricted distributions.** Under the failure containment premise the maximum is exactly **1** in both cases. The positive counts give a failing input. Placing all probability on it attains the upper bound. This result gives no estimate of the uniform rate.

**Fixed examples.** Each [archived host comparison](benchmarks/padding-public-transcript-current-hosts.json) succeeded on one distinct example checked four ways. The 47 modulus differs from the modulus in the lower bound. For 48, counting one success requires membership in the same population with the same key, budget and outcome rule. The Lean lemma takes these facts as premises. Rechecking the archived source hashes does not provide additional samples.

The [finite counting check](../scripts/CheckCommonFailureLaws.lean) gives an exact answer to a narrower question. Suppose we know which **distinct inputs in one uniform population** are certified failures and which are certified successes. Write $N$ for the population size, $b$ for the count of certified failures and $g$ for the count of certified successes. If these disjoint sets are the only evidence, the sharp interval for the failure rate is

$$
\frac{b}{N}\ \le\ P(\text{wrong or missing})\ \le\ 1-\frac{g}{N}.
$$

Both endpoints describe possible completions of the evidence. Assign all unclassified inputs to success for the lower endpoint, or to failure for the upper endpoint. The actual program has a particular outcome on each input. Neither assignment is a claim about what it does.

* `sharp_count_interval` proves that these endpoints cannot be improved from the two sets alone.
* `exact_coverage_threshold` proves that the partial classification implies a ceiling of $1/d$ exactly when $g \ge N-\lfloor N/d\rfloor$. A mathematical proof may cover many inputs at once. No enumeration is required.
* `one_success_insufficient` proves that even one success in the correct population cannot force either proposed ceiling when $N\ge2$. Replaying the same example in several implementations still counts as one input.
* `default48_excludes_64` imports the common-event result for the default budget and rules out the 64-bit ceiling on that domain.

Older [47](benchmarks/padding-adaptive-resume-join47-proofs.json) and [48](benchmarks/padding-blinded-hybrid48-proofs.json) results concern different mathematical assumptions or procedures. Their numerical upper bounds do not transfer to the present whole runs.

The table records the current limitations in place of a fixed alternative exponent. Narrowing the interval requires information about the remaining outcomes in the same experiment. The bounds above leave both complete-result checks open.

### How much would the probability law have to change?

The [standalone Lean check](../scripts/CheckCommonFailureLaws.lean) imports the two simultaneous lower bounds. Let $U$ denote one of the uniform reference laws below and let $E$ denote the event on which all the permitted choices fail. Suppose the new input law is $Q$ and the probability of a wrong or missing result is $F$. The comparison requires $Q(E)\le F$. It allows arbitrary dependence between choices and the input whenever this containment still holds.

Write $t=2^{-128}$. If $U(E)>2^{-k}$ and $F\le t$, then

$$
d_{\rm TV}(U,Q)\ \ge\ U(E)-Q(E)\ >\ 2^{-k}-t.
$$

The theorem `variation_gap` exhibits the existence of an event with this strict gap, using the finite event definition of total variation. The theorem `mixture_weight_lt` gives a second necessary condition. If $Q$ contains a fraction $w$ of $U$, then $w U(E)\le Q(E)$, hence $w<2^{k-128}$.

| Reference law | Required total variation distance | Required reference weight |
| --- | ---: | ---: |
| 47 on the certified single key, uniform padding | Greater than `2^-85 - 2^-128` | Less than `2^-43` |
| 48 at the default budget with `B >= 2^72` | Greater than `2^-39 - 2^-128` | Less than `2^-89` |
| 48 on the stated population, budget below `2^31` | Greater than `2^-51 - 2^-128` | Less than `2^-77` |

These are necessary conditions only. In particular, distributions within `2^-128` total variation of the original laws still fail the target. For 47 this statement concerns the specified key. An average over a different key distribution would be a different claim. Neither calculation rules out all alternative models or proves a positive upper bound for any of them.

On 2026-12-14 Lean 4.35.0-rc3 checked the 17 declarations at `-M 2048` with zero warnings. All 17 used only `propext`, `Quot.sound` and `Classical.choice`. The check restored 84 project modules from source-verified checkpoints and queried the original 45 names again. All matched the recorded lists. This standalone check is outside the combined project count. To repeat it from the `lean` directory with the project's pinned dependencies, run

```text
lake build CommonFailure47 CommonFailure48 PaddingFactorRecovery48
lake env lean -M 2048 --root=../scripts ../scripts/CheckCommonFailureLaws.lean
```

### 47 under independent uniform nonzero padding

The original [Lean proof](../lean/PaddingRotationBudget47.lean) uses one
[certified pair of primes](../lean/PaddingRotationPrimes47.lean), a 256-bit
modulus and exponent three. For every fixed one-byte payload, there are
`255^28` equally likely padding strings. The [rotation lemma](../lean/PaddingInitialRotation47.lean)
excludes every hit in the first `2^31` search positions for a whole interval
of representatives. The count fixes eleven high bytes and varies sixteen
middle bytes freely. For each middle string at least one of three low bytes
makes a unit. Projecting back to the middle bytes proves the counted strings
are distinct.

Lean checks that the ciphertext is positive, below the modulus and coprime
to it. The entry query succeeds. With any remaining budget through `2^31`,
the early controller spends that budget, leaves the state unchanged and
returns no answer. The failure probability is at least
`255^16 / 255^28 = 255^-12 > 2^-96`. This refutes a per-key claim for all
admissible keys. It supplies no average over a random key generator.

### 48 under uniform canonical units

The original [consecutive scan proof](../lean/PaddingBlindingUnitGap48.lean) counts
all `Q` queries from the start at two. There is no entry charge at one.
The [three-term lemma](../lean/ThreeUnitGap.lean) bounds the number of
coprimality checks by `3(Q+1)` on exhaustion, including the final refusal.
The last possible queried value is at most `3Q+1`. Every small unit with
`m(3Q+1) < 2B` stays below the window. The count includes only inputs
already outside the window, while the denominator includes every unit.

For `n = pq` with odd primes, `3B <= n < 65536B`, `B >= 2^(e+3)` and
`Q < 2^e`, the exhausted count exceeds `n / 2^(e+20)`. Setting `e = 21`
or `31` rules out the default or the entire signed 32-bit range respectively.
Setting `e = 108` proves that any output rule returning no answer on
exhaustion needs **at least** `2^108` queries to meet the whole-result
target when `B >= 2^111`. This necessary condition gives no sufficient cap.
The uniform-unit law is distinct from the padding law for 47 and the fixed
inputs in both host checks.

### Replaying the mathematical checks

From the repository root with the pinned compiler and dependencies built,
run the following command. It rebuilds the named modules into a temporary
directory, checks normalized source hashes and compares every public
theorem with Lean's transitive axiom report.

```text
python scripts/check_lean_components.py docs/benchmarks/padding-initial-rotation47-proofs.json docs/benchmarks/padding-consecutive-budget48-proofs.json docs/benchmarks/fault66-scalar-domain-proofs.json
python scripts/check_lean_components.py docs/benchmarks/common-failure47-48-proofs.json
```

The three receipts in the first command cover 32 distinct public theorems. The two counts share
one theorem. The second command checks 45 names including those two earlier groups. F26 still requires a clean combined build.

## Reviewed source SHA-256 (worktree bytes)

| File | SHA-256 |
| --- | --- |
| `Python/Set6/bleichenbacher.py` | `786f66ccd91a93875fa65c6520069f629c8b618a2b59f5c82accbb542f1f2c47` |
| `Python/Set6/Solution6_47.py` | `cd5eb5fc35524a87e5236b520ee685edff94f5060a1289bc68bdee8e53ccd309` |
| `Python/Set6/Solution6_48.py` | `40232a3271ee7194ddffb96462e4c0ecafc7366805a43e9c11e90cbc9ea39d0c` |
| `CSharp/Set6/Bleichenbacher.cs` | `801ee4455badf2e9f56b6e8acfba43d2b2d29ff77826e29fc68192f2e1b55f21` |
| `CSharp/Set6/Solution6_47.cs` | `6029da792cf6f55c1d19a3bf73a381525ce953a60472e9868241e6bfd05f3404` |
| `CSharp/Set6/Solution6_48.cs` | `36211696ac29a770be8270439e7ad47fd0f301c073885dd4b3b3d2d3bfb25590` |
