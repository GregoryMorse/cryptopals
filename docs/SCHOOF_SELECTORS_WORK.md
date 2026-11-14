# Generated selectors: complete mathematical stopping and work

Checkpoint: 2026-11-14. **R8.3b is source-closed: 97 endpoints in 22
modules**, including 57 new endpoints in twelve modules, source commit
`0b181395`. All source checks have zero diagnostics. A fresh literal
97-name standard-axiom query passes. See
[the source receipt](benchmarks/schoof-selectors-source-checkpoint.json).
The [earlier forty-endpoint component](SCHOOF_ODD_SELECTOR_WORK.md) is
included unchanged. **Next is R8.4**, the original native entry/core join.

## What is proved

Set `L(p)=65536+16*p.size`, `N(B)=(2*B).size`. The unconditional permitted
prime product from R8.3a supplies a sufficient cutoff. Both policies
derive their actual prime lists by executing the bounded manual search
reports. No favorable stream, prime-density hypothesis or free search
callback is a premise.

| Property | Odd-prefix policy | Classical leading-two policy |
| --- | --- | --- |
| Initial state | Previous prime two, modulus one. | Unconsumed candidate two, modulus one. |
| Characteristic | The actual auxiliary search skips it, at most once globally. | The actual while loop skips it when consumed, at most once globally. |
| Completion | Actual source fuel `N(B)`, including its final post-fuel width check. | Proof allowance `N(B)+1` suffices; its exhaustion is unreachable. This totalizes the while proof and adds no native fuel test. |
| Prime provenance | Actual successive least permitted primes; ordered, unique and coprime at every append. | Exactly the prime product strictly below the current unconsumed candidate, with the characteristic excluded. Visits are strictly increasing primes; emitted values are the characteristic-free filter. |
| Strict stopping width | Returned modulus `>2*B`, equal to the emitted product. | Same. |
| Emitted/visited count | Emitted length `<=N(B)`; raw searches `<=emitted+1`. | Visits `<=N(B)+1` and `<=emitted+1`; one raw search per visit. |
| Actual candidate tests | Exactly `finalPrevious-2`, hence `<=L-2`; no repeats across the characteristic skip. | Every rejected candidate retained; total `<=L*(N(B)+1)`. |
| Maximum actual emitted/tested prime | Emitted and actually tested values `<=L`; conservative search guard endpoints may be larger. | Emitted/visited primes `<=L`; actual tested values and final unused candidate `<=2*L`. |
| Modulus overshoot | `<=1+2*B*L`, including zero-target empty return. | Same. |

The classical raw next-prime call occurs **after every visit and before
the next width test**. Thus the last call is paid even when its result is
unused. If that unused result equals the characteristic, the source stops
without consuming it or performing another skip search. The model preserves
this ordering. An initially satisfied width test makes no prime call.

For original curve targets, the checked `target_bound` covers both
`B=p` and `B=2*p.sqrt+2`. `both_policies` combines typed odd readiness,
classical completion, the exact classical control bridge and the sharp odd
test bound for both host schedules. C# requires `4*L<=Int32.MaxValue`;
`p.size<=33550335` supplies that conservative domain. The generic leaf
contracts instead use `65536+16*(max p (B+1)).size` for arbitrary natural `B`.

## Complete control work and typed readiness

The classical report derives the supplied-selection model's input as
`visited ++ [finalCandidate]`. Its checked agreement gives the exact
chosen list, visited list, unconsumed singleton, final modulus/count,
stop tests, successful completion and raw-search input list. In particular,

`actualSelector.work = suppliedSelection.work + actualSelector.searchWork`.

All reached raw search bodies are paid, including rejected composites and
the final unused call. Residue/append/modulus-product arithmetic remains
owned by the existing CRT-step component; selection does not charge those
same operations again. The odd preselector separately pays its own product,
append, counters, source guards, search and final-copy work.

The **actual odd-selector output** converts to `Auxiliary p` indices with
literal list equality and a `CoprimePrefix`. It supplies the controller's
actual `SEAControllerObservationDomain.skeleton` with `PrimeReady`, strict
width, length/prime bounds and complete raw-selector cost. Typed conversion
is the mathematical representation used by the proof, not another native
primality scan. The prime-field premise is explicit for this typed layer.

## Exact source map

The ten earlier [odd-selector modules](SCHOOF_ODD_SELECTOR_WORK.md) contribute
40 unchanged checked endpoints. The twelve new modules contribute 57:

| Module | Endpoints | Contract |
| --- | ---: | --- |
| [SchoofClassicalPrimeProducts](../lean/SchoofClassicalPrimeProducts.lean) | 8 | Complete permitted product, exact raw-next transition, odd-product comparison and consumed-candidate cutoff. |
| [SchoofClassicalSelectorProgram](../lean/SchoofClassicalSelectorProgram.lean) | 2 | Actual leading-two/skip/raw-search control, final unconsumed candidate and separated search/control fees. |
| [SchoofClassicalSelectorDomain](../lean/SchoofClassicalSelectorDomain.lean) | 6 | Generated prime/product/coprimality/overshoot domain, raw advance and once-only skip potential. |
| [SchoofClassicalSelectorMeaning](../lean/SchoofClassicalSelectorMeaning.lean) | 4 | Actual completion, sufficient proof allowance, exact emitted product/filter, visit count and strict width. |
| [SchoofClassicalSelectorWork](../lean/SchoofClassicalSelectorWork.lean) | 6 | Complete original-input selection/search price; residue/product work remains in CRT. |
| [SchoofSelectorSearchBounds](../lean/SchoofSelectorSearchBounds.lean) | 4 | Exact successful cursor, actual raw/auxiliary tested intervals and candidate-list lengths. |
| [SchoofClassicalSelectorCounters](../lean/SchoofClassicalSelectorCounters.lean) | 3 | All visited prime/order/cursor facts, global skip/test bounds and emitted-list order. |
| [SchoofClassicalSelectorPublic](../lean/SchoofClassicalSelectorPublic.lean) | 9 | Fixed/generic original-input completion/cost, searches/tests, actual tested maximum and emitted uniqueness. |
| [SchoofGeneratedAuxiliaryPrefix](../lean/SchoofGeneratedAuxiliaryPrefix.lean) | 5 | Actual raw return to typed auxiliaries and the controller's exact readiness predicate, with both cutoff policies. |
| [SchoofClassicalSelectionBridge](../lean/SchoofClassicalSelectionBridge.lean) | 2 | Generated supplied-selection correspondence and exact control-plus-search work identity. |
| [SchoofOddSelectorSearchBounds](../lean/SchoofOddSelectorSearchBounds.lean) | 5 | Exact telescoping candidate count, sharp global count and every reached call's actual tested interval bound. |
| [SchoofSelectorCurveTargets](../lean/SchoofSelectorCurveTargets.lean) | 3 | Both original targets and host schedules, typed/classical completion and original-bit-domain corollary. |

## Evidence and next boundary

Lean is **4.35.0-rc3**. Source checks cover 89 endpoints at 2048 MiB and
eight at 3072 MiB. The typed-prefix and final target joins needed 3072 MiB
after retained exact-source-hash memory failures at 2048 MiB. The fresh full
97-name query also needed 3072 MiB after its retained 2048 MiB failure.
All dependencies are standard axioms. The receipt pins 2,452 unchanged
prerequisite sources, configuration, prior receipts and root artifacts
before/after the fresh query; those prerequisites were not freshly rebuilt.
Development diagnostics/failures and successful compiler timings remain
separate. Active development time is not inferred from compiler seconds.

No native arithmetic changed. The existing 2,118 next-prime and 35 skip
leaf cases per host are reused after the complete source/checker closure
matches; no fresh whole-selector/native-entry run is claimed. All six
delegated file hashes match and their draft is outside the import closure.

**R8.4 must expose explicit manual-search/manual-root original-entry routes
in both hosts**, retaining efficient references, and join selector reports
to the classical core and SEA controller. The old `_next_prime`/`NextPrime`
probable-prime helpers are still reference routes; this proof does not
verify those helpers or Python/.NET runtimes. Strict accepted-kernel domains,
small-field/fallback branches and once-only full entry cost are R8.4.

R8.5's milestone audit, R9 substitutions, R10 complexity/papers and R11
fresh combined publication remain open. R8 has **177 checked component
endpoints in 36 modules**, not a fresh combined 177-name build. The published
combined baseline stays **8,691**. See [the ordered plan](PURE_MATH_ROUNDS.md).
