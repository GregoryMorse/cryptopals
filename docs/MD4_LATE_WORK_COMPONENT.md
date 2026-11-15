# Complete late schedule and MD4 preparation price

The [56-name component receipt](benchmarks/md4-late-work-source-checkpoint.json)
closes the late A6/D6/C6 package and the complete preparation price
producer. `MD4PreparationWork55.result` and `executable_result` prove
that the counted result equals both the original host preparation and
the checked `MD4ExecutableSource55.sourceProgram`, for every sixteen-word
input block. `result_and_prices` also proves successful return and both
complete bounds, without random-input or successful-guard premises.

| Source stage | Forward cap | Inverse cap |
| --- | ---: | ---: |
| Three A6 branches | 138 | 9 |
| D6 branch | 95 | 3 |
| Two low-C6 branches | 252 | 6 |
| High-C6 branch | 45 | 0 |
| Complete late host sequence | **530** | **18** |
| Complete preparation, including the initial/A5/D5/C5/B5 pipeline | **4352** | **88** |

The complete preparation unit-step cap is **4440**. For any natural
forward and inverse step prices, `weighted_price` proves the bound
`4352 * forwardPrice + 88 * inversePrice`. These are MD4 word-step prices;
bit/byte/array/control operations remain separate units. This is not a
compiled CPU-cost or average three-hash claim.

## General signed and skipped-repair accounting

The rotation-seven repair family reads an original prefix at start index
`s`, performs one signed forward operation, then restores outputs at
`s+1`, `s+2` and `s+4`. Each restore costs `2*i+1` forward steps and one
inverse step. For every `s : Fin 12`, the three restores therefore cost
at most `6*s+17` forward/three inverse steps. Including the signed-word
calculation gives **`7*s+18` forward/three inverse steps**, for every bit.
The source instantiates this family at word indices 1, 5 and 9.

The A6 edit costs at most 25/3 and its target test costs 21. The actual
three-entry schedule uses signed-m1 bits 25, 26 and 28 with wanted values
true, false and true: at most 138/9 in total. The D6 edit costs 53/3 and
its two-prefix equality test costs 42: at most 95/3.

Each low-C6 edit costs 81/3, with a 45-step relation test. Both source
branches, output bit 28 equal and bit 29 unequal, cost at most 252/6.
The special high-C6 edit performs only its three literal word updates;
its MD4-step count is zero. Its 45-step inequality test gives the complete
45/0 high-branch bound. Indices in this worksheet are zero based.

These are the actual guard-free late host branches. Prepared-state shield
facts justify their relationship to the checked alternatives in the
existing theory; this counter does not invent extra shield checks. Every
source skip test, signed edit and inverse restoration is included.

## Complete preparation and verification scope

The four late stages compose with exactly the original
`MD4ExecutableSource55.hostLate` result. An incoming prefix carries the
already checked B5 source result, 3822/70 price bounds and successful
return. Optional mapping therefore supplies the complete 4352/88
preparation bounds and preserves the original host/executable programs.
The independent verifier price and the final all-attempt cost substitution
remain open in W3.c/W3.d; this component does not close W3 or paper acceptance.

Opaque stage/prefix definitions contain actual implementations together
with their checked source, price and return proofs. The pure composition
model is an abbreviation, avoiding kernel expansion of concrete MD4
circuits while comparing source definitions. No axiom, assumed price or
cached collision replaces the implementation or its proofs.

Six new mathematical modules pass source checks with zero diagnostics;
153 unchanged prerequisites are reused by exact hash. All 56 literal-name
outputs pass the standard-axiom audit, including outputs with no axioms.
Final source compiler time totals 46.521 seconds; the query takes 9.429
seconds and peaks at 2396.355 MiB. Generic composition uses a 2048 MiB OS
cap; concrete modules and the query use 3072 MiB by retained contained-import
baseline reuse. Lean's internal cap remains 2048 MiB. Failed development
checks are retained separately. The rejected dependent preflight is
explicitly labelled as starting no Lean compiler.

The 56 names are disjoint from the prior 2643-name MD4 receipt union,
yielding a 2699-name union, without a fresh combined query. Published
baseline remains 8691 until R11. Native solutions did not change or run;
all protected draft hashes match. The remaining queue stays at ten
acceptance rounds/31 pending units, with no parent allowance retired.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_late_work.py verify
```
