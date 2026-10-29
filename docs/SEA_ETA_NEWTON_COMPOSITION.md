# Actual eta inputs and Newton/extraction composition

The pure-mathematics **A6d.2e.2c.3** gate is closed in **122 endpoints**
across ten modules, completing parent **2c** (411 endpoints across its
five layers). The registered combined current-source audit passes **7,728
exact endpoints**, retains every prior name and uses only standard axioms.
All **3,130 local source/audit modules**, **3,137 main pins** and **78 focused
receipts** are current. See [the proof receipt](benchmarks/sea-eta-newton-composition-proofs.json).
Whole eta generation **2d** is closed in [142 further endpoints](SEA_ETA_GENERATOR_WORK.md). Complete SEA cost remains open.

The proved contract covers both actual eta recovery orders, original-input heights and
complete costs, a single computed j-basis preparation, every retained
positive residual, and the actual returned integer/composite-ring arrays.
Norm identities supply recurrence and extraction premises. A prior
successful Newton execution or successful residual check is not a premise.
Whole-generator validation, trim/reverse and metadata are closed in
[142 further endpoints](SEA_ETA_GENERATOR_WORK.md).

## Verified contracts

| Module | Contract |
| --- | --- |
| `SEAEtaNewtonTotalBridge` | Source-order totals equal existing finite norm totals; retained-cell congruence, final-sum reindexing and ring maps. |
| `SEAEtaNewtonSourceInputs` | Actual pre-Newton source rows, linear original-input heights, both layout domains and native/cache indices; complete Newton costs from those inputs. |
| `SEAEtaNewtonHistoryBounds` | Public row-shape and height invariants for complete or rejected runs; derived uniform extraction inputs. |
| `SEAEtaNewtonNormSource` | Actual generated weighted cells discharge the integral norm recurrence; integer and composite-unit recovery with no runtime-acceptance premise. |
| `SEAEtaNewtonSourceExtraction` | Computed j basis, actual trace/norm representations, exact candidates, derived integer/composite acceptance and every retained residual. |
| `SEAEtaNewtonPolynomialInputs` | Actual completed extraction cache, source-order access coupling, input-derived costs and tight positive-row height slope `C+B+1`. |
| `SEAEtaNewtonCanonical` | Actual manual quotient/history canonicality, saved extraction pivots and exact integer-array equality from modular coefficient equality. |
| `SEAEtaNewtonPolynomialSource` | Actual polynomial-cache cells, integral polynomial Newton identity, integer exactness and composite-unit recovery. |
| `SEAEtaNewtonCoreWork` | Both guarded complete cores, one basis preparation, value-free original-parameter budgets and all accepted/rejected work. |
| `SEAEtaNewtonCoreResults` | Actual core returns, full row shapes and all coefficient cells, canonical output and exact cross-host/cross-order equality. |

All ten modules compile directly with zero diagnostics at 2048 MiB:
122 endpoints on Lean 4.35.0-rc3. The executable core model explicitly
passes the prepared source, basis and extracted caches between phases;
the cost proof charges each preparation once. Both recovery orders return
the integral norm rows, including their full allocated low-first windows.
The genuine-input native replay, registered build and combined
freshness/axiom audit all pass. All 11 audit-configuration tests and owned
lint/format checks pass; native replay is byte-stable.

The source's proved `v < ell` gives `weight(j)+1 <= j` for positive j.
That allows the extracted integer source slope `C+B+1`, where C is the
weighted-row slope and B the computed common j-basis height. Basis
preparation is charged once, before either Newton order.

## Mathematical contract

Correctness uses a prime level and a valid coefficient-ring context.
The complete cost bounds apply to every positive level, including rejected
cores. Public entry validation is the following **2d** gate.

Put `N = ell+1`, `w_i = floor(i*v/ell)` and `P = v+2+verification`.
The stored series denotes a Laurent series multiplied by `q^w_i`.
For `1 <= j <= i`, the actual product shift is
`w_i - w_j - w_(i-j)`, which is either zero or one. Only retained cells
enter a retained output cell; reindexing is applied to the final sum,
not to the sequence of intermediate additions used in the cost proof.

The integral norm identity supplies the Newton recurrence
`i*C_i = -sum_(j=1..i) S_j*C_(i-j)`, with the corresponding shifts in
the series layout. Thus integer division is exact. After mapping into
`ZMod m`, the same identity gives recovery whenever each denominator
`1..N` is coprime to `m`. Primality of `m` is unnecessary.

The computed j powers have the required unit leading coefficient.
Triangular elimination therefore recovers the integral polynomial
coefficients and annihilates every retained residual cell. The source's
`v < ell` implies `w_j+1 <= j` for positive `j`; combining the original
source slope `C` and common computed-basis height `B` gives the
polynomial-input slope `C+B+1`. No measured output height is supplied.

Both cores return `ell+2` low-first rows, with row `i` allocated to
`w_i+1` coefficients, including its zero extension. In modular arithmetic
every returned norm coefficient is canonical, so equality in `ZMod m`
implies exact equality of the returned integer arrays. This proves
cross-host and cross-order equality before the final trim and reversal.
Complete work bounds also cover arbitrary bounded-input rejection;
later phases are skipped and all earlier work remains charged.

## Native validation and boundary

The [source-pinned native receipt](benchmarks/sea-eta-newton-composition-checks.json)
compares both literal C#/Python cores on 140 genuine-input cases per host:
levels 3, 5, 7, 11, 13, 17 and 19, verification-term settings 0 and 2,
integer arithmetic and moduli 101, 121, 4 and 9, in both orders. Independent differential-series
and dense repeated-product references check values. Every source/basis
snapshot, multiplication, write, division and residual scan agrees.
Both hosts have 68 successes and 72 deliberate nonunit rejections;
all successful cross-order returned arrays agree exactly.

The checks cover 140 once-only basis preparations, 460 separate powers,
560 binary rounds, 6,624 Newton products, 26,758 Newton writes, 3,756
divisions, 13,826 extraction writes and 7,266 retained residual checks per
host. Raw values reach 150 bits. Complete generated work is 25,716,554,564
units for Python and 25,780,371,354 for C#, below the common original-input
allowance 99,082,945,523,649,257. These are proved-model arithmetic units,
not wall-clock measurements or sharp complexity estimates.

Nonunit cases bypass the public entry's earlier denominator prelude to
exercise complete paid core rejection. The proofs separately derive core
acceptance from the original mathematical hypotheses; successful native
fixtures are not premises of the universal theorems. Original levels must
be prime for the integral eta identities; coefficient moduli may be composite
when every required denominator is a unit. All retained allocation widths,
zero extensions and canonical representatives are part of the result.

## Subsequent whole-entry closure and next mathematics

Whole eta generation **2d** is closed in [142 further endpoints](SEA_ETA_GENERATOR_WORK.md),
completing the parent eta gate in 853 endpoints. Five mathematical gates
remain: Elkies costs, Atkin costs, SEA controller/fallback costs,
auxiliary-prime/degree bounds and the supported asymptotic, in that order.
Protocol execution, cryptographic distribution hypotheses and operational
failure accounting remain the separately delegated workstream.

## Current Elkies continuation

Scalar partials **A6d.2e.3a** are closed in [148 endpoints](SEA_ELKIES_COST_WORK.md):
all raw/reduced scalar routes, complete original-input costs, general-ring
iterated derivatives and actual eta caller/native bounds.
The complete target, Elkies and SEA cost gates remain open.

Scalar inverse/division and literal tangent operation bodies **3b.1** are
now closed in [73 endpoints](SEA_FIELD_TANGENT_WORK.md). Quotient-polynomial
bodies, complete sparse tangent/quotient partials and all target-program
cost compositions remain the next **3b.2** boundary.
