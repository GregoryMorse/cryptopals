# Complete constructed component-attempt mathematics

**A6d.2b.4 closes 38 endpoints in eight source/audit pairs.** All eight
sources compile without diagnostics on Lean 4.35.0-rc3 at **2048 MiB**.
Source checkpoints: 9c734695 and 0be150ed.

The combined current-source gate passes **5,896 exact endpoints** across
**2,281 local source/audit modules**, with **2,288 main source pins** current
and standard axioms only. All **57 focused receipts** are current.

The complete fresh component attempt now composes actual normalization,
initialization, initial point reads, signed Frobenius, remainder work,
point loops, scan setup and selection. Starting contexts, canonical points
and runtime/cache invariants are derived from those executions. No supplied
successful inverse, initialization, Frobenius image or point attempt is a
proof premise.

This closes **A6d.2b**, the complete component-attempt cost exit. The next
exit is **A6d.2c**, composing actual factor/sign construction and every
aborted attempt into the finite retry tree. The full counter/controller
and parameter/asymptotic parents remain open.

## Exact proof map

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| [SchoofPreparedPointReads](../lean/SchoofPreparedPointReads.lean) | 5 | Execute the initial X/Y getters before Frobenius. Derive canonical point shape, reducer correctness and complete read work; preserve the cubic potential and exact manual point value. |
| [SchoofPreparedFrobeniusFrame](../lean/SchoofPreparedFrobeniusFrame.lean) | 5 | Derive canonical/bounded generated images and the complete signed-entry frame. Preserve existing certified units and all state/work on even or negative-field rejection. |
| [SchoofPreparedTraceBody](../lean/SchoofPreparedTraceBody.lean) | 6 | Charge the actual caller remainder before scaling and scan-local initialization after target addition. Compose every reached point/scan/selection prefix and preserve unique results and exact failed coordinates. |
| [SchoofPreparedStartContracts](../lean/SchoofPreparedStartContracts.lean) | 5 | Construct Context from the computed monic modulus. Derive actual stored values, root readiness, bounded/correct initial arithmetic state, empty certified-unit invariant, initial potential and initial point contracts, without assuming initialization acceptance. |
| [SchoofPreparedAttemptWork](../lean/SchoofPreparedAttemptWork.lean) | 5 | Compose initialization, point reads, signed Frobenius and the complete caller body into one report. Derive exact result, runtime invariant, returned bounds, query growth and full work for initialization rejection, field rejection, selection and split. |
| [SchoofConstructedPointAttempt](../lean/SchoofConstructedPointAttempt.lean) | 4 | Add computed leading inversion and raw signed-modulus normalization. Instantiate the actual cubic from bounded raw a/b inputs. Prove the constructor guard classification and positive-ell query formula. |
| [SchoofPreparedAttemptMeaning](../lean/SchoofPreparedAttemptMeaning.lean) | 6 | Preserve the exact failed query through setup/selection; transport raw-modulus roots; derive actual point and stored-root meanings; instantiate the existing geometric trace theorem using the derived manual field laws. |
| [SchoofCompleteAttemptCorrectness](../lean/SchoofCompleteAttemptCorrectness.lean) | 2 | On the genuine torsion/Frobenius domain, the whole initialized attempt returns the exact trace or an exact split. Initialization, execution success and successful images are not supplied premises; wrong, missing or ambiguous returns are excluded. |

[The proof receipt](benchmarks/schoof-prepared-attempt-work-proofs.json)
records all exact theorem names and axiom dependencies.
[The native receipt](benchmarks/schoof-prepared-attempt-work-checks.json)
pins the source and complete numerical evidence.

## Source order and complete failure prefixes

Both hosts construct the initial point before calling Frobenius. Python
reads its eagerly prepared attributes. C# reduces [0,1] through X, and
reduces its optional raw signed root through Y. Frobenius then reads X
again. A getter may extend the reciprocal cache; the next stage receives
that actual state. Four native fixtures change the cache at this point.

The report then charges field mod ell before scalar multiplication.
The scalar loop retains its final unused doubling. Target addition follows
the completed scalar call. Only then are the match list, infinity candidate
and scan locals initialized. The scan stores a match before any next
addition and omits its final unused addition. Manual reversal and explicit
missing/unique/multiple selection complete the mathematical list route.

An initialization rejection retains its computed arithmetic state and work.
An invalid signed field retains the initial getter work and the exact
Frobenius rejection prefix. A scalar, target or scan split retains every
earlier arithmetic operation, reciprocal/cubic change, unit insertion and
match insertion. Its exact rejected coordinate survives all result layers.

The mathematical result distinguishes initialization rejection, field
rejection and selection. A missing or multiple match count is represented
explicitly; it is never converted into a fabricated coordinate split.

## Work envelope

Let N be the complete raw-modulus normalization budget, I the initialization
budget including its generated initial cubic potential, R the scalar
reduction budget and F the signed Frobenius budget. Let B be the existing
selected scalar/target/scan report budget, and let e/i bound the bit sizes
of the field argument and ell. The complete caller body adds

~~~text
Remainder = (e+i+1)^2 + 6
CallerBody = B + Remainder + 26
PointReads = 2*R + 20
CompleteAttempt = N + I + PointReads + F + CallerBody + 15.
~~~

The extra 26 places remainder and scan-setup work at their actual source
positions. The remaining constants cover the source control/return reports
and their binds. Normalization computes its leading inverse; initialization
derives its own accepted/rejected state. The potential is retained on both
sides of each stage, so a lazy cubic fill is paid once.

For positive ell, the complete fresh attempt has at most

~~~text
q = 8*size(field.toNat mod ell) + 10*ell
~~~

certified zero/unit queries. With the empty starting unit cache, its total
work plus final potential is bounded by CompleteAttempt + q*QueryBudget(q).
Every split query counts; later unexecuted queries do not occur in the
generated report. Arithmetic and query envelopes remain conservative when
initialization or signed-field validation stops the attempt early.

## Correctness domain

Work and result-erasure theorems cover bounded raw inputs to an accepted
nonconstant quotient constructor, including invalid optional roots and
signed-field rejection. The raw leading coefficient must be nonzero in
the prime field; the modulus degree must be positive. Those are genuine
component input conditions, not assumed successful arithmetic operations.
The source trace caller requires positive ell within its native integer
representation. The mathematical natural-number program's zero extension
does not establish a host API contract for ell equal to zero.

Geometric correctness additionally uses a compatible quotient root and
cubic ordinate, the signed-root polynomial law, a nonsingular curve, exact
torsion order, and the established Frobenius trace equation. The report
derives the actual starting point/images and manual arithmetic laws at
that compatible root. It then instantiates the existing geometric theorem.
It returns either the exact trace or an exact split, with no wrong,
missing, ambiguous, initialization-rejected or field-rejected result on
that domain. Both ordinate signs are covered by the general root meaning.

The retry exit must still connect each actual split/factor/sign constructor
to its derived child invariants and aggregate all work. A single split is
not claimed to be the final curve-count result.

## Native mathematical evidence

~~~text
python scripts/check_schoof_prepared_attempt_work.py
python scripts/check_mathematical_proofs.py --refresh
python -m pytest tests/test_mathematical_configuration.py -q -p no:cacheprovider
~~~

**105 full fresh attempts per language** compare original and instrumented
source with independent composed reports. They check original signed
nonmonic constructors, both root signs, actual division-polynomial inputs,
small and 127-bit fields, large signed arguments, Newton-boundary degrees,
all three split stages and the unique-match guard.

Python results comprise 28 selected values, 28 field rejections, 20 eager
initialization rejections, 19 non-singleton rejections and 10 exact splits.
C# results comprise 36 selected values, 36 field rejections, 22 non-singleton
rejections and 11 exact splits. The different invalid-root constructor
policies are preserved; all valid-root cases agree across languages.

Splits occur during scalar multiplication (two per language), target
addition (two per language), and scanning (six Python, seven C#).
Four splits follow an earlier stored match. Four C# point getters extend
the reciprocal cache before Frobenius; both policies reach precision 97.
All polynomial/pair/query/match events, exact split coordinates and final
cache/unit state agree with the independent reports.

Work-domain boundary fixtures can fall outside the additional torsion
geometry domain; their purpose is to check rejection and split prefixes.
Real division-polynomial fixtures exercise the actual mathematical path.
The bit-work model covers manual arithmetic, control and list algorithms.
Native allocator/ABI/hash-table internals, diagnostic-string formatting and
wall-clock performance are outside this mathematical scope.

## Next mathematical exit

**A6d.2c.1 is now closed in [50 endpoints](SCHOOF_ODD_TORSION_CHECKS_WORK.md):**
derived error-payload bounds and once-only squarefree/cubic-unit checks
compose with the initial trace on their actual reached state.
**A6d.2c.2a is closed in [92 endpoints](SCHOOF_PROPER_SPLIT_WORK.md):**
computed norm/gcd prefixes and the complete proper-factor branch derive
all validation, both constructors, inherited root laws and child bounds.
**A6d.2c.2b is also closed in [80 endpoints](SCHOOF_WHOLE_NORM_WORK.md):**
computed coefficient/sign construction, all guard acceptance, both child
contracts and complete local work compose. A6d.2c.2 is closed.
**A6d.2c.3** must compose every abandoned parent and constructed child
with the conserved degree/sign retry weight.
After that come classical counter costs, SEA controller/fallback costs,
actual parameter bounds and the supported asymptotic: five ordered exits
in [the current queue](SCHOOF_COUNTER_COST_GAPS.md).
