"""Publish the checked R9.1 exit once; never rerun after advancing."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

root = Path.cwd()
work = root / 'outputs/research/mathematics'
receipt_path = 'docs/benchmarks/curve-auxiliary-substitution-source-checkpoint.json'
receipt = json.loads((root / receipt_path).read_text(encoding='utf8'))
assert receipt['passed'] and receipt['completeR91'] and not receipt['completeR9']
subprocess.run([sys.executable, '-X', 'utf8', str(work / 'checkpoint_auxiliary_substitution.py'), 'verify'], check=True)
state_path = work / 'controller-wip.json'
state = json.loads(state_path.read_text(encoding='utf8'))
assert state['nextExecutionRound'] == 'R9.1' and not state['completeR91'], 'Already advanced: do not rerun.'
assert state['liveOwnedProcess'] is None, 'Wait for the confirmed owned process to finish.'
plan_path = root / 'docs/PURE_MATH_ROUNDS.md'
plan = plan_path.read_text(encoding='utf8')
assert '**20 execution rounds remain' in plan

artifacts = {
    'R9.2a': ('CURVE_GENERATOR_INPUT_BOUNDS_WORK.md', 'curve-generator-input-bounds-source-checkpoint.json'),
    'R9.2b': ('CURVE_RESIDUE_INPUT_BOUNDS_WORK.md', 'curve-residue-input-bounds-source-checkpoint.json'),
    'R9.3': ('CURVE_STATE_INPUT_BOUNDS_WORK.md', 'curve-state-input-bounds-source-checkpoint.json'),
    'R9.4': ('CURVE_COUNTER_FINITE_BUDGETS_WORK.md', 'curve-counter-finite-budgets-source-checkpoint.json'),
    'R9.5': ('CURVE_COUNTER_PARAMETERS_WORK.md', 'curve-counter-parameters-source-checkpoint.json'),
    'R10.1': ('CURVE_ARITHMETIC_MODEL_WORK.md', 'curve-arithmetic-model-source-checkpoint.json'),
    'R10.2': ('SCHOOF_COMPLEXITY_WORK.md', 'schoof-complexity-source-checkpoint.json'),
    'R10.3': ('SEA_COMPLEXITY_WORK.md', 'sea-complexity-source-checkpoint.json'),
    'R10.4a': ('RESEARCH_PAPERS.md', 'paper-scope-p1-p15.json'),
    'R10.4b': ('RESEARCH_PAPERS.md', 'paper-scope-p16-p24.json'),
    'R10.4c': ('RESEARCH_PAPERS.md', 'paper-scope-p25-p36.json'),
    'R10.4d': ('RESEARCH_PAPERS.md', 'paper-scope-p37-p41.json'),
    'R10.4e': ('RESEARCH_PAPERS.md', 'paper-scope-all-43.json'),
    'R10.5': ('CURVE_COUNTER_COMPLEXITY_WORK.md', 'curve-counter-complexity-source-checkpoint.json'),
    'R11.1': ('MATHEMATICS_RELEASE_REGISTRATION.md', 'mathematics-release-registration.json'),
    'R11.2': ('MATHEMATICS_RELEASE_PREFLIGHT.md', 'mathematics-release-preflight.json'),
    'R11.3': ('MATHEMATICS_RELEASE_BUILD.md', 'mathematics-release-source-checkpoint.json'),
    'R11.4': ('MATHEMATICS_RELEASE_MANIFEST.md', 'mathematics-release-manifest.json'),
    'R11.5': ('MATHEMATICS_RELEASE_HANDOFF.md', 'mathematics-release-handoff.json'),
}

plan = plan.replace('Updated 2026-11-14 after the complete R8 auxiliary-prime/original-entry milestone.',
                    'Updated 2026-11-14 after the complete R9.1 auxiliary-price substitution exit.')
plan = plan.replace('**20 execution rounds remain, in three milestones: R9 \u2192 R10 \u2192 R11.**',
                    '**19 execution rounds remain, in three milestones: R9 \u2192 R10 \u2192 R11.**')
plan = plan.replace('**R0\u2013R8 are source-closed**; next is **R9.1**.',
                    '**R0\u2013R8 and R9.1 are source-closed**; next is **R9.2a**.')
plan = plan.replace('with 20 currently open', 'with 19 currently open')
plan = plan.replace('**18.75\u201340 focused hours**', '**16.75\u201336 focused hours**')
plan = plan.replace('**R8 is closed** in the [complete milestone receipt](CURVE_AUXILIARY_PARAMETERS_WORK.md).\nNext is R9.1, the auxiliary substitutions in both complete prices.',
                    '**R8 and R9.1 are closed** in their [auxiliary/entry](CURVE_AUXILIARY_PARAMETERS_WORK.md)\nand [complete-price substitution](CURVE_AUXILIARY_SUBSTITUTION_WORK.md) receipts.\nNext is R9.2a, the generated relation precision/degree/raw-height substitution.')
plan = re.sub(r'^\| R9\.1 \|.*\n', '', plan, flags=re.M)
plan = plan.replace('These are **20 acceptance rounds, not 20 short agent turns**.',
                    'These are **19 acceptance rounds, not 19 short agent turns**.')
plan = plan.replace('| **Total** | **18.75\u201340 plus build waits** | R8.5 reforecast; review at R9.1 and R9.5 |',
                    '| **Total** | **16.75\u201336 plus build waits** | R9.1 reforecast; review at R9.5 |')
plan = plan.replace('R7.5 and the complete R8 milestone are checked; the next planning checkpoints are after R9.1 and R9.5.',
                    'R9.1 is checked; the next full planning checkpoint is R9.5. Reforecast earlier only for a named new obligation.')
plan = plan.replace('The next risks are\nR9.1 nested complete-price substitution and R9.2a\u2013b raw heights.',
                    'The next risks are\nR9.2a\u2013b raw heights and their complete-price substitution.')
plan = plan.replace('The initial base schedule was 30 execution rounds; **20 remain in three\nmilestones**',
                    'The initial base schedule was 30 execution rounds; **19 remain in three\nmilestones**')
plan = plan.replace('making 21 remaining only if its recorded trigger occurs',
                    'making 20 remaining only if its recorded trigger occurs')

old_component = ('**Checked intermediate component:** [eight cumulative CRT-price endpoints](CURVE_AUXILIARY_SUBSTITUTION_WORK.md),\n'
                 'including a fresh standard-axiom query at 2048 MiB. The actual generated-list\n'
                 'and complete-price substitutions below remain open; this is not a round exit.')
new_component = ('**Source-closed 2026-11-14:** [90 endpoints across nine modules](CURVE_AUXILIARY_SUBSTITUTION_WORK.md),\n'
                 'with a fresh full exact-name standard-axiom query. Actual generated count,\n'
                 'maximum, width, selection/administration/CRT/resolve/finish prices and both\n'
                 'original entries are joined. The work card below records the completed contract.\n'
                 'Degree/raw-height leaf sums remain explicitly assigned to R9.2a\u2013b.')
assert old_component in plan
plan = plan.replace(old_component, new_component)

for round_id, (report, evidence) in artifacts.items():
    pattern = r'(^### ' + re.escape(round_id) + r' [^\n]*\n.*?)(\n\*\*Next:\*\*)'
    insertion = ('\n**Evidence:** Retain `docs/' + report + '` and\n'
                 '`docs/benchmarks/' + evidence + '`. These are planned outputs,\n'
                 'created only when the full work card passes; use exact theorem names and source hashes\n'
                 'for proof rounds, checked manifests for reconciliation-only rounds.\n')
    plan, count = re.subn(pattern, lambda m: m.group(1) + insertion + m.group(2), plan, count=1, flags=re.S | re.M)
    assert count == 1, round_id

forecast = '''### R9.1 reforecast and execution rule

R9.1 is closed in 90 endpoints/nine modules, including both complete
prices and both original entries. Its source map lists the remaining
computed per-auxiliary residue/generation leaves explicitly. They are
R9.2 inputs, not a hidden claim that all original-input prices are closed.
The retained source and fresh query times are in the receipt; historical
active development is unknown and is not reconstructed from compiler time.

Retire R9.1's 2\u20134 focused-hour allowance. The remaining **19 rounds /
16.75\u201336 focused hours plus build waits** keep their prior provisional
allowances: five R9, nine R10 and five R11. This is a planning estimate,
not a completion-date promise. Raw heights and precise paper omissions
remain the risks; a newly evidenced obligation needs its exact statement,
affected gate and revised count before it expands this schedule.

Work consecutively through the cards below. Each card has four ordered
steps, a public deliverable, a hostile validation boundary, retained output
paths and a next ID. Finish several cards in a sustained session when they
are mechanical. A compiler run, helper lemma or short response is never an
acceptance round. Commit substantial checked progress while a hard card
stays open; do not move its acceptance boundary to make the counter fall.

The immediate R9.2a entry is `CurveAuxiliarySeaPrice.leafSum`, then
`SEAObservationStepWork.budget`: connect actual generated relation layout
to `SEAEtaNewtonLayout` and `SEAEtaNewtonHeights`. Inspect integer/modular
contexts and series/polynomial schedules separately. R9.2b must similarly
replace `CurveAuxiliaryClassicalPrice.residueSum` and unverified SEA exact
refinement leaves. R9.3 bounds retained global state, then R9.4 joins all
leaf substitutions and R9.5 audits the whole producer graph.

'''
marker = '### R8.5 reforecast evidence\n'
assert marker in plan
plan = plan.replace(marker, forecast + marker, 1)
plan_path.write_text(plan, encoding='utf8')

state.update(recordedAtUtc=datetime.now(UTC).isoformat(), nextPacket='R9.2a', nextExecutionRound='R9.2a',
             remainingExecutionRounds=19, executionRoundIds=list(artifacts), unfinishedPackets=14,
             currentReceipt=receipt_path, sourceCheckpointCommit=receipt['sourceCheckpointCommit'],
             checkedModules=receipt['modules'], newlyCheckedEndpoints=receipt['theorems'],
             sourceSha256=receipt['sourceSha256'], prerequisitePins=len(receipt['prerequisiteSourceSha256']),
             standardAxiomAuditPassed=True, sourceEndpointsByMemoryCapMiB=receipt['sourceEndpointsByMemoryCapMiB'],
             finalRetainedSourceCompilerSeconds=receipt['finalRetainedSourceCompilerSeconds'],
             freshAxiomQuerySeconds=receipt['exactNameAxiomQuery']['compiler']['seconds'],
             sourceCompilation=receipt['sourceCompilation'], completeR91=True, completeR9=False,
             currentR9CheckedEndpoints=receipt['theorems'], currentR9CheckedModules=len(receipt['modules']),
             currentR9Drafts=[], pendingSerialSources=[], r91PendingObligations=[],
             r91AdditionalSourceCheckedPendingNameAudit={}, provisionalFocusedHours=[16.75,36],
             nextConcreteAction='R9.2a: derive actual generated relation layout, precision, degree and every unreduced integer/prefix height from original auxiliary/field inputs; substitute in StepWork generation leaves, preserving both contexts and schedules.',
             forecastScope='R9.1 retired at its full exit; 19 rounds / 16.75-36 provisional focused hours plus build waits. Five R9, nine R10, five R11. Reforecast at R9.5 or a precisely evidenced required omission.',
             sourceCheckScope='Nine exact-hash source checks and a fresh full 90-name standard-axiom query. Prerequisites and unchanged native evidence reused by hash; not the R11 fresh combined source build.',
             timingScope='R9.1 retained source/query records. Historical active development is unknown; no compiler-time-to-development conversion.',
             currentQueryMemoryRetry=None,
             plannedProofOrder=['R9.2a eta/Newton raw heights and generator prices.', 'R9.2b kernel/quotient/torsion/retry leaves.', 'Follow all remaining R9-R11 work cards in order.'],
             r9RemainingComputedLeaves=receipt['residualComputedLeaves'],
             finishingHelperDiscipline='checkpoint_auxiliary_substitution.py verify is current. Do not rerun publish helpers after advancing.',
             planSha256=sha256(plan_path.read_bytes()).hexdigest())
state['completedR9ExecutionRounds']=['R9.1']
state_path.write_text(json.dumps(state,indent=2)+'\n',encoding='utf8')

proof_map = '''# R9.1: auxiliary parameters in both complete prices

Checkpoint: 2026-11-14. **R9.1 is source-closed in 90 endpoints across
nine modules**, with a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-auxiliary-substitution-source-checkpoint.json).
The [complete R8 milestone](CURVE_AUXILIARY_PARAMETERS_WORK.md) remains
closed. **Next: R9.2a**, in the [remaining plan](PURE_MATH_ROUNDS.md).

## Checked producer-to-consumer chain

Write `n=p.size`, `L=65536+16*n`, `k=n+6`, `w=L.size`.
These are derived from the actual generated selectors and both original
stopping targets `B<=4*p`; the caller supplies no selected array or
favorable count. Classical and SEA selected lengths are at most `k`,
emitted indices at most `L`, and total auxiliary bit width at most `k*w`.
The complete classical input also retains its final unused prime, bounded
by `2*L`. Selection pays for that input; residue and CRT prices do not
charge it as an emitted call.

| Checked module | Endpoints | Consumer contract |
| --- | ---: | --- |
| `CurveAuxiliaryCrtPrice` | 8 | Actual manual inverse/arithmetic/guard row price; cumulative width, arbitrary-list and bounded-count CRT allowances. |
| `CurveAuxiliaryGeneratedBounds` | 18 | Actual classical/SEA generated counts, emitted maximum, widths, sums, CRT and matching-counter cap. |
| `CurveAuxiliaryScalarPrices` | 16 | Normalization, inverse, CRT, signed lifting, ordering/partition/combination, restriction/product and finish monotonicity. |
| `CurveAuxiliaryResolvePrices` | 12 | Group setup, matching preparation/scan, singleton/guard/centering and whole resolver monotonicity. |
| `CurveAuxiliaryAdministrationPrice` | 8 | Pending, cache, read, slot, refinement/matching counters and collection administration; both verification policies. |
| `CurveAuxiliarySelectionPrice` | 7 | Actual skip/append/terminal selection price at uniform count/width envelopes. |
| `CurveAuxiliaryClassicalPrice` | 6 | Final-unused-input bound, selection/final recovery substitution and complete classical cost/cardinality join. |
| `CurveAuxiliarySeaPrice` | 8 | Actual complete collection/refinement/tail prices at original-field envelopes, preserving cardinality completion. |
| `CurveAuxiliaryOriginalPrices` | 7 | Both raw-input entries, admission/rejection/sampling/selector fees and accepted cardinality results paired with the new budgets. |
| **Total** | **90** | Full R9.1 exit, with the residual R9.2 mathematical leaves below explicit. |

## Cumulative and complete prices

Let `I(b,w)` and `A(b,w)` be the existing manual inverse and arithmetic
budgets. The actual range-checked CRT row allowance is

`R(b,w)=(2*w+1)^2+3+I(b,w)+A(b,w)+8`.

For every list `qs` with length at most `k` and each auxiliary width at
most `w`, the checked transport is

`moduliBudget(qs,b) <= k*R(b+k*w,w)+1`.

The accumulator grows at every source step. The terminal fee, guards,
manual inverse, arithmetic and loop administration are retained.

The classical complete price keeps its actual generated residue sum,
uses the count/input-width selection allowance, the uniform cumulative
CRT allowance and `1+k*w` for final modulus recovery. It retains both
root policies, final trace/order arithmetic and exactly one actual raw
search or odd-preselector price. `actual_order_with_budget` preserves the
existing curve-cardinality theorem.

For SEA, put `F=finishPrice`, `R=resolvePrice` at `(k,L)` and let `T` and
`U` be the source-defined transition/refinement administrative allowances.
The complete price is

`prelude + pointPreparation + leafSum + k*(T+U) + pending(k,L) + 2*F + R + 17`.

`U` includes all 25 fixed per-refinement administrative units, including
the three-unit residue wrapper. The outer 17 units are collection 4,
refinement 4, final tail 3 and controller 6. A checked sum transport bounds
the two actual row sums together; no positive match budget, successful
fast path or useful sampled point is assumed. Both verification modes
retain their actual generation and optional exact-refinement work.

Both original-entry theorems retain raw admission costs, sampled-word
shape, supported representability domains and all rejection paths. Their
accepted completion results have the same actual curve cardinality.
Actual primality remains the mathematical domain; this does not turn a
probable-prime Boolean into a primality proof or settle its delegated law.

## Explicit remaining mathematical leaves

| Remaining source-defined value | Assigned round and required substitution |
| --- | --- |
| `CurveAuxiliarySeaPrice.leafSum`: actual generated `SEAObservationStepWork.budget` | R9.2a relation precision, degrees, eta/Newton unreduced integer and modular temporaries; R9.2b root/kernel/quotient/Frobenius/sign/rejection/fallback prices. |
| `CurveAuxiliaryAdministrationPrice.refinementLeaf` | R9.2b the actual exact-residue budget when observations are unverified; zero only in the verified policy. |
| `CurveAuxiliaryClassicalPrice.residueSum` | R9.2b actual two/odd torsion, recursive retry, raw operands and complete residue prices. |
| Raw signed coefficients and retained caches/table/modulus/state quantities | R9.3 original `p,a,b` and public-limit envelopes, with every price argument mapped to a producer. |
| All leaf prices in one explicit original-input finite allowance | R9.4 composition and R9.5 complete graph audit. These close A6e.1 only after both complete budgets are wired. |

These are computed source functions on actual generated auxiliaries,
not arbitrary caller-supplied favorable fees. Keeping them explicit closes
the auxiliary-parameter round without claiming that degree/raw-height or
whole SEA complexity is complete. R10 still covers supported asymptotics,
all 43 required paper scopes, probability-event composition and errata.
R11 is the fresh combined source build/publication.

## Verification and handoff

Source checks cover 15 endpoints at 2048 MiB and 75 at 3072 MiB. Every
larger-cap source check retains its exact-source 2048 MiB memory failure.
The fresh full 90-name query checks standard axioms only; its actual cap,
timing and any exact-source memory retry are retained in the receipt.
Prerequisites and unchanged R8 native receipts are reused by hash, not
claimed as a fresh combined rebuild. Development failures are separate
from passing checks. Historical active development remains unknown.

No native algorithm changed. All six delegated source hashes match;
no protected code or global challenge runner was compiled/imported.
The published combined baseline stays 8,691 pending R11. No whole 1-66
completion or unconditional recovery claim is added by this round.

Verify with `python -X utf8 outputs/research/mathematics/checkpoint_auxiliary_substitution.py verify`.
Do not rerun older publication helpers after advancing. Continue R9.2a
from the actual generated relation leaf; retain the exact missing height
statement if a contingency is needed.
'''
(root/'docs/CURVE_AUXILIARY_SUBSTITUTION_WORK.md').write_text(proof_map,encoding='utf8')

notice = '''## Complete auxiliary-price substitution exit - 2026-11-14

**R0-R8 and R9.1 are source-closed. Next: R9.2a.** The
[complete substitution map](CURVE_AUXILIARY_SUBSTITUTION_WORK.md) has
90 endpoints across nine modules, both actual generated complete prices
and both original-input entry joins. A fresh full exact-name standard-axiom
query passes. See the [receipt](benchmarks/curve-auxiliary-substitution-source-checkpoint.json).
Source caps: 15 endpoints at 2048 MiB; 75 at 3072 MiB, each with its
retained exact-source 2048 MiB memory failure. The closed R8 milestone
and unchanged native receipts remain pinned; no protected source changed.

The [detailed remaining plan](PURE_MATH_ROUNDS.md) has **19 execution
rounds in three milestones**: five R9, nine R10 and five R11. Each card
has dependencies, four ordered steps, deliverables, validation, retained
evidence paths and a next round. Provisional focused work is **16.75-36
hours plus build waits**; reforecast at R9.5 or a precisely evidenced new
obligation. A helper or short agent turn does not close a round.

R9.2a-b must replace the actual generated relation/residue leaf prices
with original-input degree, precision and unreduced-height bounds. R9.3
handles retained global state; R9.4-5 finish both explicit finite budgets
and A6e.1. R10 covers complexity and all 43 paper scopes, including exact
probability laws/event splits and errata. R11 is the fresh combined build.
The published baseline stays 8,691; A6e.1/A6e.2, whole SEA/1-66 acceptance
and separately delegated host/protocol/distribution obligations remain open.
Pure mathematics only; no new exhaustive RC4 or global challenge run.

Older dated checkpoint notices below are historical.

'''
for name in ['PURE_MATH_NEXT','MATHEMATICAL_GAPS','REMAINING_GAPS','RESEARCH_PAPERS','SCHOOF_COUNTER_COST_GAPS']:
    path=root/'docs'/(name+'.md')
    text=path.read_text(encoding='utf8')
    assert '## Complete auxiliary-prime/original-entry milestone' in text
    text=text.replace('## Complete auxiliary-prime/original-entry milestone',
                      notice+'## Historical auxiliary-prime/original-entry milestone',1)
    if name=='PURE_MATH_NEXT':
        start=text.index('## Exact next work: R9.1')
        text=text[:start]+'''## Exact next work: R9.2a

1. Start at `CurveAuxiliarySeaPrice.leafSum` and its actual generated
   `SEAObservationStepWork.budget` leaf. Inventory every relation-generator
   precision/degree/source-width argument and connect its original producer.
2. Instantiate `SEAEtaNewtonLayout` for both retained-series/polynomial
   schedules and both integer/modular coefficient contexts. Use the actual
   selected auxiliary bound from R9.1; do not assume a successful fast path.
3. Compose `SEAEtaNewtonHeights` with actual seed/power-sum bounds. Bound
   every raw product and total prefix before exact division or reduction,
   including rejected unit/exactness guards and allocations.
4. Export original-input generator prices, source/name receipt and producer
   map, then continue R9.2b. A named missing raw-height inequality may
   trigger C2; it is not active merely because a proof is difficult.

Follow the complete work cards in [PURE_MATH_ROUNDS.md](PURE_MATH_ROUNDS.md).
Verify R9.1 with `checkpoint_auxiliary_substitution.py verify`. Preserve the
six delegated hashes. One owned compiler, initially 2048 MiB; retain exact
memory failures before larger-cap retries. Never edit compiling sources or
restart a quiet live process. No new remote export or global challenge run.
'''
    if name=='MATHEMATICAL_GAPS':
        text=text.replace('Remaining R8.4\u2013R9: original native manual-route/core/domain joins and every degree/precision/raw-height/cache/modulus substitution in original inputs.',
                          'R8.4-5 and R9.1 now close the original manual-route/domain joins and generated count/width/complete-price substitutions. Remaining R9.2a-5: every degree/precision/raw-height/cache/modulus leaf substitution and both explicit finite budgets in original inputs.')
        text=text.replace('[the 22-round execution plan]','[the 19-round execution plan]')
    path.write_text(text,encoding='utf8')

for name in ['CURVE_AUXILIARY_PARAMETERS_WORK','SEA_CONTROLLER_WORK','SEA_CONTROLLER_TOTAL_WORK']:
    path=root/'docs'/(name+'.md')
    text=path.read_text(encoding='utf8')
    text=text.replace('Continue R9.1.','R9.1 is also closed in the [complete substitution map](CURVE_AUXILIARY_SUBSTITUTION_WORK.md). Continue R9.2a.')
    text=text.replace('Continue **R9.1**','R9.1 is also [source-closed](CURVE_AUXILIARY_SUBSTITUTION_WORK.md). Continue **R9.2a**')
    text=text.replace('Continue R8.4 in','Continue R9.2a in')
    path.write_text(text,encoding='utf8')

plan=plan_path.read_text(encoding='utf8')
plan=plan.replace('current next round is R9.1','current next round is R9.2a')
plan=plan.replace('current next round is **R9.1**','current next round is **R9.2a**')
plan_path.write_text(plan,encoding='utf8')
state['planSha256']=sha256(plan_path.read_bytes()).hexdigest()
state_path.write_text(json.dumps(state,indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(published=True,nextExecutionRound='R9.2a',remainingExecutionRounds=19,focusedHours=[16.75,36])))
